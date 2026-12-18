use super::FipsPrivateMeshRuntime;
use super::stack::{LIMIT, Stack};
use anyhow::{Result, bail, ensure};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

type Records = HashMap<String, Ipv4Addr>;

pub(super) async fn listen(
    listener: TcpListener,
    records: &Records,
    mesh: &Arc<FipsPrivateMeshRuntime>,
    stack: &Arc<Stack>,
) -> Result<()> {
    let records = Arc::new(records.clone());
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if clients.len() < LIMIT => {
                let (client, _) = accepted?;
                let (stack, mesh, records) = (stack.clone(), mesh.clone(), records.clone());
                clients.spawn(async move {
                    if let Err(error) = relay(client, &records, &mesh, &stack).await {
                        tracing::debug!("userspace connection ended: {error:#}");
                    }
                });
            }
            Some(result) = clients.join_next() => result?,
        }
    }
}

enum Protocol {
    Socks,
    Http,
}

async fn relay(
    client: TcpStream,
    records: &Records,
    mesh: &FipsPrivateMeshRuntime,
    stack: &Stack,
) -> Result<()> {
    let mut client = BufReader::new(client);
    let (protocol, host, port) = timeout(Duration::from_secs(10), request(&mut client)).await??;
    // Never pass proxy destinations to the system resolver or a host TCP socket.
    let ip = host.parse::<Ipv4Addr>().ok().or_else(|| {
        records
            .get(&host.trim_end_matches('.').to_ascii_lowercase())
            .copied()
    });
    let Some(ip) = ip.filter(|ip| {
        port != 0
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && *ip != stack.local
            && mesh
                .mesh
                .load()
                .route_outbound_destination_peer((*ip).into())
                .is_some()
    }) else {
        return protocol.reply(&mut client, 2, None).await;
    };
    let mut remote = match timeout(
        Duration::from_secs(20),
        stack.connect(SocketAddrV4::new(ip, port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return protocol.reply(&mut client, 5, None).await,
        Err(_) => return protocol.reply(&mut client, 4, None).await,
    };
    protocol.reply(&mut client, 0, Some(remote.bound)).await?;
    tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
    Ok(())
}

impl Protocol {
    async fn reply(
        &self,
        client: &mut BufReader<TcpStream>,
        status: u8,
        bound: Option<SocketAddrV4>,
    ) -> Result<()> {
        match self {
            Self::Socks => {
                let mut reply = [5, status, 0, 1, 0, 0, 0, 0, 0, 0];
                if let Some(addr) = bound {
                    reply[4..8].copy_from_slice(&addr.ip().octets());
                    reply[8..].copy_from_slice(&addr.port().to_be_bytes());
                }
                client.write_all(&reply).await?;
            }
            Self::Http => {
                let response = match status {
                    0 => "HTTP/1.1 200 Connection Established\r\n\r\n",
                    2 => "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
                    4 => "HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\n\r\n",
                    _ => "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n",
                };
                client.write_all(response.as_bytes()).await?;
            }
        }
        Ok(())
    }
}

async fn request(client: &mut BufReader<TcpStream>) -> Result<(Protocol, String, u16)> {
    if client.fill_buf().await?.first() != Some(&5) {
        let mut input = client.take(8192);
        let mut headers = Vec::new();
        loop {
            let n = input.read_until(b'\n', &mut headers).await?;
            ensure!(n != 0 && headers.ends_with(b"\r\n"), "invalid HTTP headers");
            if n == 2 {
                break;
            }
        }
        let line = headers.split(|c| *c == b'\r').next().unwrap_or_default();
        let mut fields = std::str::from_utf8(line)?.split(' ');
        if fields.next() != Some("CONNECT") {
            client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\n\r\n").await?;
            bail!("expected HTTP CONNECT");
        }
        let Some((host, port)) = fields
            .next()
            .and_then(|authority| authority.split_once(':'))
        else {
            bail!("expected CONNECT host and port");
        };
        ensure!(
            matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) && fields.next().is_none(),
            "invalid CONNECT request"
        );
        return Ok((Protocol::Http, host.to_owned(), port.parse()?));
    }
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    let mut methods = vec![0; greeting[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 255]).await?;
        bail!("unsupported authentication");
    }
    client.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    client.read_exact(&mut header).await?;
    ensure!(header[0] == 5 && header[2] == 0, "invalid SOCKS5 header");
    if header[1] != 1 {
        Protocol::Socks.reply(client, 7, None).await?;
        bail!("expected SOCKS5 CONNECT");
    }
    let host = match header[3] {
        1 => Ipv4Addr::from(client.read_u32().await?).to_string(),
        3 => {
            let mut name = vec![0; client.read_u8().await? as usize];
            client.read_exact(&mut name).await?;
            String::from_utf8(name)?
        }
        _ => {
            Protocol::Socks.reply(client, 8, None).await?;
            bail!("unsupported SOCKS5 address type");
        }
    };
    Ok((Protocol::Socks, host, client.read_u16().await?))
}
