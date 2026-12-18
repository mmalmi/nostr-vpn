use super::*;
use crate::fips_private_mesh::{
    FipsMeshPeerConfig,
    tests::{available_udp_port, direct_udp_endpoint_config_many, wait_for_fips_peer},
    userspace::{drive, proxy, run},
};
use nostr_sdk::prelude::{Keys, ToBech32};
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

struct Node {
    keys: Keys,
    ip: Ipv4Addr,
    port: u16,
}

impl Node {
    fn new(index: u8) -> Self {
        Self {
            keys: Keys::generate(),
            ip: Ipv4Addr::new(10, 44, 0, index),
            port: available_udp_port(),
        }
    }

    fn npub(&self) -> String {
        self.keys.public_key().to_bech32().unwrap()
    }

    async fn bind(&self, peer: &Node, connect: bool) -> Result<Arc<FipsPrivateMeshRuntime>> {
        Ok(Arc::new(
            FipsPrivateMeshRuntime::bind_with_config_scoped(
                self.keys.secret_key().to_bech32()?,
                None,
                vec![FipsMeshPeerConfig::from_participant_pubkey(
                    peer.keys.public_key().to_hex(),
                    vec![format!("{}/32", peer.ip)],
                )?],
                direct_udp_endpoint_config_many(self.port, &[(&peer.npub(), peer.port, connect)]),
                vec![format!("{}/32", self.ip)],
                Vec::new(),
                Vec::new(),
            )
            .await?,
        ))
    }
}

async fn echo(stack: &Stack, port: u16) -> Result<()> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 8192]),
        tcp::SocketBuffer::new(vec![0; 8192]),
    );
    socket.listen(port)?;
    let handle = stack.network.lock().unwrap().sockets.add(socket);
    let mut stream = Connection {
        stack,
        handle,
        bound: SocketAddrV4::new(stack.local, port),
    };
    poll_fn(|cx| {
        stream.with_socket(|socket| {
            if socket.may_recv() {
                Poll::Ready(())
            } else {
                socket.register_recv_waker(cx.waker());
                Poll::Pending
            }
        })
    })
    .await;
    let mut data = Vec::new();
    stream.read_to_end(&mut data).await?;
    stream.write_all(&data).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn roundtrip(proxy: SocketAddr, peer: Ipv4Addr) -> Result<()> {
    let mut socks = TcpStream::connect(proxy).await?;
    socks
        .write_all(b"\x05\x01\x00\x05\x01\x00\x03\x08Peer.VPN\x1f\x90")
        .await?;
    let mut response = [0; 12];
    socks.read_exact(&mut response).await?;
    assert_eq!(&response[..6], &[5, 0, 5, 0, 0, 1]);
    let data: Vec<_> = (0u8..=255).cycle().take(100_000).collect();
    socks.write_all(&data).await?;
    socks.shutdown().await?;
    let mut returned = Vec::new();
    socks.read_to_end(&mut returned).await?;
    assert_eq!(returned.len(), data.len());
    assert_eq!(returned, data);

    let mut http = TcpStream::connect(proxy).await?;
    http.write_all(
        format!("CONNECT {peer}:8081 HTTP/1.1\r\nHost: {peer}:8081\r\n\r\npipelined").as_bytes(),
    )
    .await?;
    http.shutdown().await?;
    let mut returned = String::new();
    http.read_to_string(&mut returned).await?;
    assert_eq!(
        returned,
        "HTTP/1.1 200 Connection Established\r\n\r\npipelined"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxies_tcp_over_authenticated_fips_without_tun_or_host_dns() -> Result<()> {
    let alice = Node::new(1);
    let mut bob = Node::new(2);
    while bob.port == alice.port {
        bob.port = available_udp_port();
    }
    let b = bob.bind(&alice, false).await?;
    let a = alice.bind(&bob, true).await?;
    wait_for_fips_peer(&a, &bob.npub()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let records = HashMap::from([("peer.vpn".into(), bob.ip)]);
    let client = Stack::new(alice.ip, 1200);
    let server = Stack::new(bob.ip, 1200);
    let checks = async {
        for destination in ["unresolved.invalid", "127.0.0.1", "192.0.2.1"] {
            let mut denied = TcpStream::connect(address).await?;
            denied
                .write_all(format!("CONNECT {destination}:443 HTTP/1.1\r\n\r\n").as_bytes())
                .await?;
            let mut buf = String::new();
            denied.read_to_string(&mut buf).await?;
            assert!(buf.starts_with("HTTP/1.1 403"));
        }
        let mut udp = TcpStream::connect(address).await?;
        udp.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut response = [0; 12];
        udp.read_exact(&mut response).await?;
        assert_eq!(&response[..4], &[5, 0, 5, 7]);
        let mut closed = TcpStream::connect(address).await?;
        closed
            .write_all(format!("CONNECT {}:8082 HTTP/1.1\r\n\r\n", bob.ip).as_bytes())
            .await?;
        let mut response = String::new();
        closed.read_to_string(&mut response).await?;
        assert!(response.starts_with("HTTP/1.1 502"));
        roundtrip(address, bob.ip).await
    };
    let result = tokio::select! {
        result = drive(&client, &a) => result,
        result = drive(&server, &b) => result,
        result = proxy::listen(listener, &records, &a, &client) => result,
        result = timeout(Duration::from_secs(12), async {
            tokio::try_join!(echo(&server,8080),echo(&server,8081),checks).map(|_| ())
        }) => result?,
    };
    a.endpoint().shutdown().await?;
    b.endpoint().shutdown().await?;
    result
}

#[tokio::test]
async fn refuses_non_loopback_before_opening_profile() {
    let err = run("unused".into(), "0.0.0.0:1055".parse().unwrap())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("loopback"));
}
