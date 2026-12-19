use super::{
    DirectTunWriteBatch, FIPS_MESH_RECV_BURST, FipsPrivateMeshRuntime, FipsPrivateTunnelConfig,
    InternetSource, bind_mesh_endpoint, strip_cidr, unix_timestamp,
};
use anyhow::{Context, Result, ensure};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

mod proxy;
mod stack;

pub(crate) async fn run(path: PathBuf, listen: SocketAddr) -> Result<()> {
    ensure!(
        listen.ip().is_loopback(),
        "userspace proxy requires a loopback address"
    );
    let profile = std::fs::File::open(&path).context("open userspace profile")?;
    profile.try_lock().context("lock userspace profile")?;
    let (app, network) = crate::load_config_with_overrides(
        &path,
        None,
        Vec::new(),
        crate::ConfigLoadMode::ReadOnly,
    )?;
    ensure!(
        app.active_network_has_confirmed_local_identity(),
        "userspace requires an approved mesh identity"
    );
    ensure!(
        matches!(
            app.internet_source,
            InternetSource::Direct | InternetSource::PrivateVpn
        ),
        "userspace supports the private mesh and private peer exits only"
    );
    let own = app.own_nostr_pubkey_hex()?;
    let mut config = FipsPrivateTunnelConfig::from_app(&app, &network, "", Some(&own), None, &[])?;
    ensure!(
        config.peers.iter().any(|peer| !peer.allowed_ips.is_empty()),
        "no approved peer routes"
    );
    // This client never forwards traffic for other nodes.
    config.local_advertised_routes.clear();
    let listener = TcpListener::bind(listen)
        .await
        .context("bind userspace proxy")?;
    let mesh = bind_mesh_endpoint(&config).await?;
    let result = serve(listener, &config, &mesh).await;
    let shutdown = mesh.endpoint().shutdown().await;
    result?;
    shutdown.context("stop userspace endpoint")
}

async fn serve(
    listener: TcpListener,
    config: &FipsPrivateTunnelConfig,
    mesh: &Arc<FipsPrivateMeshRuntime>,
) -> Result<()> {
    let local: Ipv4Addr = strip_cidr(&config.local_address).parse()?;
    let stack = stack::Stack::new(local, config.mesh_mtu.tunnel.into());
    println!(
        "SOCKS5 and HTTP CONNECT listening on {} (mesh {local})",
        listener.local_addr()?
    );
    tokio::select! {
        result = drive(&stack, mesh) => result,
        result = proxy::listen(listener, &config.magic_dns_records, mesh, &stack) => result,
        result = maintain(mesh, &config.network_id) => result,
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
    }
}

// Cancelling the driver must wake the blocking FIPS receiver, even when idle.
struct ReceiverGuard<'a> {
    mesh: &'a FipsPrivateMeshRuntime,
    stop: Arc<AtomicBool>,
}

impl Drop for ReceiverGuard<'_> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.mesh.wake_blocking_mesh_recv();
    }
}

async fn drive(stack: &stack::Stack, mesh: &Arc<FipsPrivateMeshRuntime>) -> Result<()> {
    let (tx, rx) = mpsc::channel(4);
    let stop = Arc::new(AtomicBool::new(false));
    let guard = ReceiverGuard {
        mesh,
        stop: stop.clone(),
    };
    let worker = mesh.clone();
    let receiver = tokio::task::spawn_blocking(move || receive(&worker, &stop, tx));
    let result = stack.drive(mesh, rx).await;
    drop(guard);
    receiver.await??;
    result
}

fn receive(
    mesh: &FipsPrivateMeshRuntime,
    stop: &AtomicBool,
    tx: mpsc::Sender<DirectTunWriteBatch>,
) -> Result<()> {
    let (events, _) = mpsc::channel(1);
    loop {
        let mut batch = DirectTunWriteBatch::with_capacity(FIPS_MESH_RECV_BURST);
        if mesh
            .recv_direct_endpoint_tun_batch_blocking(stop, &mut batch, &events)?
            .is_none()
        {
            return Ok(());
        }
        mesh.finalize_direct_endpoint_tun_batch_blocking(&batch)?;
        if tx.blocking_send(batch).is_err() {
            return Ok(());
        }
    }
}

async fn maintain(mesh: &FipsPrivateMeshRuntime, network: &str) -> Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        mesh.ping_peers(network, unix_timestamp()).await?;
        mesh.refresh_link_statuses().await?;
    }
}
