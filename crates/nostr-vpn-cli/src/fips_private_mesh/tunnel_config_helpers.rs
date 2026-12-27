#[cfg(any(target_os = "macos", test))]
fn route_targets_include_ipv4_host(route_targets: &[String], host: Ipv4Addr) -> bool {
    route_targets.iter().any(|route| {
        let Some((target, bits)) = route.split_once('/') else {
            return route.parse::<Ipv4Addr>() == Ok(host);
        };
        bits == "32" && target.parse::<Ipv4Addr>() == Ok(host)
    })
}

fn local_interface_address_for_tunnel(tunnel_ip: &str) -> String {
    let tunnel_ip = tunnel_ip.trim();
    if tunnel_ip.is_empty() {
        return "10.44.0.1/32".to_string();
    }
    if tunnel_ip.contains('/') {
        return tunnel_ip.to_string();
    }
    format!("{}/32", strip_cidr(tunnel_ip))
}

fn strip_cidr(value: &str) -> &str {
    value.split('/').next().unwrap_or(value)
}

fn local_underlay_ipv4_subnets(tunnel_iface: &str) -> Vec<(Ipv4Addr, u8)> {
    let mut subnets = Vec::new();
    for interface in netdev::get_interfaces() {
        if interface.name == tunnel_iface || interface.is_loopback() {
            continue;
        }
        for net in interface.ipv4 {
            let prefix = net.prefix_len();
            if prefix == 0 || prefix > 32 {
                continue;
            }
            if net.addr().is_loopback() || net.addr().is_link_local() {
                continue;
            }
            subnets.push((net.network(), prefix));
        }
    }
    subnets
}

pub(crate) fn subnet_overlaps_local_underlay(cidr: &str, local_subnets: &[(Ipv4Addr, u8)]) -> bool {
    let Some((net, bits)) = nostr_vpn_core::config::parse_ipv4_cidr(cidr) else {
        return false;
    };
    local_subnets.iter().any(|&(local_net, local_bits)| {
        nostr_vpn_core::config::ipv4_cidrs_overlap(net, bits, local_net, local_bits)
    })
}

fn fips_tunnel_requires_endpoint_restart(
    current: &FipsPrivateTunnelConfig,
    next: &FipsPrivateTunnelConfig,
) -> bool {
    // `endpoint_peers` is deliberately not in this list. Its addresses are fed
    // from recent-peer and live hint refreshes, so treating hint drift as a
    // restart requirement creates endpoint flap loops. Peer roster changes
    // still propagate through `apply_config` -> `mesh.replace_peers`.
    current.identity_nsec != next.identity_nsec
        || current.network_id != next.network_id
        || current.local_address != next.local_address
        || current.listen_port != next.listen_port
        || fips_tunnel_public_udp_external_addr(current)
            != fips_tunnel_public_udp_external_addr(next)
        || current.advertise_public_endpoint != next.advertise_public_endpoint
        || current.stun_servers != next.stun_servers
        || current.nostr_relays != next.nostr_relays
        || current.nostr_pubsub != next.nostr_pubsub
        || current.control_pubsub_store_path != next.control_pubsub_store_path
        || current.ethernet_underlay != next.ethernet_underlay
        || current.websocket != next.websocket
        || current.nostr_discovery_enabled != next.nostr_discovery_enabled
        || current.webrtc_enabled != next.webrtc_enabled
        || current.share_local_candidates != next.share_local_candidates
        || current.nostr_discovery_policy != next.nostr_discovery_policy
        // Authenticated recent transit peers are a live cache, not a transport
        // setting. Their bounded deduction changes `open_discovery_max_pending`
        // during ordinary reloads; restarting here would discard the carrier
        // that delivered a join approval. Durable capacity or static-seed
        // changes still differ in `open_discovery_restart_max_pending`.
        || current.open_discovery_restart_max_pending != next.open_discovery_restart_max_pending
        || current.mesh_mtu.underlay_udp != next.mesh_mtu.underlay_udp
        || fips_host_config_changed(current, next)
}

fn fips_tunnel_public_udp_external_addr(config: &FipsPrivateTunnelConfig) -> Option<String> {
    config
        .advertise_public_endpoint
        .then(|| fips_udp_external_addr(&config.advertised_endpoint))
        .flatten()
}

fn fips_host_config_changed(
    current: &FipsPrivateTunnelConfig,
    next: &FipsPrivateTunnelConfig,
) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        current.fips_host != next.fips_host
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (current, next);
        false
    }
}

#[cfg(any(target_os = "macos", test))]
fn endpoint_transport_ipv4_host(addr: &str) -> Option<Ipv4Addr> {
    if let Ok(socket_addr) = addr.parse::<SocketAddr>() {
        return match socket_addr.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            std::net::IpAddr::V6(_) => None,
        };
    }

    let (host, _) = crate::split_host_port(addr, 0)?;
    host.parse::<Ipv4Addr>().ok()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) struct FipsPrivateTunnelRuntime {
    iface: String,
    mesh: Arc<FipsPrivateMeshRuntime>,
    control_pubsub: Option<crate::control_pubsub_runtime::ControlPubsubFipsRuntime>,
    state_control: FipsControlTcpRuntime,
    file_transfers: nostr_vpn_core::file_transfers::FileTransferService,
    secure_dns: Option<crate::secure_dns_runtime::SecureDnsRuntime>,
    pending_paid_exit_dns: Option<crate::ConnectMagicDnsRuntime>,
    manages_secure_dns: bool,
    config: FipsPrivateTunnelConfig,
    cleanup_journal_config_path: std::path::PathBuf,
    _tun: Arc<SystemTun>,
    fips_host: Option<crate::fips_host_tunnel::FipsHostTunnelRuntime>,
    fips_host_disabled_artifacts_cleaned: bool,
    tun_send_worker: Option<FipsTunSendWorker>,
    mesh_recv_worker: Option<FipsMeshRecvWorker>,
    fips_host_recv_worker: Option<FipsHostRecvWorker>,
    event_rx: mpsc::Receiver<FipsPrivateMeshEvent>,
    exit_route_ready: bool,
    local_exit_seller_egress_ready: bool,
    active_listen_port: Option<u16>,
    #[cfg(target_os = "macos")]
    endpoint_bypass_routes: Vec<String>,
    #[cfg(target_os = "linux")]
    endpoint_bypass_routes: Vec<crate::LinuxManagedEndpointBypassRoute>,
    #[cfg(target_os = "macos")]
    endpoint_bypass_underlay: Option<crate::MacosRouteSpec>,
    #[cfg(target_os = "macos")]
    interface_route_targets: Vec<String>,
    #[cfg(target_os = "macos")]
    macos_underlay_refresh_pending: bool,
    #[cfg(target_os = "macos")]
    macos_endpoint_bypass_verified_at: Option<Instant>,
    #[cfg(target_os = "linux")]
    original_default_route: Option<String>,
    #[cfg(target_os = "linux")]
    original_default_ipv6_route: Option<String>,
    #[cfg(target_os = "linux")]
    linux_network_state_initialized: bool,
    #[cfg(target_os = "linux")]
    exit_node_runtime: crate::LinuxExitNodeRuntime,
    #[cfg(target_os = "macos")]
    exit_node_runtime: crate::MacosExitNodeRuntime,
    /// Userspace WG upstream tunnel (Mullvad/Proton-style). Owned for
    /// the lifetime of "WG upstream is enabled in config"; dropped on
    /// disable. Populated by `reconcile_macos_wg_upstream` after a
    /// successful handshake — `None` means either WG upstream is
    /// disabled in the config or the most recent reconcile attempt
    /// could not complete a handshake (in which case the routing
    /// table was deliberately left untouched).
    #[cfg(target_os = "macos")]
    wg_upstream: Option<crate::wg_upstream_runtime::DaemonWgUpstream>,
}
