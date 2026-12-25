mod system_resolver;

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{RwLock, mpsc};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};

use crate::config::AppConfig;

#[cfg(target_os = "linux")]
pub use system_resolver::refresh_linux_hosts_fallback_if_active;
pub use system_resolver::{
    install_system_resolver, uninstall_system_resolver, uninstall_system_resolver_with_domains,
};

const DNS_TTL_SECS: u32 = 30;
const DNS_READ_TIMEOUT: Duration = Duration::from_millis(350);
const SPLIT_DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct MagicDnsResolverConfig {
    pub suffix: String,
    pub nameserver: Ipv4Addr,
    pub port: u16,
    pub records: HashMap<String, Ipv4Addr>,
    pub extra_domains: Vec<String>,
}

type SplitDnsStore = Arc<RwLock<Arc<BTreeMap<String, Vec<Ipv4Addr>>>>>;

pub struct MagicDnsServer {
    local_addr: SocketAddr,
    records: Arc<RwLock<Arc<HashMap<String, Ipv4Addr>>>>,
    split_dns: SplitDnsStore,
    stop_flag: Arc<AtomicBool>,
    finished_rx: mpsc::Receiver<()>,
    join_handle: Option<thread::JoinHandle<()>>,
}

impl MagicDnsServer {
    pub fn start(bind_addr: SocketAddr, records: HashMap<String, Ipv4Addr>) -> Result<Self> {
        Self::start_with_split_dns(bind_addr, records, BTreeMap::new())
    }

    pub fn start_with_split_dns(
        bind_addr: SocketAddr,
        records: HashMap<String, Ipv4Addr>,
        split_dns: BTreeMap<String, Vec<Ipv4Addr>>,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(bind_addr)
            .with_context(|| format!("failed to bind magic dns on {bind_addr}"))?;
        socket
            .set_read_timeout(Some(DNS_READ_TIMEOUT))
            .context("failed to configure magic dns socket read timeout")?;

        let local_addr = socket
            .local_addr()
            .context("failed to get local magic dns socket address")?;
        let records = Arc::new(RwLock::new(Arc::new(records)));
        let records_for_loop = Arc::clone(&records);
        let split_dns = Arc::new(RwLock::new(Arc::new(split_dns)));
        let split_dns_for_loop = Arc::clone(&split_dns);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_for_loop = Arc::clone(&stop_flag);
        let (finished_tx, finished_rx) = mpsc::channel();

        let join_handle = thread::spawn(move || {
            run_dns_loop(socket, records_for_loop, split_dns_for_loop, stop_for_loop);
            let _ = finished_tx.send(());
        });

        Ok(Self {
            local_addr,
            records,
            split_dns,
            stop_flag,
            finished_rx,
            join_handle: Some(join_handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Only roster or config reloads swap the snapshot; queries clone the Arc.
    pub fn update_records(&self, records: HashMap<String, Ipv4Addr>) {
        if let Ok(mut guard) = self.records.write() {
            *guard = Arc::new(records);
        }
    }

    pub fn update_split_dns(&self, split_dns: BTreeMap<String, Vec<Ipv4Addr>>) {
        if let Ok(mut guard) = self.split_dns.write() {
            *guard = Arc::new(split_dns);
        }
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        let _ = self.finished_rx.recv_timeout(Duration::from_secs(1));
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MagicDnsServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_dns_loop(
    socket: UdpSocket,
    records: Arc<RwLock<Arc<HashMap<String, Ipv4Addr>>>>,
    split_dns: SplitDnsStore,
    stop_flag: Arc<AtomicBool>,
) {
    let mut packet = [0_u8; 4_096];

    while !stop_flag.load(Ordering::Relaxed) {
        let Ok((len, peer_addr)) = socket.recv_from(&mut packet) else {
            continue;
        };
        let request = &packet[..len];
        let snapshot = records
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|_| Arc::new(HashMap::new()));
        let split_snapshot = split_dns
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|_| Arc::new(BTreeMap::new()));

        if let Some((response, _)) = resolve_fips_dns_if_handled(request) {
            let _ = socket.send_to(&response, peer_addr);
            continue;
        }
        if let Some(response) = build_dns_response(request, &snapshot, false) {
            let _ = socket.send_to(&response, peer_addr);
            continue;
        }
        if let Some(qname) = query_first_name(request)
            && let Some(servers) = match_split_dns_domain_servers(&qname, &split_snapshot)
        {
            let response = forward_split_dns_udp_blocking(request, &servers)
                .or_else(|| build_magic_dns_server_failure_response(request));
            if let Some(response) = response {
                let _ = socket.send_to(&response, peer_addr);
            }
            continue;
        }
        if let Some(response) = build_dns_response(request, &snapshot, true) {
            let _ = socket.send_to(&response, peer_addr);
        }
    }
}

pub fn query_first_name(query: &[u8]) -> Option<String> {
    let request = Message::from_vec(query).ok()?;
    let name = request
        .queries
        .first()?
        .name
        .to_utf8()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!name.is_empty()).then_some(name)
}

/// Longest-matching suffix lookup for per-domain Split DNS rules.
pub fn match_split_dns_domain_servers(
    qname: &str,
    split_dns: &BTreeMap<String, Vec<Ipv4Addr>>,
) -> Option<Vec<Ipv4Addr>> {
    let qname = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if qname.is_empty() || split_dns.is_empty() {
        return None;
    }
    split_dns
        .iter()
        .filter(|(domain, servers)| {
            !servers.is_empty()
                && (qname == **domain
                    || qname
                        .strip_suffix(domain.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.')))
        })
        .max_by_key(|(domain, _)| domain.len())
        .map(|(_, servers)| servers.clone())
}

fn forward_split_dns_udp_blocking(query: &[u8], servers: &[Ipv4Addr]) -> Option<Vec<u8>> {
    let request = Message::from_vec(query).ok()?;
    if servers.is_empty() {
        return None;
    }
    let servers = servers
        .iter()
        .copied()
        .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, 53)))
        .collect::<Vec<_>>();
    forward_udp_dns_race(query, request.id, &servers)
}

fn forward_udp_dns_race(query: &[u8], request_id: u16, servers: &[SocketAddr]) -> Option<Vec<u8>> {
    let socket =
        UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))).ok()?;
    socket
        .set_read_timeout(Some(SPLIT_DNS_UPSTREAM_TIMEOUT))
        .ok()?;
    for server in servers {
        let _ = socket.send_to(query, server);
    }
    let deadline = std::time::Instant::now() + SPLIT_DNS_UPSTREAM_TIMEOUT;
    let mut buf = [0_u8; 4_096];
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let _ = socket.set_read_timeout(Some(remaining));
        let Ok((len, from)) = socket.recv_from(&mut buf) else {
            return None;
        };
        if !servers.contains(&from) {
            continue;
        }
        let candidate = &buf[..len];
        let Ok(parsed) = Message::from_vec(candidate) else {
            continue;
        };
        if parsed.metadata.message_type == MessageType::Response && parsed.id == request_id {
            return Some(candidate.to_vec());
        }
    }
}

pub fn resolve_fips_dns_if_handled(
    query: &[u8],
) -> Option<(Vec<u8>, Option<fips_core::upper::dns::DnsResolvedIdentity>)> {
    let request = Message::from_vec(query).ok()?;
    let name = request.queries.first()?.name.to_utf8();
    if !name
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .ends_with(".fips")
    {
        return None;
    }
    fips_core::upper::dns::handle_dns_packet(
        query,
        DNS_TTL_SECS,
        &fips_core::upper::hosts::HostMap::new(),
    )
}

pub fn build_magic_dns_response_if_handled(
    request: &[u8],
    records: &HashMap<String, Ipv4Addr>,
) -> Option<Vec<u8>> {
    build_dns_response(request, records, false)
}

pub fn build_magic_dns_server_failure_response(request: &[u8]) -> Option<Vec<u8>> {
    build_dns_error_response(request, ResponseCode::ServFail)
}

fn build_dns_response(
    request: &[u8],
    records: &HashMap<String, Ipv4Addr>,
    answer_name_errors: bool,
) -> Option<Vec<u8>> {
    let message = Message::from_vec(request).ok()?;
    let mut response = Message::new(message.id, MessageType::Response, OpCode::Query);
    response.metadata.recursion_desired = message.recursion_desired;
    response.metadata.recursion_available = false;
    response.metadata.authoritative = true;

    let mut answered = false;
    let mut matched_name = false;
    for query in &message.queries {
        response.add_query(query.clone());
        let mut qname = query.name().to_utf8().to_ascii_lowercase();
        qname = qname.trim_end_matches('.').to_string();
        if qname.is_empty() {
            continue;
        }

        let Some(ip) = records.get(&qname).copied() else {
            continue;
        };
        matched_name = true;
        if query.query_type() != RecordType::A {
            continue;
        }

        let answer = Record::from_rdata(query.name().clone(), DNS_TTL_SECS, RData::A(A(ip)));
        response.add_answer(answer);
        answered = true;
    }

    if !answered && !matched_name && !answer_name_errors {
        return None;
    }

    response.metadata.response_code = if answered || matched_name {
        ResponseCode::NoError
    } else {
        ResponseCode::NXDomain
    };

    let mut bytes = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut bytes);
    response.emit(&mut encoder).ok()?;
    Some(bytes)
}

fn build_dns_error_response(request: &[u8], code: ResponseCode) -> Option<Vec<u8>> {
    let message = Message::from_vec(request).ok()?;
    let mut response = Message::new(message.id, MessageType::Response, OpCode::Query);
    response.metadata.recursion_desired = message.recursion_desired;
    response.metadata.recursion_available = false;
    response.metadata.authoritative = true;
    response.metadata.response_code = code;
    for query in &message.queries {
        response.add_query(query.clone());
    }

    let mut bytes = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut bytes);
    response.emit(&mut encoder).ok()?;
    Some(bytes)
}

pub fn build_magic_dns_records(config: &AppConfig) -> HashMap<String, Ipv4Addr> {
    if !config.active_network_has_confirmed_local_identity() {
        return HashMap::new();
    }
    let suffix = config
        .magic_dns_suffix
        .trim()
        .trim_matches('.')
        .to_ascii_lowercase();
    let network_id = config.effective_network_id();
    let mut records = HashMap::new();

    if let (Some(alias), Ok(own_pubkey_hex)) =
        (config.self_magic_dns_label(), config.own_nostr_pubkey_hex())
        && let Some(ipv4) = config.effective_tunnel_ipv4_for_member(&network_id, &own_pubkey_hex)
    {
        let alias = alias.to_ascii_lowercase();
        records.insert(alias.clone(), ipv4);
        if !suffix.is_empty() {
            records.insert(format!("{alias}.{suffix}"), ipv4);
        }
    }

    let own_pubkey_hex = config.own_nostr_pubkey_hex().ok();
    for participant in &config.active_network_signal_pubkeys_hex() {
        if own_pubkey_hex.as_deref() == Some(participant.as_str()) {
            continue;
        }
        let Some(alias) = config.peer_alias(participant) else {
            continue;
        };
        let Some(ipv4) = config.effective_tunnel_ipv4_for_member(&network_id, participant) else {
            continue;
        };

        let alias = alias.to_ascii_lowercase();
        records.insert(alias.clone(), ipv4);
        if !suffix.is_empty() {
            records.insert(format!("{alias}.{suffix}"), ipv4);
        }
    }

    records
}

#[cfg(test)]
mod tests {
    use super::system_resolver::{
        resolver_suffixes, resolver_suffixes_with_extra, windows_install_nrpt_script,
        windows_nameserver, windows_uninstall_nrpt_script,
    };
    use super::{build_magic_dns_response_if_handled, match_split_dns_domain_servers};
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
    use std::collections::{BTreeMap, HashMap};
    use std::net::Ipv4Addr;

    fn dns_query(name: &str) -> Vec<u8> {
        let mut message = Message::new(0x1234, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii(name).expect("query name"),
            RecordType::A,
        ));
        let mut bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut bytes);
        message.emit(&mut encoder).expect("encode query");
        bytes
    }

    #[test]
    fn split_dns_always_routes_fips_alongside_the_alias_suffix_and_extra_domains() {
        assert_eq!(resolver_suffixes("nvpn"), ["fips", "nvpn"]);
        assert_eq!(resolver_suffixes(" .Custom. "), ["fips", "custom"]);
        assert_eq!(resolver_suffixes(""), ["fips"]);
        assert_eq!(resolver_suffixes(".FIPS."), ["fips"]);
        assert_eq!(
            resolver_suffixes_with_extra("nvpn", &["corp.internal".to_string()]),
            ["fips", "nvpn", "corp.internal"]
        );
    }

    #[test]
    fn split_dns_longest_suffix_matches_subdomains_and_exact_domain() {
        let split = BTreeMap::from([
            ("internal".to_string(), vec![Ipv4Addr::new(10, 0, 0, 2)]),
            (
                "corp.internal".to_string(),
                vec![Ipv4Addr::new(172, 31, 0, 2)],
            ),
        ]);
        assert_eq!(
            match_split_dns_domain_servers("db.corp.internal.", &split),
            Some(vec![Ipv4Addr::new(172, 31, 0, 2)])
        );
        assert_eq!(
            match_split_dns_domain_servers("corp.internal", &split),
            Some(vec![Ipv4Addr::new(172, 31, 0, 2)])
        );
        assert_eq!(
            match_split_dns_domain_servers("app.internal", &split),
            Some(vec![Ipv4Addr::new(10, 0, 0, 2)])
        );
        assert_eq!(
            match_split_dns_domain_servers("notcorp.internal", &split),
            Some(vec![Ipv4Addr::new(10, 0, 0, 2)])
        );
        assert_eq!(match_split_dns_domain_servers("example.com", &split), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_split_dns_installs_and_cleans_fips_without_replacing_foreign_files() {
        use super::system_resolver::{
            macos_magic_dns_store_commands, remove_macos_resolver, write_macos_resolver,
        };
        use std::fs;

        let directory =
            std::env::temp_dir().join(format!("nvpn-split-dns-{}", uuid::Uuid::new_v4()));
        let path = directory.join("fips");
        write_macos_resolver(&path, Ipv4Addr::LOCALHOST, 1053).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("nameserver 127.0.0.1\nport 1053\n"));
        write_macos_resolver(&path, Ipv4Addr::LOCALHOST, 1054).unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains("port 1054\n"));
        remove_macos_resolver(&path).unwrap();
        assert!(!path.exists());

        let foreign = "nameserver 192.0.2.53\n";
        fs::write(&path, foreign).unwrap();
        assert!(write_macos_resolver(&path, Ipv4Addr::LOCALHOST, 1053).is_err());
        remove_macos_resolver(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), foreign);
        fs::remove_file(&path).unwrap();
        let target = directory.join("foreign");
        fs::write(&target, foreign).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(write_macos_resolver(&path, Ipv4Addr::LOCALHOST, 1053).is_err());
        remove_macos_resolver(&path).unwrap();
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), foreign);
        fs::remove_dir_all(&directory).unwrap();

        let store_cmds = macos_magic_dns_store_commands(
            &[
                "fips".to_string(),
                "nvpn".to_string(),
                "corp.internal".to_string(),
            ],
            Ipv4Addr::LOCALHOST,
            1053,
        );
        assert!(store_cmds.contains("SupplementalMatchDomains * fips nvpn corp.internal"));
        assert!(store_cmds.contains("ServerPort # 1053"));
    }

    #[test]
    fn magic_dns_response_if_answered_returns_matching_record() {
        let mut records = HashMap::new();
        records.insert("fixture-peer.nvpn".to_string(), Ipv4Addr::new(10, 44, 1, 2));

        let response =
            build_magic_dns_response_if_handled(&dns_query("fixture-peer.nvpn"), &records)
                .expect("response");
        let parsed = Message::from_vec(&response).expect("parse response");

        assert_eq!(parsed.answers.len(), 1);
        assert!(response.windows(4).any(|window| window == [10, 44, 1, 2]));
    }

    #[test]
    fn magic_dns_response_if_answered_lets_unknown_names_fall_through() {
        let records = HashMap::new();

        assert!(build_magic_dns_response_if_handled(&dns_query("example.com"), &records).is_none());
    }

    #[test]
    fn magic_dns_server_failure_response_returns_servfail() {
        let response = super::build_magic_dns_server_failure_response(&dns_query("example.com"))
            .expect("response");
        let parsed = Message::from_vec(&response).expect("parse response");

        assert_eq!(parsed.response_code, ResponseCode::ServFail);
        assert!(parsed.answers.is_empty());
    }

    #[test]
    fn windows_nrpt_install_script_targets_suffix_and_nameserver() {
        let script = windows_install_nrpt_script("mesh.example", Ipv4Addr::LOCALHOST, 53)
            .expect("build windows nrpt install script");
        assert!(script.contains("Add-DnsClientNrptRule"));
        assert!(script.contains("mesh.example"));
        assert!(script.contains("127.0.0.1"));
    }

    #[test]
    fn windows_nrpt_uninstall_script_matches_suffix() {
        let script = windows_uninstall_nrpt_script("mesh.example");
        assert!(script.contains("Get-DnsClientNrptRule"));
        assert!(script.contains("Remove-DnsClientNrptRule"));
        assert!(script.contains("mesh.example"));
    }

    #[test]
    fn windows_nrpt_requires_port_53() {
        let error = windows_nameserver(Ipv4Addr::LOCALHOST, 1053)
            .expect_err("non-53 port should be rejected");
        assert!(error.to_string().contains("port 53"));
    }
}
