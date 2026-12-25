use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use nostr_sdk::prelude::{Keys, ToBech32};
use nostr_vpn_core::config::AppConfig;
use serde_json::Value;

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "nvpn-network-admin-v2-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_nvpn(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_nvpn"))
        .args(args)
        .output()
        .expect("run nvpn")
}

#[test]
fn cli_admin_commands_manage_aliases_member_ip_dns_routes_policy_and_status_json() {
    let dir = TestDir::new();
    let config_path = dir.path().join("config.toml");
    let config_arg = config_path.to_str().expect("utf8 path");

    let mut config = AppConfig::generated();
    config.ensure_defaults();
    let peer_keys = Keys::generate();
    let peer_npub = peer_keys.public_key().to_bech32().expect("npub");
    let net_id = config.networks[0].id.clone();
    config
        .set_network_enabled(&net_id, true)
        .expect("enable network");
    config
        .add_participant_to_network(&net_id, &peer_npub)
        .expect("add peer");
    config.save(&config_path).expect("save config");

    // nvpn alias set & list (#71)
    let out = run_nvpn(&["alias", &peer_npub, "dnsbox", "--config", config_arg]);
    assert!(
        out.status.success(),
        "alias set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_nvpn(&["alias", "--config", config_arg]);
    assert!(out.status.success());
    let alias_list = String::from_utf8_lossy(&out.stdout);
    assert!(
        alias_list.contains("dnsbox"),
        "expected dnsbox in alias list, got stdout={alias_list:?} stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    // nvpn set --member-ip & --accept-routes (#159 / #191)
    let member_ip_arg = format!("{peer_npub}=100.64.0.53");
    let out = run_nvpn(&[
        "set",
        "--config",
        config_arg,
        "--member-ip",
        &member_ip_arg,
        "--accept-routes",
        "true",
    ]);
    assert!(
        out.status.success(),
        "set --member-ip failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // nvpn dns set, override, split-add & show (#56)
    let out = run_nvpn(&[
        "dns",
        "set",
        "--node",
        "dnsbox",
        "--override",
        "--config",
        config_arg,
    ]);
    assert!(
        out.status.success(),
        "dns set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_nvpn(&[
        "dns",
        "split-add",
        "corp.internal",
        "dnsbox",
        "10.20.0.53",
        "--config",
        config_arg,
    ]);
    assert!(
        out.status.success(),
        "dns split-add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // nvpn route approve & show (#191)
    let out = run_nvpn(&[
        "route",
        "approve",
        "dnsbox",
        "172.31.99.0/24",
        "--config",
        config_arg,
    ]);
    assert!(
        out.status.success(),
        "route approve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_nvpn(&["route", "show", "--config", config_arg]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("172.31.99.0/24"));

    // nvpn policy set, explain, show, clear (#9)
    let policy_path = dir.path().join("policy.toml");
    fs::write(
        &policy_path,
        r#"
[groups]
servers = ["dnsbox"]

[[grants]]
src = "*"
dst = "group:servers"
services = ["udp:53", "tcp:443"]
"#,
    )
    .expect("write policy");
    let out = run_nvpn(&[
        "policy",
        "set",
        policy_path.to_str().expect("utf8"),
        "--config",
        config_arg,
    ]);
    assert!(
        out.status.success(),
        "policy set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_nvpn(&[
        "policy",
        "explain",
        "--src",
        "dnsbox",
        "--dst",
        "dnsbox",
        "--service",
        "udp:53",
        "--config",
        config_arg,
    ]);
    assert!(
        out.status.success(),
        "policy explain failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ALLOW"));

    let out = run_nvpn(&[
        "policy",
        "explain",
        "--src",
        "dnsbox",
        "--dst",
        "dnsbox",
        "--service",
        "tcp:22",
        "--config",
        config_arg,
    ]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("DENY"));

    // nvpn status --json reports MagicDNS status, network DNS, and policy summary
    let out = run_nvpn(&[
        "status",
        "--config",
        config_arg,
        "--discover-secs",
        "0",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "status --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status: Value = serde_json::from_slice(&out.stdout).expect("parse status json");
    assert!(
        status.get("magic_dns").is_some(),
        "missing magic_dns in status json"
    );
    assert_eq!(status["network_dns"]["override"], true);
    assert_eq!(
        status["network_dns"]["split_dns"]["corp.internal"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(status["policy"]["grants"].as_array().map(Vec::len), Some(1));
    assert_eq!(status["accept_routes"], true);
    assert_eq!(
        status["approved_routes"]
            .as_object()
            .map(serde_json::Map::len),
        Some(1)
    );

    // Clear policy and verify
    let out = run_nvpn(&["policy", "clear", "--config", config_arg]);
    assert!(
        out.status.success(),
        "policy clear failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reloaded = AppConfig::load(&config_path).expect("reload config");
    assert!(reloaded.networks[0].policy.is_none());
    assert_eq!(reloaded.networks[0].min_roster_version, 2);
}
