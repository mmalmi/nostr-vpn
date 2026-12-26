#[test]
#[allow(clippy::too_many_lines)]
fn network_control_actions_update_ip_dns_split_dns_routes_and_policy() {
    let dir = std::env::temp_dir().join(format!(
        "nvpn-ffi-network-controls-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create tempdir");
    let config_path = dir.join("config.toml");
    let mut runtime = NativeAppRuntime::new_with_config_path(config_path, "test".into(), None)
        .expect("runtime");
    runtime.mobile_runtime = true;

    let dns_peer = nostr_sdk::prelude::Keys::generate().public_key().to_hex();
    let dns_peer_npub = npub_for_pubkey_hex(&dns_peer);
    let router_peer = nostr_sdk::prelude::Keys::generate().public_key().to_hex();
    let router_peer_npub = npub_for_pubkey_hex(&router_peer);

    runtime.dispatch(NativeAppAction::AddNetwork {
        name: "Corp".to_string(),
    });
    assert!(
        runtime.last_error.is_empty(),
        "add network: {}",
        runtime.last_error
    );
    let network_id = runtime.config.networks[0].id.clone();

    runtime.dispatch(NativeAppAction::AddParticipant {
        network_id: network_id.clone(),
        npub: dns_peer_npub.clone(),
        alias: Some("dnsbox".to_string()),
    });
    assert!(
        runtime.last_error.is_empty(),
        "add dns_peer: {}",
        runtime.last_error
    );
    runtime.dispatch(NativeAppAction::AddParticipant {
        network_id: network_id.clone(),
        npub: router_peer_npub.clone(),
        alias: Some("router".to_string()),
    });
    assert!(
        runtime.last_error.is_empty(),
        "add router_peer: {}",
        runtime.last_error
    );

    // Custom tunnel IP assignment and reset.
    runtime.dispatch(NativeAppAction::SetParticipantTunnelAddress {
        network_id: network_id.clone(),
        npub: dns_peer_npub.clone(),
        address: "100.64.0.10".to_string(),
    });
    assert!(
        runtime.last_error.is_empty(),
        "set custom ip: {}",
        runtime.last_error
    );
    let state = runtime.state();
    let dns_state = state.networks[0]
        .participants
        .iter()
        .find(|p| p.npub == dns_peer_npub)
        .expect("dns_peer in state");
    assert_eq!(dns_state.custom_tunnel_ip, "100.64.0.10");
    assert_eq!(dns_state.tunnel_ip, "100.64.0.10/32");

    // Reject reserved MagicDNS IP.
    runtime.dispatch(NativeAppAction::SetParticipantTunnelAddress {
        network_id: network_id.clone(),
        npub: router_peer_npub.clone(),
        address: "10.44.0.53".to_string(),
    });
    assert!(
        !runtime.last_error.is_empty(),
        "reserved magic dns IP must fail"
    );

    // Network DNS primary + backup + override.
    runtime.dispatch(NativeAppAction::SetNetworkDns {
        network_id: network_id.clone(),
        dns_node_npubs: vec![dns_peer_npub.clone(), router_peer_npub.clone()],
        dns_override: true,
    });
    assert!(
        runtime.last_error.is_empty(),
        "set dns: {}",
        runtime.last_error
    );
    let state = runtime.state();
    assert!(state.networks[0].dns_override);
    assert_eq!(
        state.networks[0].dns_node_npubs,
        vec![dns_peer_npub.clone(), router_peer_npub.clone()]
    );
    assert!(
        state.networks[0]
            .participants
            .iter()
            .find(|p| p.npub == dns_peer_npub)
            .expect("dns_peer")
            .serves_network_dns
    );
    assert!(
        state.networks[0]
            .participants
            .iter()
            .find(|p| p.npub == router_peer_npub)
            .expect("router_peer")
            .serves_network_dns_backup
    );
    assert!(state.networks[0].dns_status_text.contains("dnsbox"));

    // Split DNS with alias resolution + IP literal + removal.
    runtime.dispatch(NativeAppAction::SetNetworkSplitDns {
        network_id: network_id.clone(),
        domain: "corp.internal".to_string(),
        targets: vec!["dnsbox".to_string(), "10.20.0.53".to_string()],
    });
    assert!(
        runtime.last_error.is_empty(),
        "set split dns: {}",
        runtime.last_error
    );
    let state = runtime.state();
    assert_eq!(state.networks[0].split_dns_rules.len(), 1);
    assert_eq!(state.networks[0].split_dns_rules[0].domain, "corp.internal");
    assert_eq!(
        state.networks[0].split_dns_rules[0].targets,
        vec![dns_peer_npub, "10.20.0.53".to_string()]
    );

    runtime.dispatch(NativeAppAction::SetNetworkSplitDns {
        network_id: network_id.clone(),
        domain: "corp.internal".to_string(),
        targets: Vec::new(),
    });
    assert!(
        runtime.last_error.is_empty(),
        "remove split dns: {}",
        runtime.last_error
    );
    assert_eq!(runtime.state().networks[0].split_dns_rules, Vec::new());

    // Approved subnet routes.
    runtime.dispatch(NativeAppAction::SetNetworkApprovedRoute {
        network_id: network_id.clone(),
        npub: router_peer_npub.clone(),
        cidr: "172.31.99.0/24".to_string(),
        approved: true,
    });
    assert!(
        runtime.last_error.is_empty(),
        "approve route: {}",
        runtime.last_error
    );
    let state = runtime.state();
    let router_state = state.networks[0]
        .participants
        .iter()
        .find(|p| p.npub == router_peer_npub)
        .expect("router_peer");
    assert_eq!(
        router_state.approved_routes,
        vec!["172.31.99.0/24".to_string()]
    );

    // Accept routes toggle.
    runtime.dispatch(NativeAppAction::UpdateSettings {
        patch: SettingsPatch {
            accept_routes: Some(false),
            ..SettingsPatch::default()
        },
    });
    assert!(
        runtime.last_error.is_empty(),
        "accept routes: {}",
        runtime.last_error
    );
    assert!(!runtime.state().accept_routes);

    // Access policy TOML round-trip and clear.
    let policy_toml = r#"
[groups]
servers = ["dnsbox", "router"]

[[grants]]
src = "*"
dst = "group:servers"
services = ["tcp:443", "udp:53"]
"#;
    runtime.dispatch(NativeAppAction::SetNetworkPolicyToml {
        network_id: network_id.clone(),
        policy_toml: policy_toml.to_string(),
    });
    assert!(
        runtime.last_error.is_empty(),
        "set policy: {}",
        runtime.last_error
    );
    let state = runtime.state();
    assert!(state.networks[0].policy_enabled);
    assert!(state.networks[0].policy_summary_text.contains("1 group"));
    assert!(state.networks[0].policy_summary_text.contains("1 rule"));
    assert!(state.networks[0].policy_toml.contains("servers"));

    runtime.dispatch(NativeAppAction::SetNetworkPolicyToml {
        network_id,
        policy_toml: String::new(),
    });
    assert!(
        runtime.last_error.is_empty(),
        "clear policy: {}",
        runtime.last_error
    );
    let state = runtime.state();
    assert!(!state.networks[0].policy_enabled);

    // The starter rules save unedited and keep the admin connected.
    let example = state.networks[0].policy_example_toml.clone();
    runtime.dispatch(NativeAppAction::SetNetworkPolicyToml {
        network_id: state.networks[0].id.clone(),
        policy_toml: example,
    });
    assert!(
        runtime.last_error.is_empty(),
        "save starter policy: {}",
        runtime.last_error
    );
    let own_pubkey = runtime.config.own_nostr_pubkey_hex().expect("own pubkey");
    let policy = runtime.config.networks[0]
        .policy
        .as_ref()
        .expect("starter policy");
    assert_eq!(policy.groups["admins"], vec![own_pubkey]);
    assert_eq!(policy.grants.len(), 1);
    assert_eq!(policy.grants[0].dst, "*");
    assert!(runtime.state().networks[0].policy_example_toml.is_empty());
    let _ = fs::remove_dir_all(&dir);
}
