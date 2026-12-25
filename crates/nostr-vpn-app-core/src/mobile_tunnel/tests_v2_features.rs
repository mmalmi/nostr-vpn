#[test]
fn mobile_config_applies_custom_ips_network_dns_split_dns_and_approved_routes() {
    let mut app = AppConfig::generated();
    app.ensure_defaults();
    let own = app.own_nostr_pubkey_hex().expect("own pubkey");
    let dns_peer = nostr_sdk::prelude::Keys::generate().public_key().to_hex();
    let router_peer = nostr_sdk::prelude::Keys::generate().public_key().to_hex();
    let net_id = app.networks[0].id.clone();
    app.set_network_enabled(&net_id, true)
        .expect("enable network");

    app.add_participant_to_network(&net_id, &dns_peer)
        .expect("add dns peer");
    app.add_participant_to_network(&net_id, &router_peer)
        .expect("add router peer");
    app.set_network_member_tunnel_address(&net_id, &own, Some(Ipv4Addr::new(100, 64, 0, 1)))
        .expect("set own ip");
    app.set_network_member_tunnel_address(&net_id, &dns_peer, Some(Ipv4Addr::new(100, 64, 0, 53)))
        .expect("set dns ip");
    app.set_network_dns(&net_id, vec![dns_peer.clone()], true)
        .expect("set network dns");
    app.set_network_split_dns(
        &net_id,
        "corp.internal",
        vec![dns_peer.clone(), "172.31.99.53".to_string()],
    )
    .expect("set split dns");
    app.set_network_approved_route(&net_id, &router_peer, "172.31.99.0/24", true)
        .expect("approve route");

    app.node.accept_routes = true;
    let config = MobileTunnelConfig::from_app(&app).expect("mobile config");
    assert_eq!(config.local_address, "100.64.0.1/32");
    assert_eq!(config.network_dns_servers, vec![Ipv4Addr::new(100, 64, 0, 53)]);
    assert!(!config.network_dns_unavailable);
    assert_eq!(config.dns_match_domains, vec![String::new()]);
    assert!(config.route_targets.contains(&"100.64.0.53/32".to_string()));
    assert!(config.route_targets.contains(&"10.44.0.53/32".to_string()));
    assert!(config.route_targets.contains(&"172.31.99.0/24".to_string()));
    assert!(!config.route_targets.contains(&"10.44.0.0/16".to_string()));
    assert_eq!(
        config.split_dns.get("corp.internal"),
        Some(&vec![
            Ipv4Addr::new(100, 64, 0, 53),
            Ipv4Addr::new(172, 31, 99, 53),
        ])
    );

    // Disabling accept_routes omits approved subnet routes.
    app.node.accept_routes = false;
    let no_routes_config = MobileTunnelConfig::from_app(&app).expect("mobile config");
    assert!(!no_routes_config.route_targets.contains(&"172.31.99.0/24".to_string()));

    // Disabling global dns_override keeps split DNS domains in dns_match_domains.
    app.set_network_dns(&net_id, vec![dns_peer], false)
        .expect("disable dns override");
    let split_only = MobileTunnelConfig::from_app(&app).expect("mobile config");
    assert_eq!(split_only.network_dns_servers, Vec::<Ipv4Addr>::new());
    assert!(split_only.dns_match_domains.contains(&"nvpn".to_string()));
    assert!(split_only.dns_match_domains.contains(&"corp.internal".to_string()));
}
