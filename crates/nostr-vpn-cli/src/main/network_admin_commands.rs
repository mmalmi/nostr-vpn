#[derive(Debug, Clone, Args)]
struct AliasArgs {
    /// Device target: `self`, npub, hex pubkey, or existing alias. Omit to list aliases.
    target: Option<String>,
    /// New MagicDNS alias label (omit with --clear to remove).
    alias: Option<String>,
    /// Clear the target's MagicDNS alias.
    #[arg(long)]
    clear: bool,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    network_id: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Args)]
struct DnsArgs {
    #[command(subcommand)]
    command: DnsCommand,
}

#[derive(Debug, Clone, Subcommand)]
enum DnsCommand {
    /// Show active network DNS override and split DNS rules.
    Show {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Configure admin-selected network DNS servers and global override.
    Set {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Roster device(s) serving network DNS (self, alias, npub, or hex). Repeatable.
        #[arg(long = "node")]
        nodes: Vec<String>,
        /// Clear all configured network DNS nodes.
        #[arg(long)]
        clear_nodes: bool,
        /// Force non-server members to use the network DNS nodes (fail closed).
        #[arg(long = "override", num_args = 0..=1, default_missing_value = "true")]
        dns_override: Option<bool>,
        #[arg(long)]
        json: bool,
    },
    /// Add or replace a per-domain Split DNS route (e.g. corp.internal -> router or 10.0.0.2).
    SplitAdd {
        domain: String,
        /// One or more targets (member alias/npub/hex or IPv4 server address).
        #[arg(required = true)]
        targets: Vec<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a per-domain Split DNS rule.
    SplitRemove {
        domain: String,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
struct RouteArgs {
    #[command(subcommand)]
    command: RouteCommand,
}

#[derive(Debug, Clone, Subcommand)]
enum RouteCommand {
    /// Show approved subnet routes on the active network.
    Show {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Approve one or more non-default IPv4 subnet CIDRs for a member router.
    Approve {
        /// Member router (self, alias, npub, or hex).
        device: String,
        /// IPv4 CIDR(s) to approve (e.g. 172.31.99.0/24).
        #[arg(required = true)]
        cidrs: Vec<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Remove one or more approved IPv4 subnet CIDRs from a member router.
    Remove {
        /// Member router (self, alias, npub, or hex).
        device: String,
        /// IPv4 CIDR(s) to remove.
        #[arg(required = true)]
        cidrs: Vec<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
struct PolicyArgs {
    #[command(subcommand)]
    command: PolicyCommand,
}

#[derive(Debug, Clone, Subcommand)]
enum PolicyCommand {
    /// Show the active network access control policy.
    Show {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Apply a default-deny ACL policy from a TOML/JSON file (or --allow-all starter).
    Set {
        /// Policy file path (.toml or .json).
        file: Option<PathBuf>,
        /// Enable default-deny policy mode with an initial `* -> * *` grant.
        #[arg(long)]
        allow_all: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Explicitly clear the access policy (signs a v2 roster with no policy).
    Clear {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Validate a policy file against the active network without applying it.
    Check {
        file: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Explain whether a source member can reach a destination and service.
    Explain {
        #[arg(long)]
        src: String,
        #[arg(long)]
        dst: String,
        #[arg(long, default_value = "*")]
        service: String,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn resolve_member_selector(app: &AppConfig, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("self") {
        return app.own_nostr_pubkey_hex();
    }
    if let Ok(hex) = normalize_nostr_pubkey(trimmed) {
        return Ok(hex);
    }
    if let Some(resolved) = app.resolve_magic_dns_query(trimmed) {
        return Ok(resolved);
    }
    Err(anyhow!(
        "could not resolve device '{trimmed}' (expected self, npub, hex pubkey, or known alias)"
    ))
}

fn alias_to_pubkey_map(app: &AppConfig) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    if let Ok(own) = app.own_nostr_pubkey_hex() {
        map.insert("self".to_string(), own.clone());
        if let Some(alias) = app.self_magic_dns_label() {
            map.insert(alias.to_ascii_lowercase(), own);
        }
    }
    for member in app.active_network_signal_pubkeys_hex() {
        if let Some(alias) = app.peer_alias(&member) {
            map.insert(alias.to_ascii_lowercase(), member);
        }
    }
    map
}

fn run_alias_command(args: AliasArgs) -> Result<()> {
    let config_path = args.config.unwrap_or_else(default_config_path);
    let mut app = load_or_default_config(&config_path)?;
    if let Some(network_id) = args.network_id {
        app.set_active_network_id(&network_id)?;
    }

    let Some(target) = args.target else {
        let records = build_magic_dns_records(&app);
        let mut entries = std::collections::BTreeMap::new();
        if let Ok(own) = app.own_nostr_pubkey_hex()
            && let Some(alias) = app.self_magic_dns_label()
        {
            entries.insert(nostr_vpn_core::config::npub_for_pubkey_hex(&own), alias);
        }
        for member in app.active_network_signal_pubkeys_hex() {
            if let Some(alias) = app.peer_alias(&member) {
                entries.insert(nostr_vpn_core::config::npub_for_pubkey_hex(&member), alias);
            }
        }
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "magic_dns_suffix": app.magic_dns_suffix,
                    "active": !records.is_empty(),
                    "record_count": records.len(),
                    "aliases": entries,
                }))?
            );
        } else if entries.is_empty() {
            println!("magic_dns: inactive (no aliases configured)");
        } else {
            for (npub, alias) in entries {
                println!("{alias}.{} -> {npub}", app.magic_dns_suffix);
            }
        }
        return Ok(());
    };

    let target_hex = resolve_member_selector(&app, &target)?;
    if !args.clear && args.alias.is_none() {
        let current = app.peer_alias(&target_hex);
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "device": nostr_vpn_core::config::npub_for_pubkey_hex(&target_hex),
                    "alias": current,
                }))?
            );
        } else {
            println!("{}", current.as_deref().unwrap_or("(none)"));
        }
        return Ok(());
    }

    let previous_app = app.clone();
    let new_alias = if args.clear {
        ""
    } else {
        args.alias.as_deref().unwrap_or("")
    };
    let assigned = app.set_peer_alias(&target_hex, new_alias)?;
    app.ensure_defaults();
    save_config_and_reload_transactionally(&config_path, &previous_app, &app)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "device": nostr_vpn_core::config::npub_for_pubkey_hex(&target_hex),
                "alias": (!assigned.is_empty()).then_some(&assigned),
                "magic_dns_name": app.magic_dns_name_for_participant(&target_hex),
            }))?
        );
    } else if assigned.is_empty() {
        println!("cleared alias for {target_hex}");
    } else {
        println!(
            "alias={assigned} magic_dns={}",
            app.magic_dns_name_for_participant(&target_hex)
                .unwrap_or_else(|| assigned.clone())
        );
    }
    Ok(())
}

fn run_dns_command(args: DnsArgs) -> Result<()> {
    match args.command {
        DnsCommand::Show { config, json } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let app = load_config_read_only(&config_path)?;
            let daemon = daemon_status(&config_path)?;
            let daemon_peers = daemon
                .running
                .then(|| daemon.state.as_ref().map(|state| state.peers.as_slice()))
                .flatten();
            let status = network_dns_status_json(&app, daemon_peers);
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "network_dns: {}",
                    network_dns_status_text(&app, daemon_peers)
                );
                let split = app.effective_split_dns_servers();
                if split.is_empty() {
                    println!("split_dns: none");
                } else {
                    for (domain, servers) in split {
                        let list = servers
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ");
                        println!("split_dns.{domain}: {list}");
                    }
                }
            }
            Ok(())
        }
        DnsCommand::Set {
            config,
            nodes,
            clear_nodes,
            dns_override,
            json,
        } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let mut app = load_or_default_config(&config_path)?;
            let previous_app = app.clone();
            let network_id = app
                .active_network_opt()
                .ok_or_else(|| anyhow!("activate a network before changing network DNS"))?
                .id
                .clone();
            let (current_nodes, current_override) = app
                .network_by_id(&network_id)
                .map(|network| (network.dns_nodes.clone(), network.dns_override))
                .unwrap_or_default();
            let next_nodes = if clear_nodes {
                Vec::new()
            } else if !nodes.is_empty() {
                nodes
                    .iter()
                    .map(|raw| resolve_member_selector(&app, raw))
                    .collect::<Result<Vec<_>>>()?
            } else {
                current_nodes
            };
            let next_override = dns_override.unwrap_or(current_override);
            app.set_network_dns(&network_id, next_nodes, next_override)?;
            app.ensure_defaults();
            save_config_and_reload_transactionally(&config_path, &previous_app, &app)?;
            let status = network_dns_status_json(&app, None);
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("network_dns: {}", network_dns_status_text(&app, None));
            }
            Ok(())
        }
        DnsCommand::SplitAdd {
            domain,
            targets,
            config,
            json,
        } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let mut app = load_or_default_config(&config_path)?;
            let previous_app = app.clone();
            let network_id = app
                .active_network_opt()
                .ok_or_else(|| anyhow!("activate a network before configuring split DNS"))?
                .id
                .clone();
            let resolved_targets = targets
                .iter()
                .map(|target| {
                    if target.trim().parse::<Ipv4Addr>().is_ok() {
                        Ok(target.trim().to_string())
                    } else {
                        resolve_member_selector(&app, target)
                    }
                })
                .collect::<Result<Vec<_>>>()?;
            app.set_network_split_dns(&network_id, &domain, resolved_targets)?;
            app.ensure_defaults();
            save_config_and_reload_transactionally(&config_path, &previous_app, &app)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&app.active_network().split_dns)?
                );
            } else {
                println!("updated split DNS for {domain}");
            }
            Ok(())
        }
        DnsCommand::SplitRemove {
            domain,
            config,
            json,
        } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let mut app = load_or_default_config(&config_path)?;
            let previous_app = app.clone();
            let network_id = app
                .active_network_opt()
                .ok_or_else(|| anyhow!("activate a network before configuring split DNS"))?
                .id
                .clone();
            app.set_network_split_dns(&network_id, &domain, Vec::new())?;
            app.ensure_defaults();
            save_config_and_reload_transactionally(&config_path, &previous_app, &app)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&app.active_network().split_dns)?
                );
            } else {
                println!("removed split DNS for {domain}");
            }
            Ok(())
        }
    }
}

fn run_route_command(args: RouteArgs) -> Result<()> {
    match args.command {
        RouteCommand::Show { config, json } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let app = load_config_read_only(&config_path)?;
            let routes = app.active_network_approved_routes();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "accept_routes": app.node.accept_routes,
                        "approved_routes": routes,
                    }))?
                );
            } else if routes.is_empty() {
                println!("approved_routes: none (accept_routes={})", app.node.accept_routes);
            } else {
                println!("accept_routes: {}", app.node.accept_routes);
                for (member, cidrs) in routes {
                    let label = app
                        .peer_alias(&member)
                        .unwrap_or_else(|| nostr_vpn_core::config::npub_for_pubkey_hex(&member));
                    println!("  {label}: {}", cidrs.join(", "));
                }
            }
            Ok(())
        }
        RouteCommand::Approve {
            device,
            cidrs,
            config,
            json,
        } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let mut app = load_or_default_config(&config_path)?;
            let previous_app = app.clone();
            let network_id = app
                .active_network_opt()
                .ok_or_else(|| anyhow!("activate a network before approving subnet routes"))?
                .id
                .clone();
            let member = resolve_member_selector(&app, &device)?;
            for cidr in &cidrs {
                app.set_network_approved_route(&network_id, &member, cidr, true)?;
            }
            app.ensure_defaults();
            save_config_and_reload_transactionally(&config_path, &previous_app, &app)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&app.active_network_approved_routes())?
                );
            } else {
                println!("approved {} for {member}", cidrs.join(", "));
            }
            Ok(())
        }
        RouteCommand::Remove {
            device,
            cidrs,
            config,
            json,
        } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let mut app = load_or_default_config(&config_path)?;
            let previous_app = app.clone();
            let network_id = app
                .active_network_opt()
                .ok_or_else(|| anyhow!("activate a network before editing subnet routes"))?
                .id
                .clone();
            let member = resolve_member_selector(&app, &device)?;
            for cidr in &cidrs {
                app.set_network_approved_route(&network_id, &member, cidr, false)?;
            }
            app.ensure_defaults();
            save_config_and_reload_transactionally(&config_path, &previous_app, &app)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&app.active_network_approved_routes())?
                );
            } else {
                println!("removed {} for {member}", cidrs.join(", "));
            }
            Ok(())
        }
    }
}

fn run_policy_command(args: PolicyArgs) -> Result<()> {
    use nostr_vpn_core::config::{NetworkPolicy, PolicyQueryTarget, parse_policy_document};

    match args.command {
        PolicyCommand::Show { config, json } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let app = load_config_read_only(&config_path)?;
            let policy = app.active_network_policy();
            if json {
                println!("{}", serde_json::to_string_pretty(&policy)?);
            } else if let Some(policy) = policy {
                println!("policy: deny (default-deny, {} groups, {} grants)", policy.groups.len(), policy.grants.len());
                for (name, members) in &policy.groups {
                    println!("  group:{name} = {}", members.join(", "));
                }
                for (index, grant) in policy.grants.iter().enumerate() {
                    println!(
                        "  grant[{index}]: {} -> {} [{}]",
                        grant.src,
                        grant.dst,
                        grant.services.join(";")
                    );
                }
            } else {
                println!("policy: off (allow all roster members)");
            }
            Ok(())
        }
        PolicyCommand::Set {
            file,
            allow_all,
            config,
            json,
        } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let mut app = load_or_default_config(&config_path)?;
            let previous_app = app.clone();
            let network_id = app
                .active_network_opt()
                .ok_or_else(|| anyhow!("activate a network before setting access policy"))?
                .id
                .clone();
            let policy = if allow_all {
                NetworkPolicy::allow_all()
            } else {
                let path = file.ok_or_else(|| anyhow!("provide a policy file or --allow-all"))?;
                let raw = fs::read_to_string(&path)
                    .with_context(|| format!("failed to read policy file {}", path.display()))?;
                parse_policy_document(&raw, &alias_to_pubkey_map(&app))?
            };
            app.set_network_policy(&network_id, Some(policy))?;
            app.ensure_defaults();
            save_config_and_reload_transactionally(&config_path, &previous_app, &app)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&app.active_network_policy())?
                );
            } else {
                let count = app
                    .active_network_policy()
                    .map(|p| p.grants.len())
                    .unwrap_or(0);
                println!("policy: deny ({count} grants applied)");
            }
            Ok(())
        }
        PolicyCommand::Clear { config, json } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let mut app = load_or_default_config(&config_path)?;
            let previous_app = app.clone();
            let network_id = app
                .active_network_opt()
                .ok_or_else(|| anyhow!("activate a network before clearing access policy"))?
                .id
                .clone();
            app.set_network_policy(&network_id, None)?;
            app.ensure_defaults();
            save_config_and_reload_transactionally(&config_path, &previous_app, &app)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&json!({ "policy": null }))?);
            } else {
                println!("policy: cleared (allow all roster members)");
            }
            Ok(())
        }
        PolicyCommand::Check { file, config } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let app = load_config_read_only(&config_path)?;
            let raw = fs::read_to_string(&file)
                .with_context(|| format!("failed to read policy file {}", file.display()))?;
            let parsed = parse_policy_document(&raw, &alias_to_pubkey_map(&app))?;
            let members = app.active_network_signal_pubkeys_hex();
            let validated = parsed.normalize_and_validate(&members)?;
            println!(
                "valid policy: {} groups, {} grants",
                validated.groups.len(),
                validated.grants.len()
            );
            Ok(())
        }
        PolicyCommand::Explain {
            src,
            dst,
            service,
            config,
            json,
        } => {
            let config_path = config.unwrap_or_else(default_config_path);
            let app = load_config_read_only(&config_path)?;
            let src_hex = resolve_member_selector(&app, &src)?;
            let target = if dst.trim().eq_ignore_ascii_case("internet") {
                PolicyQueryTarget::Internet
            } else if let Ok(ip) = dst.trim().parse::<Ipv4Addr>() {
                PolicyQueryTarget::SubnetIp(ip)
            } else {
                PolicyQueryTarget::Member(resolve_member_selector(&app, &dst)?)
            };
            let query_service = parse_policy_explain_service(&service)?;
            let (allowed, reason) = match app.active_network_policy() {
                None => (true, "allowed (no access policy configured)".to_string()),
                Some(policy) => {
                    let outcome = policy.explain(&src_hex, &target, &query_service);
                    (outcome.allowed, outcome.reason)
                }
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "allowed": allowed,
                        "reason": reason,
                    }))?
                );
            } else {
                println!("{}: {reason}", if allowed { "ALLOW" } else { "DENY" });
            }
            Ok(())
        }
    }
}

fn parse_policy_explain_service(raw: &str) -> Result<nostr_vpn_core::config::PolicyQueryService> {
    use nostr_vpn_core::config::PolicyQueryService;
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed == "*" {
        return Ok(PolicyQueryService::All);
    }
    if trimmed == "icmp" {
        return Ok(PolicyQueryService::Icmp);
    }
    let Some((proto, port_raw)) = trimmed.split_once(':') else {
        return Err(anyhow!("invalid service '{raw}' (expected *, icmp, tcp:<port>, or udp:<port>)"));
    };
    let port: u16 = port_raw
        .parse()
        .map_err(|_| anyhow!("invalid port '{port_raw}' in '{raw}'"))?;
    if port == 0 {
        return Err(anyhow!("port 0 is invalid"));
    }
    match proto {
        "tcp" => Ok(PolicyQueryService::Tcp(port)),
        "udp" => Ok(PolicyQueryService::Udp(port)),
        _ => Err(anyhow!("unsupported protocol '{proto}'")),
    }
}

fn magic_dns_status_json(app: &AppConfig) -> serde_json::Value {
    let records = build_magic_dns_records(app);
    let reason = if !app.active_network_has_confirmed_local_identity() {
        Some("waiting for network approval")
    } else if records.is_empty() {
        Some("no aliases configured")
    } else {
        None
    };
    json!({
        "suffix": app.magic_dns_suffix,
        "active": !records.is_empty(),
        "record_count": records.len(),
        "reason": reason,
    })
}

fn network_dns_status_json(
    app: &AppConfig,
    daemon_peers: Option<&[DaemonPeerState]>,
) -> serde_json::Value {
    use nostr_vpn_core::config::NetworkDnsRoute;

    let Some(network) = app.active_network_opt() else {
        return json!({
            "nodes": [],
            "override": false,
            "enforced": false,
            "split_dns": {},
        });
    };
    let route = app.network_dns_route();
    let nameservers: Vec<String> = match &route {
        NetworkDnsRoute::Nameservers(ips) => ips.iter().map(ToString::to_string).collect(),
        _ => Vec::new(),
    };
    let reachable_count = daemon_peers.map(|peers| {
        network
            .dns_nodes
            .iter()
            .filter(|node| {
                peers
                    .iter()
                    .any(|peer| &peer.participant_pubkey == *node && peer.reachable)
            })
            .count()
    });
    let role = match route {
        NetworkDnsRoute::ServesNetwork => "nameserver",
        _ => "client",
    };
    let split_dns = app
        .effective_split_dns_servers()
        .into_iter()
        .map(|(domain, ips)| {
            (
                domain,
                ips.into_iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    json!({
        "nodes": network.dns_nodes,
        "nameserver_ips": nameservers,
        "override": network.dns_override,
        "role": role,
        "enforced": matches!(route, NetworkDnsRoute::Nameservers(_) | NetworkDnsRoute::Unavailable),
        "unavailable": route == NetworkDnsRoute::Unavailable,
        "reachable_count": reachable_count,
        "split_dns": split_dns,
    })
}

fn network_dns_status_text(
    app: &AppConfig,
    daemon_peers: Option<&[DaemonPeerState]>,
) -> String {
    use nostr_vpn_core::config::NetworkDnsRoute;

    let Some(network) = app.active_network_opt() else {
        return "none".to_string();
    };
    match app.network_dns_route() {
        NetworkDnsRoute::Unavailable => {
            "override=on NO USABLE NAMESERVER (DNS fails closed)".to_string()
        }
        NetworkDnsRoute::ServesNetwork => "this device serves network DNS".to_string(),
        NetworkDnsRoute::Off => {
            if network.dns_nodes.is_empty() {
                "none".to_string()
            } else {
                format!("{} node(s) selected, override=off", network.dns_nodes.len())
            }
        }
        NetworkDnsRoute::Nameservers(ips) => {
            let list = ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let reachable = daemon_peers.map(|peers| {
                network
                    .dns_nodes
                    .iter()
                    .filter(|node| {
                        peers
                            .iter()
                            .any(|peer| &peer.participant_pubkey == *node && peer.reachable)
                    })
                    .count()
            });
            match reachable {
                Some(0) => format!("{list} override=on UNREACHABLE (DNS fails closed)"),
                Some(count) => format!("{list} override=on ({count}/{} reachable)", ips.len()),
                None => format!("{list} override=on"),
            }
        }
    }
}
