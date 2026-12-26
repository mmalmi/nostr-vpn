impl NativeAppRuntime {
    fn network_states(
        &self,
        own_pubkey_hex: &str,
        vpn_active: bool,
        join_request_link: &str,
    ) -> Vec<NativeNetworkState> {
        self.config
            .networks
            .iter()
            .map(|network| self.network_state(network, own_pubkey_hex, vpn_active, join_request_link))
            .collect()
    }

    fn exit_node_ui_status(
        &self,
        vpn_enabled: bool,
        vpn_active: bool,
        daemon_state: Option<&DaemonRuntimeState>,
        active_network: &NetworkConfig,
        paid_route_market: &NativePaidRouteMarketState,
    ) -> ExitNodeUiStatus {
        if vpn_enabled
            && self.config.internet_source == InternetSource::PaidAutomatic
            && let Some((payment_status, needs_attention)) = self.pending_paid_route_funding_status()
        {
            let blocked = self.config.exit_node_leak_protection;
            return ExitNodeUiStatus {
                active: false,
                blocked,
                needs_attention,
                text: if blocked {
                    format!("Automatic paid exit · {payment_status} · Internet paused by nvpn to prevent leaks")
                } else {
                    format!("Automatic paid exit · {payment_status}")
                },
            };
        }
        let selected_exit_node = self.config.exit_node.trim();
        if !selected_exit_node.is_empty() {
            let source = match self.config.internet_source {
                InternetSource::PaidAutomatic => "Automatic paid exit",
                InternetSource::PaidManual => "Manual paid exit",
                InternetSource::WireGuard => "WireGuard exit",
                InternetSource::Direct | InternetSource::PrivateVpn => "Private exit",
            };
            let selected_peer = daemon_state.and_then(|state| {
                state
                    .peers
                    .iter()
                    .find(|peer| peer.participant_pubkey == selected_exit_node)
            });
            let paid_exit = matches!(
                self.config.internet_source,
                InternetSource::PaidAutomatic | InternetSource::PaidManual
            );
            let name = if paid_exit {
                paid_exit_provider_display_name(paid_route_market, selected_exit_node)
            } else {
                exit_node_display_name(&self.config, active_network, selected_exit_node)
            };
            let active_paid_exit_ip = paid_exit
                .then(|| self.active_paid_route_exit_ip(selected_exit_node))
                .flatten();
            // Admission and a successful exit probe are not enough if
            // the selected seller has since disconnected.
            let selected_exit_active = vpn_active && selected_peer.is_some_and(|peer| {
                peer.reachable && if paid_exit {
                    active_paid_exit_ip.is_some() && daemon_state
                        .and_then(|state| state.tunnel_exit_peer.as_deref()) == Some(selected_exit_node)
                } else {
                    peer_offers_exit_node(&peer.advertised_routes)
                }
            });
            let blocked =
                self.config.exit_node_leak_protection && vpn_enabled && !selected_exit_active;
            let text = if blocked {
                let paid_error = paid_exit.then(|| self.selected_paid_route_error()).flatten();
                let reason = paid_error.as_deref()
                    .or_else(|| selected_peer.and_then(|peer| peer.error.as_deref()).filter(|error| !error.is_empty()));
                let progress = reason.map_or_else(|| {
                    if selected_peer.is_some_and(|peer| peer.reachable) {
                        format!("Checking internet access through {name}")
                    } else {
                        format!("Connecting to {name}")
                    }
                }, |reason| format!("{name} · {reason}"));
                format!("{source} · {progress} · Internet paused by nvpn to prevent leaks")
            } else if selected_exit_active {
                let realized_exit_ip = active_paid_exit_ip.unwrap_or_default();
                if realized_exit_ip.is_empty() {
                    format!("{source} · {name} · Connected")
                } else {
                    let connected = if self.config.internet_source == InternetSource::PaidAutomatic {
                        "Active"
                    } else {
                        "Connected"
                    };
                    format!("{source} · {name} · {realized_exit_ip} · {connected}")
                }
            } else if self.config.internet_source == InternetSource::PaidAutomatic {
                format!("{source} · Selected {name} · Connecting")
            } else {
                format!("{source} · {name} · Pending")
            };
            return ExitNodeUiStatus {
                needs_attention: blocked,
                active: selected_exit_active,
                blocked,
                text,
            };
        }

        self.unselected_exit_ui_status(vpn_enabled, vpn_active, daemon_state)
    }

    fn unselected_exit_ui_status(&self, vpn_enabled: bool, vpn_active: bool, daemon_state: Option<&DaemonRuntimeState>) -> ExitNodeUiStatus {
        let pending_source = match self.config.internet_source {
            InternetSource::PrivateVpn => Some("Private exit"),
            InternetSource::PaidAutomatic => Some("Automatic paid exit"),
            InternetSource::PaidManual => Some("Manual paid exit"),
            InternetSource::Direct | InternetSource::WireGuard => None,
        };
        if let Some(source) = pending_source {
            let blocked = self.config.exit_node_leak_protection && vpn_enabled;
            return ExitNodeUiStatus {
                active: false,
                blocked,
                needs_attention: blocked,
                text: if blocked {
                    format!("{source} · Selecting provider · Internet paused by nvpn to prevent leaks")
                } else if self.config.internet_source == InternetSource::PaidAutomatic {
                    format!("{source} · Selecting provider")
                } else {
                    format!("{source} · Pending")
                },
            };
        }

        if self.config.internet_source == InternetSource::WireGuard {
            let wireguard_exit_active = vpn_active
                && self.config.wireguard_exit.configured()
                && daemon_state.is_some_and(|state| state.wireguard_exit_ready);
            let blocked =
                self.config.exit_node_leak_protection && vpn_enabled && !wireguard_exit_active;
            let text = if blocked {
                "WireGuard exit · Connecting · Internet paused by nvpn to prevent leaks".to_string()
            } else if wireguard_exit_active {
                "WireGuard exit · Connected".to_string()
            } else {
                "WireGuard exit · Pending".to_string()
            };
            return ExitNodeUiStatus {
                needs_attention: blocked,
                active: wireguard_exit_active,
                blocked,
                text,
            };
        }

        ExitNodeUiStatus {
            text: "Direct internet".to_string(),
            ..ExitNodeUiStatus::default()
        }
    }

    fn split_dns_rule_states(&self, network: &NetworkConfig) -> Vec<NativeSplitDnsRuleState> {
        network
            .split_dns
            .iter()
            .map(|(domain, targets)| {
                let wire_targets = targets
                    .iter()
                    .map(|target| {
                        if target.parse::<Ipv4Addr>().is_ok() {
                            target.clone()
                        } else {
                            normalize_nostr_pubkey(target)
                                .map_or_else(|_| target.clone(), |hex| npub_for_pubkey_hex(&hex))
                        }
                    })
                    .collect::<Vec<_>>();
                let display_targets = targets
                    .iter()
                    .map(|target| {
                        if target.parse::<Ipv4Addr>().is_ok() {
                            target.clone()
                        } else {
                            normalize_nostr_pubkey(target).map_or_else(
                                |_| target.clone(),
                                |hex| exit_node_display_name(&self.config, network, &hex),
                            )
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                NativeSplitDnsRuleState {
                    domain: domain.clone(),
                    targets: wire_targets,
                    display_targets,
                }
            })
            .collect()
    }

    fn network_state(
        &self,
        network: &NetworkConfig,
        own_pubkey_hex: &str,
        vpn_active: bool,
        join_request_link: &str,
    ) -> NativeNetworkState {
        let mut admins = network
            .admins
            .iter()
            .map(|admin| npub_for_pubkey_hex(admin))
            .collect::<Vec<_>>();
        admins.sort();
        admins.dedup();
        let mut participant_keys = network.devices.clone();
        participant_keys.extend(network.admins.iter().cloned());
        participant_keys.sort();
        participant_keys.dedup();
        if !own_pubkey_hex.is_empty()
            && !participant_keys.iter().any(|value| value == own_pubkey_hex)
        {
            participant_keys.push(own_pubkey_hex.to_string());
        }
        let pending_confirmations = nostr_vpn_core::join_delivery::pending_join_confirmations(
            &self.config_path,
            &normalize_runtime_network_id(&network.network_id),
        );
        let participants = participant_keys
            .iter()
            .map(|participant| {
                self.participant_state(
                    participant,
                    network,
                    own_pubkey_hex,
                    vpn_active,
                    pending_confirmations.contains(participant),
                )
            })
            .collect::<Vec<_>>();
        let online_count = participants
            .iter()
            .filter(|participant| participant.reachable && participant.roster_accepted)
            .count() as u64;
        let expected_count = participants.len() as u64;
        let dns_node_npubs = network
            .dns_nodes
            .iter()
            .map(|node| npub_for_pubkey_hex(node))
            .collect::<Vec<_>>();
        let local_is_dns_node = !own_pubkey_hex.is_empty()
            && network.dns_nodes.iter().any(|node| node == own_pubkey_hex);
        let (dns_status_text, dns_blocked) =
            self.network_dns_ui_status(network, own_pubkey_hex, vpn_active, &participants);
        let split_dns_rules = self.split_dns_rule_states(network);
        let (policy_enabled, policy_summary_text, policy_toml) =
            self.network_policy_ui_fields(network);
        let local_is_admin = self.config.is_network_admin(&network.id, own_pubkey_hex);
        let policy_example_toml = if local_is_admin && !policy_enabled {
            self.network_policy_example_toml(network)
        } else {
            String::new()
        };
        NativeNetworkState {
            id: network.id.clone(),
            name: network.name.clone(),
            enabled: network.enabled,
            network_id: normalize_runtime_network_id(&network.network_id),
            local_is_admin,
            join_requests_enabled: network.listen_for_join_requests,
            join_request_admin_npub: if network.join_request_admin.is_empty() {
                String::new()
            } else {
                npub_for_pubkey_hex(&network.join_request_admin)
            },
            admin_npubs: admins.clone(),
            outbound_join_request: network
                .outbound_join_request
                .as_ref()
                .map(native_outbound_join_request),
            join_request_qr_code_or_link: join_request_link.to_string(),
            inbound_join_requests: network
                .inbound_join_requests
                .iter()
                .map(native_inbound_join_request)
                .collect(),
            online_count,
            expected_count,
            admins,
            participants,
            dns_node_npubs,
            dns_override: network.dns_override,
            local_is_dns_node,
            dns_status_text,
            dns_blocked,
            split_dns_rules,
            policy_enabled,
            policy_summary_text,
            policy_toml,
            policy_example_toml,
        }
    }

    fn network_dns_ui_status(
        &self,
        network: &NetworkConfig,
        own_pubkey_hex: &str,
        vpn_active: bool,
        participants: &[NativeParticipantState],
    ) -> (String, bool) {
        if let Some(index) = network
            .dns_nodes
            .iter()
            .position(|node| !own_pubkey_hex.is_empty() && node == own_pubkey_hex)
        {
            let text = if index == 0 {
                "This device serves network DNS".to_string()
            } else {
                "This device serves backup network DNS".to_string()
            };
            return (text, false);
        }
        let Some(primary_hex) = network.dns_nodes.first() else {
            if network.dns_override {
                return (
                    "Network DNS unavailable — lookups paused".to_string(),
                    true,
                );
            }
            return (String::new(), false);
        };
        let primary_name = exit_node_display_name(&self.config, network, primary_hex);
        let backup_suffix = if network.dns_nodes.len() > 1 {
            format!(" (+{} backup)", network.dns_nodes.len() - 1)
        } else {
            String::new()
        };
        if !network.dns_override {
            return (
                format!("DNS server: {primary_name}{backup_suffix} (override off)"),
                false,
            );
        }
        if vpn_active {
            let any_reachable = network.dns_nodes.iter().any(|node| {
                participants
                    .iter()
                    .any(|participant| participant.pubkey_hex == *node && participant.reachable)
            });
            if !any_reachable {
                return (
                    format!("Network DNS offline ({primary_name}) — lookups paused"),
                    true,
                );
            }
        }
        (format!("DNS via {primary_name}{backup_suffix}"), false)
    }

    fn network_policy_ui_fields(&self, network: &NetworkConfig) -> (bool, String, String) {
        let Some(policy) = network.policy.as_ref() else {
            return (false, "Allow all (no access rules)".to_string(), String::new());
        };
        let summary = format!(
            "Restricted · {} {} · {} {}",
            policy.groups.len(),
            if policy.groups.len() == 1 {
                "group"
            } else {
                "groups"
            },
            policy.grants.len(),
            if policy.grants.len() == 1 {
                "rule"
            } else {
                "rules"
            }
        );
        let display_policy = self.policy_with_display_selectors(policy);
        let toml_text = toml::to_string_pretty(&display_policy).unwrap_or_default();
        (true, summary, toml_text)
    }

    fn network_policy_example_toml(&self, network: &NetworkConfig) -> String {
        let example = NetworkPolicy {
            groups: [("admins".to_string(), network.admins.clone())].into(),
            grants: vec![NetworkPolicyGrant {
                src: "group:admins".to_string(),
                dst: "*".to_string(),
                services: vec!["*".to_string()],
            }],
        };
        let rules =
            toml::to_string_pretty(&self.policy_with_display_selectors(&example)).unwrap_or_default();
        format!("# Admins can reach every device. Add a grant for anything else.\n{rules}")
    }

    fn policy_with_display_selectors(&self, policy: &NetworkPolicy) -> NetworkPolicy {
        let mut alias_counts = HashMap::<String, usize>::new();
        for alias in self.config.peer_aliases.values() {
            let lower = alias.trim().to_ascii_lowercase();
            if !lower.is_empty() {
                *alias_counts.entry(lower).or_insert(0) += 1;
            }
        }
        let own_pubkey = self.config.own_nostr_pubkey_hex().ok();
        let self_label = self.config.self_magic_dns_label();
        if let Some(label) = self_label.as_deref() {
            *alias_counts.entry(label.to_ascii_lowercase()).or_insert(0) += 1;
        }
        let format_member = |member: &str| -> String {
            let Ok(hex) = normalize_nostr_pubkey(member) else {
                return member.to_string();
            };
            if let Some(alias) = self.config.peer_alias(&hex) {
                let lower = alias.to_ascii_lowercase();
                if alias_counts.get(&lower).copied().unwrap_or(0) == 1 {
                    return alias;
                }
            } else if own_pubkey.as_deref() == Some(hex.as_str())
                && let Some(label) = self_label.as_deref()
                && alias_counts
                    .get(&label.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(0)
                    == 1
            {
                return label.to_string();
            }
            npub_for_pubkey_hex(&hex)
        };
        let format_selector = |selector: &str| -> String {
            let trimmed = selector.trim();
            if trimmed == "*"
                || trimmed == "internet"
                || trimmed.starts_with("group:")
                || trimmed.contains('/')
            {
                return trimmed.to_string();
            }
            format_member(trimmed)
        };
        let groups = policy
            .groups
            .iter()
            .map(|(name, members)| {
                (
                    name.clone(),
                    members.iter().map(|member| format_member(member)).collect(),
                )
            })
            .collect();
        let grants = policy
            .grants
            .iter()
            .map(|grant| NetworkPolicyGrant {
                src: format_selector(&grant.src),
                dst: format_selector(&grant.dst),
                services: grant.services.clone(),
            })
            .collect();
        NetworkPolicy { groups, grants }
    }

    #[allow(clippy::too_many_lines)]
    fn participant_state(
        &self,
        participant: &str,
        network: &NetworkConfig,
        own_pubkey_hex: &str,
        vpn_active: bool,
        confirmation_pending: bool,
    ) -> NativeParticipantState {
        let daemon_peer = vpn_active.then_some(()).and_then(|()| {
            self.daemon_state.as_ref().and_then(|state| {
                state
                    .peers
                    .iter()
                    .find(|peer| peer.participant_pubkey == participant)
            })
        });
        let is_local = participant == own_pubkey_hex;
        let roster_accepted = !self.network_access_pending(network, own_pubkey_hex)
            && (is_local || !confirmation_pending);
        let reachable = vpn_active && (is_local || daemon_peer.is_some_and(|peer| peer.reachable));
        let access_pending = !roster_accepted && !is_local;
        let assigned_magic_dns_alias = self.config.peer_alias(participant).unwrap_or_default();
        let magic_dns_alias = if assigned_magic_dns_alias.is_empty() && is_local {
            self.config.self_magic_dns_label().unwrap_or_default()
        } else {
            assigned_magic_dns_alias
        };
        let assigned_magic_dns_name = self
            .config
            .magic_dns_name_for_participant(participant)
            .unwrap_or_default();
        let magic_dns_name = if assigned_magic_dns_name.is_empty() && is_local {
            self.self_magic_dns_name_for_display()
        } else {
            assigned_magic_dns_name
        };
        let alias = non_empty(&magic_dns_alias).unwrap_or_else(|| short_pubkey(participant));
        let tunnel_ip = daemon_peer
            .map(|peer| peer.tunnel_ip.clone())
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| {
                self.config
                    .effective_tunnel_cidr_for_member(&network.network_id, participant)
                    .unwrap_or_else(|| "-".to_string())
            });
        let advertised_routes = if is_local {
            self.config.effective_advertised_routes()
        } else {
            daemon_peer
                .map(|peer| peer.advertised_routes.clone())
                .unwrap_or_default()
        };
        let offers_exit_node = if is_local {
            self.config.node.advertise_exit_node
        } else {
            peer_offers_exit_node(&advertised_routes)
        };
        let peer_state = if access_pending {
            "pending".to_string()
        } else {
            self.peer_state_label(participant, daemon_peer, is_local, vpn_active)
        };
        let mesh_state = Self::peer_mesh_label(daemon_peer, is_local, vpn_active);
        let status_text = if confirmation_pending && !is_local {
            "Waiting for this device to confirm the network".to_string()
        } else if access_pending {
            if network
                .outbound_join_request
                .as_ref()
                .is_some_and(|request| request.recipient == participant)
            {
                "join request sent".to_string()
            } else {
                "waiting for admin".to_string()
            }
        } else {
            Self::peer_status_text(daemon_peer, is_local, &peer_state)
        };

        let custom_tunnel_ip = network
            .tunnel_addresses
            .get(participant)
            .map(ToString::to_string)
            .unwrap_or_default();
        let dns_index = network
            .dns_nodes
            .iter()
            .position(|node| node == participant);
        let serves_network_dns = dns_index == Some(0);
        let serves_network_dns_backup = dns_index.is_some_and(|index| index > 0);
        let approved_routes = network
            .approved_routes
            .get(participant)
            .cloned()
            .unwrap_or_default();

        NativeParticipantState {
            npub: npub_for_pubkey_hex(participant),
            pubkey_hex: participant.to_string(),
            alias,
            magic_dns_alias,
            magic_dns_name,
            tunnel_ip,
            custom_tunnel_ip,
            is_admin: network.admins.iter().any(|admin| admin == participant),
            serves_network_dns,
            serves_network_dns_backup,
            roster_accepted,
            reachable,
            tx_bytes: daemon_peer.map_or(0, |peer| peer.tx_bytes),
            rx_bytes: daemon_peer.map_or(0, |peer| peer.rx_bytes),
            advertised_routes,
            approved_routes,
            offers_exit_node,
            fips_endpoint_npub: daemon_peer
                .map(|peer| peer.fips_endpoint_npub.clone())
                .unwrap_or_default(),
            fips_endpoint_hints: self.config.fips_peer_endpoint_hints(participant),
            fips_transport_addr: daemon_peer
                .map(|peer| peer.fips_transport_addr.clone())
                .unwrap_or_default(),
            fips_transport_type: daemon_peer
                .map(|peer| peer.fips_transport_type.clone())
                .unwrap_or_default(),
            fips_srtt_ms: daemon_peer.and_then(|peer| peer.fips_srtt_ms).unwrap_or(0),
            fips_srtt_age_ms: daemon_peer
                .and_then(|peer| peer.fips_srtt_age_ms)
                .unwrap_or(0),
            fips_packets_sent: daemon_peer.map_or(0, |peer| peer.fips_packets_sent),
            fips_packets_recv: daemon_peer.map_or(0, |peer| peer.fips_packets_recv),
            fips_bytes_sent: daemon_peer.map_or(0, |peer| peer.fips_bytes_sent),
            fips_bytes_recv: daemon_peer.map_or(0, |peer| peer.fips_bytes_recv),
            fips_direct_probe_pending: daemon_peer.is_some_and(|peer| peer.direct_probe_pending),
            fips_direct_probe_after_ms: daemon_peer
                .and_then(|peer| peer.direct_probe_after_ms)
                .unwrap_or(0),
            fips_direct_probe_retry_count: daemon_peer
                .map_or(0, |peer| peer.direct_probe_retry_count),
            fips_direct_probe_auto_reconnect: daemon_peer
                .is_some_and(|peer| peer.direct_probe_auto_reconnect),
            fips_direct_probe_expires_at_ms: daemon_peer
                .and_then(|peer| peer.direct_probe_expires_at_ms)
                .unwrap_or(0),
            state: peer_state,
            mesh_state,
            status_text,
            last_fips_control_seen_text: Self::peer_last_fips_control_seen_text(
                daemon_peer,
                is_local,
            ),
            last_fips_data_seen_text: Self::peer_last_fips_data_seen_text(daemon_peer, is_local),
            last_seen_text: Self::peer_last_fips_seen_text(daemon_peer, is_local),
        }
    }

    fn network_access_pending(&self, network: &NetworkConfig, own_pubkey_hex: &str) -> bool {
        if own_pubkey_hex.is_empty() {
            return false;
        }
        !self
            .config
            .network_has_confirmed_local_identity(&network.id)
    }

}
