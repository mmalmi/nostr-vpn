fn append_network_dns_status_label(parent: &gtk::Box, network: &NativeNetworkState) {
    if network.dns_status_text.trim().is_empty() {
        return;
    }
    let label = gtk::Label::new(Some(&network.dns_status_text));
    label.add_css_class("caption");
    if network.dns_blocked {
        label.add_css_class("error");
    } else {
        label.add_css_class("dim-label");
    }
    label.set_xalign(0.0);
    label.set_wrap(true);
    parent.append(&label);
}

fn append_device_network_admin_controls(
    app: &AppRef,
    parent: &gtk::Box,
    network: &NativeNetworkState,
    participant: &NativeParticipantState,
) {
    let ip_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    ip_row.set_valign(gtk::Align::Center);
    let ip_label = gtk::Label::new(Some("VPN IP"));
    ip_label.add_css_class("dim-label");
    ip_row.append(&ip_label);

    let ip_input = entry(
        "Automatic (e.g. 100.64.0.10)",
        &participant.custom_tunnel_ip,
    );
    ip_input.set_hexpand(true);
    ip_row.append(&ip_input);

    let save_ip = gtk::Button::with_label("Save");
    {
        let app = app.clone();
        let network_id = network.id.clone();
        let npub = participant.npub.clone();
        let ip_input = ip_input.clone();
        save_ip.connect_clicked(move |_| {
            dispatch(
                &app,
                NativeAppAction::SetParticipantTunnelAddress {
                    network_id: network_id.clone(),
                    npub: npub.clone(),
                    address: ip_input.text().trim().to_string(),
                },
            );
        });
    }
    ip_row.append(&save_ip);

    if !participant.custom_tunnel_ip.is_empty() {
        let reset_ip = gtk::Button::with_label("Auto");
        {
            let app = app.clone();
            let network_id = network.id.clone();
            let npub = participant.npub.clone();
            reset_ip.connect_clicked(move |_| {
                dispatch(
                    &app,
                    NativeAppAction::SetParticipantTunnelAddress {
                        network_id: network_id.clone(),
                        npub: npub.clone(),
                        address: String::new(),
                    },
                );
            });
        }
        ip_row.append(&reset_ip);
    }
    parent.append(&ip_row);

    let dns_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    dns_row.set_valign(gtk::Align::Center);
    let dns_label = gtk::Label::new(Some("DNS"));
    dns_label.add_css_class("dim-label");
    dns_row.append(&dns_label);
    if !participant.serves_network_dns {
        let make_primary = gtk::Button::with_label("Make DNS server");
        {
            let app = app.clone();
            let network_id = network.id.clone();
            let npub = participant.npub.clone();
            let existing = network.dns_node_npubs.clone();
            let dns_override = network.dns_override;
            make_primary.connect_clicked(move |_| {
                let mut next = vec![npub.clone()];
                next.extend(existing.iter().filter(|item| *item != &npub).cloned());
                dispatch(
                    &app,
                    NativeAppAction::SetNetworkDns {
                        network_id: network_id.clone(),
                        dns_node_npubs: next,
                        dns_override,
                    },
                );
            });
        }
        dns_row.append(&make_primary);
    }
    if !participant.serves_network_dns && !participant.serves_network_dns_backup {
        let make_backup = gtk::Button::with_label("Backup DNS");
        make_backup.set_sensitive(!network.dns_node_npubs.is_empty());
        {
            let app = app.clone();
            let network_id = network.id.clone();
            let npub = participant.npub.clone();
            let existing = network.dns_node_npubs.clone();
            let dns_override = network.dns_override;
            make_backup.connect_clicked(move |_| {
                let mut next = existing
                    .iter()
                    .filter(|item| *item != &npub)
                    .cloned()
                    .collect::<Vec<_>>();
                next.push(npub.clone());
                dispatch(
                    &app,
                    NativeAppAction::SetNetworkDns {
                        network_id: network_id.clone(),
                        dns_node_npubs: next,
                        dns_override,
                    },
                );
            });
        }
        dns_row.append(&make_backup);
    }
    if participant.serves_network_dns || participant.serves_network_dns_backup {
        let remove_dns = gtk::Button::with_label("Remove DNS");
        {
            let app = app.clone();
            let network_id = network.id.clone();
            let npub = participant.npub.clone();
            let existing = network.dns_node_npubs.clone();
            let dns_override = network.dns_override;
            remove_dns.connect_clicked(move |_| {
                let next = existing
                    .iter()
                    .filter(|item| *item != &npub)
                    .cloned()
                    .collect::<Vec<_>>();
                dispatch(
                    &app,
                    NativeAppAction::SetNetworkDns {
                        network_id: network_id.clone(),
                        dns_override: if next.is_empty() { false } else { dns_override },
                        dns_node_npubs: next,
                    },
                );
            });
        }
        dns_row.append(&remove_dns);
    }
    parent.append(&dns_row);

    let routes_box = gtk::Box::new(gtk::Orientation::Vertical, 6);
    let routes_title = gtk::Label::new(Some("Shared local networks"));
    routes_title.add_css_class("caption");
    routes_title.add_css_class("dim-label");
    routes_title.set_xalign(0.0);
    routes_box.append(&routes_title);

    for cidr in &participant.approved_routes {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let label = gtk::Label::new(Some(cidr));
        label.set_xalign(0.0);
        label.set_hexpand(true);
        row.append(&label);
        let remove = gtk::Button::with_label("Remove");
        {
            let app = app.clone();
            let network_id = network.id.clone();
            let npub = participant.npub.clone();
            let cidr = cidr.clone();
            remove.connect_clicked(move |_| {
                dispatch(
                    &app,
                    NativeAppAction::SetNetworkApprovedRoute {
                        network_id: network_id.clone(),
                        npub: npub.clone(),
                        cidr: cidr.clone(),
                        approved: false,
                    },
                );
            });
        }
        row.append(&remove);
        routes_box.append(&row);
    }

    for cidr in participant.advertised_routes.iter().filter(|route| {
        route.as_str() != "0.0.0.0/0"
            && route.as_str() != "::/0"
            && !participant.approved_routes.contains(route)
    }) {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let label = gtk::Label::new(Some(&format!("{cidr} (requested)")));
        label.set_xalign(0.0);
        label.set_hexpand(true);
        row.append(&label);
        let approve = gtk::Button::with_label("Approve");
        {
            let app = app.clone();
            let network_id = network.id.clone();
            let npub = participant.npub.clone();
            let cidr = cidr.clone();
            approve.connect_clicked(move |_| {
                dispatch(
                    &app,
                    NativeAppAction::SetNetworkApprovedRoute {
                        network_id: network_id.clone(),
                        npub: npub.clone(),
                        cidr: cidr.clone(),
                        approved: true,
                    },
                );
            });
        }
        row.append(&approve);
        routes_box.append(&row);
    }

    let add_route_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let cidr_entry = entry("Approve subnet (e.g. 192.168.10.0/24)", "");
    cidr_entry.set_hexpand(true);
    add_route_row.append(&cidr_entry);
    let add_route = gtk::Button::with_label("Approve");
    {
        let app = app.clone();
        let network_id = network.id.clone();
        let npub = participant.npub.clone();
        let cidr_entry = cidr_entry.clone();
        add_route.connect_clicked(move |_| {
            let cidr = cidr_entry.text().trim().to_string();
            if cidr.is_empty() {
                return;
            }
            cidr_entry.set_text("");
            dispatch(
                &app,
                NativeAppAction::SetNetworkApprovedRoute {
                    network_id: network_id.clone(),
                    npub: npub.clone(),
                    cidr,
                    approved: true,
                },
            );
        });
    }
    add_route_row.append(&add_route);
    routes_box.append(&add_route_row);
    parent.append(&routes_box);
}

fn build_network_controls_settings(app: &AppRef, page: &gtk::Box, state: &NativeAppState) {
    let Some(network) = active_network(state).cloned() else {
        return;
    };

    let dns_card = card();
    section_header(&dns_card, "Network DNS", "network-server-symbolic");

    let mut labels = vec!["Off".to_string()];
    let mut npubs = vec![String::new()];
    for participant in &network.participants {
        labels.push(device_name(participant));
        npubs.push(participant.npub.clone());
    }
    let label_refs = labels.iter().map(String::as_str).collect::<Vec<_>>();
    let primary_npub = network.dns_node_npubs.first().cloned().unwrap_or_default();
    let selected_index = npubs
        .iter()
        .position(|value| value == &primary_npub)
        .unwrap_or(0) as u32;

    let picker_row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    picker_row.set_valign(gtk::Align::Center);
    let picker_label = gtk::Label::new(Some("DNS server"));
    picker_label.set_xalign(0.0);
    picker_label.set_width_chars(13);
    picker_row.append(&picker_label);

    let dropdown = gtk::DropDown::from_strings(&label_refs);
    dropdown.set_selected(selected_index);
    dropdown.set_sensitive(network.local_is_admin);
    {
        let app = app.clone();
        let network_id = network.id.clone();
        let existing = network.dns_node_npubs.clone();
        let dns_override = network.dns_override;
        let npubs = npubs.clone();
        dropdown.connect_selected_notify(move |dropdown| {
            let Some(chosen) = npubs.get(dropdown.selected() as usize) else {
                return;
            };
            if chosen == existing.first().map(String::as_str).unwrap_or("") {
                return;
            }
            if chosen.is_empty() {
                dispatch(
                    &app,
                    NativeAppAction::SetNetworkDns {
                        network_id: network_id.clone(),
                        dns_node_npubs: Vec::new(),
                        dns_override: false,
                    },
                );
            } else {
                let mut next = vec![chosen.clone()];
                next.extend(existing.iter().filter(|item| *item != chosen).cloned());
                dispatch(
                    &app,
                    NativeAppAction::SetNetworkDns {
                        network_id: network_id.clone(),
                        dns_node_npubs: next,
                        dns_override,
                    },
                );
            }
        });
    }
    picker_row.append(&dropdown);
    dns_card.append(&picker_row);

    if !primary_npub.is_empty() {
        let network_id = network.id.clone();
        let nodes = network.dns_node_npubs.clone();
        switch_row_enabled(
            app,
            &dns_card,
            "Override local DNS",
            network.dns_override,
            network.local_is_admin,
            move |enabled| NativeAppAction::SetNetworkDns {
                network_id: network_id.clone(),
                dns_node_npubs: nodes.clone(),
                dns_override: enabled,
            },
        );
        let hint_text = if !network.dns_override {
            "Selected, but not enforced. Devices keep using their local DNS."
        } else if network.local_is_dns_node {
            "This device serves the network's DNS, so it keeps its own resolver settings."
        } else {
            "All DNS resolves through the selected server. If it goes offline, lookups fail instead of falling back."
        };
        let hint = gtk::Label::new(Some(hint_text));
        hint.add_css_class("caption");
        hint.add_css_class(if network.dns_blocked {
            "error"
        } else {
            "dim-label"
        });
        hint.set_xalign(0.0);
        hint.set_wrap(true);
        dns_card.append(&hint);
    }

    let split_title = gtk::Label::new(Some("Split DNS by domain"));
    split_title.add_css_class("heading");
    split_title.set_xalign(0.0);
    dns_card.append(&split_title);

    for rule in &network.split_dns_rules {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let text = gtk::Label::new(Some(&format!(
            "{} -> {}",
            rule.domain, rule.display_targets
        )));
        text.set_xalign(0.0);
        text.set_hexpand(true);
        text.set_wrap(true);
        row.append(&text);
        if network.local_is_admin {
            let remove = gtk::Button::with_label("Remove");
            {
                let app = app.clone();
                let network_id = network.id.clone();
                let domain = rule.domain.clone();
                remove.connect_clicked(move |_| {
                    dispatch(
                        &app,
                        NativeAppAction::SetNetworkSplitDns {
                            network_id: network_id.clone(),
                            domain: domain.clone(),
                            targets: Vec::new(),
                        },
                    );
                });
            }
            row.append(&remove);
        }
        dns_card.append(&row);
    }

    if network.local_is_admin {
        let split_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let domain_entry = entry("corp.internal", "");
        domain_entry.set_width_chars(16);
        let targets_entry = entry("Device name or IP (comma separated)", "");
        targets_entry.set_hexpand(true);
        let add_split = gtk::Button::with_label("Add");
        {
            let app = app.clone();
            let network_id = network.id.clone();
            let domain_entry = domain_entry.clone();
            let targets_entry = targets_entry.clone();
            add_split.connect_clicked(move |_| {
                let domain = domain_entry.text().trim().to_string();
                let targets = targets_entry
                    .text()
                    .split([',', ' ', '\n', '\r', '\t'])
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                if domain.is_empty() || targets.is_empty() {
                    return;
                }
                domain_entry.set_text("");
                targets_entry.set_text("");
                dispatch(
                    &app,
                    NativeAppAction::SetNetworkSplitDns {
                        network_id: network_id.clone(),
                        domain,
                        targets,
                    },
                );
            });
        }
        split_row.append(&domain_entry);
        split_row.append(&targets_entry);
        split_row.append(&add_split);
        dns_card.append(&split_row);
    }
    page.append(&dns_card);

    let policy_card = card();
    let policy_header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    section_header(&policy_header, "Access Rules", "security-high-symbolic");
    let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    spacer.set_hexpand(true);
    policy_header.append(&spacer);
    let summary_text = if network.policy_summary_text.is_empty() {
        "Allow all"
    } else {
        &network.policy_summary_text
    };
    let summary = gtk::Label::new(Some(summary_text));
    summary.add_css_class("caption");
    summary.add_css_class("dim-label");
    policy_header.append(&summary);
    policy_card.append(&policy_header);

    let help = gtk::Label::new(Some(
        "When enabled, connections between devices are blocked unless allowed by a rule.",
    ));
    help.add_css_class("caption");
    help.add_css_class("dim-label");
    help.set_xalign(0.0);
    help.set_wrap(true);
    policy_card.append(&help);

    if network.local_is_admin {
        let expander = gtk::Expander::new(Some("Edit access rules"));
        let editor_box = gtk::Box::new(gtk::Orientation::Vertical, 8);
        editor_box.set_margin_top(8);

        let text_view = gtk::TextView::new();
        text_view.set_monospace(true);
        text_view.set_wrap_mode(gtk::WrapMode::WordChar);
        text_view.buffer().set_text(&network.policy_toml);
        let scroller = gtk::ScrolledWindow::new();
        scroller.set_min_content_height(140);
        scroller.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
        scroller.set_hexpand(true);
        scroller.set_child(Some(&text_view));
        editor_box.append(&scroller);

        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let save = icon_text_button("Save Rules", "");
        save.add_css_class("suggested-action");
        {
            let app = app.clone();
            let network_id = network.id.clone();
            let buffer = text_view.buffer();
            save.connect_clicked(move |_| {
                let text = buffer
                    .text(&buffer.start_iter(), &buffer.end_iter(), true)
                    .to_string();
                dispatch(
                    &app,
                    NativeAppAction::SetNetworkPolicyToml {
                        network_id: network_id.clone(),
                        policy_toml: text,
                    },
                );
            });
        }
        actions.append(&save);

        if network.policy_enabled {
            let clear = gtk::Button::with_label("Allow All");
            clear.add_css_class("destructive-action");
            {
                let app = app.clone();
                let network_id = network.id.clone();
                let buffer = text_view.buffer();
                clear.connect_clicked(move |_| {
                    buffer.set_text("");
                    dispatch(
                        &app,
                        NativeAppAction::SetNetworkPolicyToml {
                            network_id: network_id.clone(),
                            policy_toml: String::new(),
                        },
                    );
                });
            }
            actions.append(&clear);
        }
        editor_box.append(&actions);
        expander.set_child(Some(&editor_box));
        policy_card.append(&expander);
    }
    page.append(&policy_card);
}
