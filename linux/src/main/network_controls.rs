// Network-wide DNS, access rules and shared networks. Most people never need
// these, so they live one level below Devices and collapsed on a device.

/// The Devices page mentions network DNS only while lookups are failing.
fn append_network_dns_warning(parent: &gtk::Box, network: &NativeNetworkState) {
    if network.enabled && network.dns_blocked {
        parent.append(&hint_label(&network.dns_status_text, true));
    }
}

fn append_device_network_options(
    app: &AppRef,
    parent: &gtk::Box,
    network: &NativeNetworkState,
    participant: &NativeParticipantState,
) {
    let set_shared = {
        let app = app.clone();
        let network_id = network.id.clone();
        let npub = participant.npub.clone();
        Rc::new(move |cidr: &str, approved: bool| {
            dispatch(
                &app,
                NativeAppAction::SetNetworkApprovedRoute {
                    network_id: network_id.clone(),
                    npub: npub.clone(),
                    cidr: cidr.to_string(),
                    approved,
                },
            );
        })
    };

    // Subnets the device offers that no admin has allowed yet.
    for cidr in participant.advertised_routes.iter().filter(|route| {
        route.as_str() != "0.0.0.0/0"
            && route.as_str() != "::/0"
            && !participant.approved_routes.contains(route)
    }) {
        let allow = gtk::Button::with_label("Allow");
        {
            let set_shared = set_shared.clone();
            let cidr = cidr.clone();
            allow.connect_clicked(move |_| set_shared(&cidr, true));
        }
        parent.append(&text_and_button(&format!("Wants to share {cidr}"), &allow));
    }

    let body = gtk::Box::new(gtk::Orientation::Vertical, 8);
    body.set_margin_top(8);

    let ip_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let ip_label = gtk::Label::new(Some("VPN IP"));
    ip_label.add_css_class("dim-label");
    ip_row.append(&ip_label);
    let ip_input = entry("Automatic", &participant.custom_tunnel_ip);
    ip_input.set_hexpand(true);
    ip_row.append(&ip_input);
    let save_ip = gtk::Button::with_label("Save");
    {
        let app = app.clone();
        let network_id = network.id.clone();
        let npub = participant.npub.clone();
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
    body.append(&ip_row);
    body.append(&hint_label("Leave empty for an automatic address.", false));

    let shared_title = gtk::Label::new(Some("Shared networks"));
    shared_title.add_css_class("dim-label");
    shared_title.set_xalign(0.0);
    body.append(&shared_title);
    for cidr in &participant.approved_routes {
        let remove = remove_button(&format!("Stop sharing {cidr}"));
        {
            let set_shared = set_shared.clone();
            let cidr = cidr.clone();
            remove.connect_clicked(move |_| set_shared(&cidr, false));
        }
        body.append(&text_and_button(cidr, &remove));
    }
    let add_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let cidr_input = entry("192.168.10.0/24", "");
    cidr_input.set_hexpand(true);
    add_row.append(&cidr_input);
    let allow = gtk::Button::with_label("Allow");
    allow.connect_clicked(move |_| {
        let cidr = cidr_input.text().trim().to_string();
        if !cidr.is_empty() {
            set_shared(&cidr, true);
        }
    });
    add_row.append(&allow);
    body.append(&add_row);

    let expanded = app.borrow().device_network_expanded;
    parent.append(&remembered_expander(
        app,
        "IP and shared networks",
        expanded,
        |model, expanded| model.device_network_expanded = expanded,
        &body,
    ));
}

fn network_options_button(app: &AppRef) -> gtk::Button {
    let button = gtk::Button::from_icon_name("view-more-symbolic");
    button.set_widget_name("nvpn-network-options-open");
    button.set_valign(gtk::Align::Center);
    button.set_tooltip_text(Some("Network options"));
    button.update_property(&[gtk::accessible::Property::Label("Network options")]);
    let app = app.clone();
    button.connect_clicked(move |_| set_page(&app, Page::NetworkOptions));
    button
}

fn build_network_options_page(app: &AppRef, page: &gtk::Box, state: &NativeAppState) {
    let back = icon_text_button("Devices", "go-previous-symbolic");
    back.add_css_class("flat");
    back.set_halign(gtk::Align::Start);
    {
        let app = app.clone();
        back.connect_clicked(move |_| set_page(&app, Page::Devices));
    }
    page.append(&back);
    page_title(page, "Network options", "");

    let network = active_network(state).cloned();
    if let Some(network) = &network {
        let name = display_network_name(network);
        page.append(&hint_label(
            &if network.local_is_admin {
                name
            } else {
                format!("{name} · Only admins can change DNS and access rules")
            },
            false,
        ));
    }

    if let Some(network) = &network {
        page.append(&network_card(app, network));
    }

    let shared = card();
    section_header(&shared, "Shared networks", "");
    switch_row(
        app,
        &shared,
        "Use networks shared by other devices",
        state.accept_routes,
        |enabled| NativeAppAction::UpdateSettings {
            patch: SettingsPatch {
                accept_routes: Some(enabled),
                ..SettingsPatch::default()
            },
        },
    );
    shared.append(&hint_label(
        "Reach local networks, such as 192.168.10.0/24, through devices that share them.",
        false,
    ));
    page.append(&shared);

    let Some(network) = network else {
        return;
    };
    if network.local_is_admin
        || !network.dns_node_npubs.is_empty()
        || network.dns_override
        || !network.split_dns_rules.is_empty()
    {
        page.append(&network_dns_card(app, &network));
    }
    if network.local_is_admin || network.policy_enabled {
        page.append(&access_rules_card(app, &network));
    }
    append_saved_networks(app, page, state, &network);

    let delete = icon_text_button("Delete network", "edit-delete-symbolic");
    delete.add_css_class("destructive-action");
    delete.set_halign(gtk::Align::Start);
    connect_remove_network_confirmation(
        &delete,
        app,
        network.id.clone(),
        display_network_name(&network),
    );
    page.append(&delete);
}

fn network_card(app: &AppRef, network: &NativeNetworkState) -> gtk::Box {
    let content = card();
    let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    section_header(&header, "Network", "");
    if !network.enabled {
        let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        spacer.set_hexpand(true);
        header.append(&spacer);
        header.append(&activate_network_button(app, network));
    }
    content.append(&header);

    if network.local_is_admin {
        let input = entry("Network name", &app.borrow().drafts.network_name);
        {
            let app = app.clone();
            input.connect_changed(move |entry| {
                app.borrow_mut().drafts.network_name = entry.text().to_string();
            });
        }
        content.append(&network_field_row(
            app,
            network,
            "Name",
            &input,
            None,
            save_active_network_name,
        ));
    }

    let copy = gtk::Button::from_icon_name("edit-copy-symbolic");
    copy.set_tooltip_text(Some("Copy network ID"));
    {
        let network_id = network.network_id.clone();
        copy.connect_clicked(move |_| copy_text(&network_id));
    }
    if network.local_is_admin {
        let input = entry("Network ID", &app.borrow().drafts.mesh_id);
        {
            let app = app.clone();
            input.connect_changed(move |entry| {
                app.borrow_mut().drafts.mesh_id = entry.text().to_string();
            });
        }
        content.append(&network_field_row(
            app,
            network,
            "Network ID",
            &input,
            Some(&copy),
            save_active_network_mesh_id,
        ));
    } else {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        row.append(&field_label("Network ID"));
        let value = gtk::Label::new(Some(&display_network_id(&network.network_id)));
        value.set_xalign(0.0);
        value.set_selectable(true);
        value.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        row.append(&value);
        row.append(&copy);
        content.append(&row);
    }
    content
}

fn field_label(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_width_chars(10);
    label.set_xalign(0.0);
    label.add_css_class("dim-label");
    label
}

fn network_field_row(
    app: &AppRef,
    network: &NativeNetworkState,
    label: &str,
    input: &gtk::Entry,
    copy: Option<&gtk::Button>,
    save_value: fn(&AppRef, &str),
) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    row.append(&field_label(label));
    input.set_hexpand(true);
    input.update_property(&[gtk::accessible::Property::Label(label)]);
    row.append(input);
    if let Some(copy) = copy {
        row.append(copy);
    }
    let save = gtk::Button::with_label("Save");
    {
        let app = app.clone();
        let network_id = network.id.clone();
        input.connect_activate(move |_| save_value(&app, &network_id));
    }
    {
        let app = app.clone();
        let network_id = network.id.clone();
        save.connect_clicked(move |_| save_value(&app, &network_id));
    }
    row.append(&save);
    row
}

fn save_active_network_name(app: &AppRef, network_id: &str) {
    let name = app.borrow().drafts.network_name.trim().to_string();
    if name.is_empty() {
        return;
    }
    dispatch(
        app,
        NativeAppAction::RenameNetwork {
            network_id: network_id.to_string(),
            name,
        },
    );
}

fn save_active_network_mesh_id(app: &AppRef, network_id: &str) {
    let mesh_id = normalize_network_id_input(&app.borrow().drafts.mesh_id);
    if mesh_id.is_empty() {
        return;
    }
    dispatch(
        app,
        NativeAppAction::SetNetworkMeshId {
            network_id: network_id.to_string(),
            mesh_id,
        },
    );
}

fn append_saved_networks(
    app: &AppRef,
    page: &gtk::Box,
    state: &NativeAppState,
    shown: &NativeNetworkState,
) {
    let saved = state
        .networks
        .iter()
        .filter(|network| !network.enabled && network.id != shown.id)
        .collect::<Vec<_>>();
    if saved.is_empty() {
        return;
    }
    let body = gtk::Box::new(gtk::Orientation::Vertical, 8);
    body.set_margin_top(10);
    for network in &saved {
        saved_network_row(app, &body, network, state);
    }
    let expanded = app.borrow().saved_networks_expanded;
    let content = card();
    content.append(&remembered_expander(
        app,
        &format!("Saved networks ({})", saved.len()),
        expanded,
        |model, expanded| model.saved_networks_expanded = expanded,
        &body,
    ));
    page.append(&content);
}

fn network_dns_card(app: &AppRef, network: &NativeNetworkState) -> gtk::Box {
    let dns = card();
    let servers = &network.dns_node_npubs;
    let set_dns = |servers: Vec<String>, dns_override: bool| NativeAppAction::SetNetworkDns {
        network_id: network.id.clone(),
        dns_node_npubs: servers,
        dns_override,
    };

    let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    section_header(&header, "Network DNS", "");
    let candidates = network
        .participants
        .iter()
        .filter(|participant| !servers.contains(&participant.npub))
        .collect::<Vec<_>>();
    if network.local_is_admin && !candidates.is_empty() {
        let menu = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let popover = gtk::Popover::new();
        for participant in candidates {
            let choice = gtk::Button::with_label(&device_name(participant));
            choice.add_css_class("flat");
            let app = app.clone();
            let popover = popover.clone();
            let mut next = servers.clone();
            next.push(participant.npub.clone());
            let action = set_dns(next, network.dns_override);
            choice.connect_clicked(move |_| {
                popover.popdown();
                dispatch(&app, action.clone());
            });
            menu.append(&choice);
        }
        popover.set_child(Some(&menu));
        let add = gtk::MenuButton::new();
        add.set_label("Add server");
        add.set_hexpand(true);
        add.set_halign(gtk::Align::End);
        add.set_popover(Some(&popover));
        header.append(&add);
    }
    dns.append(&header);

    let hint = if network.dns_blocked {
        network.dns_status_text.as_str()
    } else if servers.is_empty() {
        "Let your own devices answer DNS lookups for this network."
    } else if !network.dns_override {
        "Not in use yet. Devices keep their own DNS settings."
    } else if network.local_is_dns_node {
        "This device is a DNS server, so it keeps its own DNS settings."
    } else {
        "Every device looks up names here. If no server is online, lookups stop."
    };
    dns.append(&hint_label(hint, network.dns_blocked));

    for (index, npub) in servers.iter().enumerate() {
        let name = network
            .participants
            .iter()
            .find(|participant| &participant.npub == npub)
            .map_or_else(|| npub.clone(), device_name);
        let role = if index == 0 { "Primary" } else { "Backup" };
        let text = format!("{name} · {role}");
        if network.local_is_admin {
            let remove = remove_button(&format!("Remove {name}"));
            let next = servers
                .iter()
                .filter(|server| *server != npub)
                .cloned()
                .collect::<Vec<_>>();
            let in_use = !next.is_empty() && network.dns_override;
            let action = set_dns(next, in_use);
            let app = app.clone();
            remove.connect_clicked(move |_| dispatch(&app, action.clone()));
            dns.append(&text_and_button(&text, &remove));
        } else {
            dns.append(&line_label(&text));
        }
    }

    // Still shown without servers, so lookups that are stuck can be freed.
    if !servers.is_empty() || network.dns_override {
        let network_id = network.id.clone();
        let servers = servers.clone();
        switch_row_enabled(
            app,
            &dns,
            "Use for all DNS lookups",
            network.dns_override,
            network.local_is_admin,
            move |enabled| NativeAppAction::SetNetworkDns {
                network_id: network_id.clone(),
                dns_node_npubs: servers.clone(),
                dns_override: enabled,
            },
        );
    }

    if network.local_is_admin || !network.split_dns_rules.is_empty() {
        let title = match network.split_dns_rules.len() {
            0 => "DNS by domain".to_string(),
            count => format!("DNS by domain ({count})"),
        };
        let expanded = app.borrow().domain_dns_expanded;
        dns.append(&remembered_expander(
            app,
            &title,
            expanded,
            |model, expanded| model.domain_dns_expanded = expanded,
            &domain_dns_rules(app, network),
        ));
    }
    dns
}

fn domain_dns_rules(app: &AppRef, network: &NativeNetworkState) -> gtk::Box {
    let body = gtk::Box::new(gtk::Orientation::Vertical, 8);
    body.set_margin_top(8);
    body.append(&hint_label(
        "Send lookups for one domain to a device or an IP address.",
        false,
    ));
    for rule in &network.split_dns_rules {
        let text = format!("{} → {}", rule.domain, rule.display_targets);
        if network.local_is_admin {
            let remove = remove_button(&format!("Remove {}", rule.domain));
            let app = app.clone();
            let action = NativeAppAction::SetNetworkSplitDns {
                network_id: network.id.clone(),
                domain: rule.domain.clone(),
                targets: Vec::new(),
            };
            remove.connect_clicked(move |_| dispatch(&app, action.clone()));
            body.append(&text_and_button(&text, &remove));
        } else {
            body.append(&line_label(&text));
        }
    }
    if network.local_is_admin {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let domain_input = entry("corp.internal", "");
        domain_input.set_width_chars(16);
        let targets_input = entry("Device names or IPs", "");
        targets_input.set_hexpand(true);
        row.append(&domain_input);
        row.append(&targets_input);
        let add = gtk::Button::with_label("Add");
        {
            let app = app.clone();
            let network_id = network.id.clone();
            add.connect_clicked(move |_| {
                let domain = domain_input.text().trim().to_string();
                let targets = targets_input
                    .text()
                    .split([',', ' ', '\n', '\r', '\t'])
                    .filter(|value| !value.is_empty())
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                if domain.is_empty() || targets.is_empty() {
                    return;
                }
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
        row.append(&add);
        body.append(&row);
    }
    body
}

fn access_rules_card(app: &AppRef, network: &NativeNetworkState) -> gtk::Box {
    let rules = card();
    let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    section_header(&header, "Access rules", "");
    let summary = hint_label(
        if network.policy_enabled {
            &network.policy_summary_text
        } else {
            "Off"
        },
        false,
    );
    summary.set_hexpand(true);
    summary.set_xalign(1.0);
    header.append(&summary);
    rules.append(&header);
    rules.append(&hint_label(
        if network.policy_enabled {
            "Devices can only make the connections these rules allow."
        } else {
            "Every device can connect to every other. Add rules to limit that."
        },
        false,
    ));
    if network.local_is_admin {
        let expanded = app.borrow().access_rules_expanded;
        rules.append(&remembered_expander(
            app,
            "Edit rules",
            expanded,
            |model, expanded| model.access_rules_expanded = expanded,
            &access_rules_editor(app, network),
        ));
    }
    rules
}

fn access_rules_editor(app: &AppRef, network: &NativeNetworkState) -> gtk::Box {
    let body = gtk::Box::new(gtk::Orientation::Vertical, 8);
    body.set_margin_top(8);

    let draft = app
        .borrow()
        .access_rules_draft
        .clone()
        .filter(|(network_id, _)| *network_id == network.id)
        .map_or_else(|| network.policy_toml.clone(), |(_, draft)| draft);
    let editor = gtk::TextView::new();
    editor.set_monospace(true);
    editor.set_wrap_mode(gtk::WrapMode::WordChar);
    editor.set_top_margin(8);
    editor.set_bottom_margin(8);
    editor.set_left_margin(8);
    editor.set_right_margin(8);
    let buffer = editor.buffer();
    buffer.set_text(&draft);
    let scroller = gtk::ScrolledWindow::new();
    scroller.set_has_frame(true);
    scroller.set_min_content_height(180);
    scroller.set_child(Some(&editor));
    body.append(&scroller);

    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let save = gtk::Button::with_label("Save");
    save.add_css_class("suggested-action");
    save.set_sensitive(draft != network.policy_toml);
    {
        let app = app.clone();
        let network_id = network.id.clone();
        let buffer = buffer.clone();
        save.connect_clicked(move |_| save_access_rules(&app, &network_id, text_of(&buffer)));
    }
    actions.append(&save);

    let example = gtk::Button::with_label("Start from an example");
    example.set_visible(draft.is_empty() && !network.policy_example_toml.is_empty());
    {
        let buffer = buffer.clone();
        let example_rules = network.policy_example_toml.clone();
        example.connect_clicked(move |_| buffer.set_text(&example_rules));
    }
    actions.append(&example);

    if network.policy_enabled {
        let remove = gtk::Button::with_label("Remove all rules");
        remove.add_css_class("destructive-action");
        let app = app.clone();
        let network_id = network.id.clone();
        remove.connect_clicked(move |_| confirm_remove_access_rules(&app, network_id.clone()));
        actions.append(&remove);
    }
    body.append(&actions);

    {
        let app = app.clone();
        let network_id = network.id.clone();
        let saved = network.policy_toml.clone();
        let has_example = !network.policy_example_toml.is_empty();
        buffer.connect_changed(move |buffer| {
            let text = text_of(buffer);
            save.set_sensitive(text != saved);
            example.set_visible(text.is_empty() && has_example);
            app.borrow_mut().access_rules_draft =
                (text != saved).then(|| (network_id.clone(), text));
        });
    }
    body
}

fn save_access_rules(app: &AppRef, network_id: &str, policy_toml: String) {
    dispatch_with_completion(
        app,
        NativeAppAction::SetNetworkPolicyToml {
            network_id: network_id.to_string(),
            policy_toml,
        },
        |app, state| {
            if state.error.is_empty() {
                app.borrow_mut().access_rules_draft = None;
                render(app);
            }
        },
    );
}

fn confirm_remove_access_rules(app: &AppRef, network_id: String) {
    let dialog = adw::AlertDialog::new(
        Some("Remove all access rules?"),
        Some("Every device will be able to connect to every other."),
    );
    dialog.add_responses(&[("cancel", "Cancel"), ("remove", "Remove")]);
    dialog.set_close_response("cancel");
    dialog.set_default_response(Some("cancel"));
    dialog.set_response_appearance("remove", adw::ResponseAppearance::Destructive);
    {
        let app = app.clone();
        dialog.connect_response(Some("remove"), move |_, _| {
            save_access_rules(&app, &network_id, String::new());
        });
    }
    let window = app.borrow().window.clone();
    dialog.present(Some(&window));
}

/// An expander that stays open when saving something in it rebuilds the page.
fn remembered_expander(
    app: &AppRef,
    title: &str,
    expanded: bool,
    remember: fn(&mut AppModel, bool),
    body: &gtk::Box,
) -> gtk::Expander {
    let expander = gtk::Expander::new(Some(title));
    expander.set_expanded(expanded);
    let app = app.clone();
    expander.connect_expanded_notify(move |expander| {
        remember(&mut app.borrow_mut(), expander.is_expanded());
    });
    expander.set_child(Some(body));
    expander
}

fn text_of(buffer: &gtk::TextBuffer) -> String {
    buffer
        .text(&buffer.start_iter(), &buffer.end_iter(), true)
        .to_string()
}

fn hint_label(text: &str, error: bool) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.add_css_class("caption");
    label.add_css_class(if error { "error" } else { "dim-label" });
    label.set_xalign(0.0);
    label.set_wrap(true);
    label
}

fn line_label(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_xalign(0.0);
    label.set_hexpand(true);
    label.set_wrap(true);
    label
}

fn text_and_button(text: &str, button: &gtk::Button) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    row.append(&line_label(text));
    button.set_valign(gtk::Align::Center);
    row.append(button);
    row
}

fn remove_button(label: &str) -> gtk::Button {
    let button = gtk::Button::from_icon_name("edit-delete-symbolic");
    button.add_css_class("flat");
    button.set_tooltip_text(Some(label));
    button.update_property(&[gtk::accessible::Property::Label(label)]);
    button
}
