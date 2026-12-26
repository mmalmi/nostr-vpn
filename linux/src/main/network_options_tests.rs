#[cfg(test)]
mod network_options_tests {
    use super::*;

    fn all<T: IsA<gtk::Widget>>(root: &gtk::Widget) -> Vec<T> {
        let mut found = root.downcast_ref::<T>().cloned().into_iter().collect::<Vec<_>>();
        // Closed expanders keep their content out of the widget tree.
        if let Some(expander) = root.downcast_ref::<gtk::Expander>() {
            if let Some(body) = expander.child().filter(|body| body.parent().is_none()) {
                found.extend(all(&body));
            }
        }
        let mut child = root.first_child();
        while let Some(widget) = child {
            found.extend(all(&widget));
            child = widget.next_sibling();
        }
        found
    }

    fn count(root: &gtk::Box, text: &str) -> usize {
        all::<gtk::Label>(root.upcast_ref()).iter().filter(|label| label.text() == text).count()
    }

    fn has_text(root: &gtk::Box, text: &str) -> bool {
        count(root, text) > 0
    }

    fn button(root: &gtk::Box, label: &str) -> gtk::Button {
        all::<gtk::Button>(root.upcast_ref())
            .into_iter()
            .find(|button| {
                all::<gtk::Label>(button.upcast_ref()).iter().any(|text| text.text() == label)
            })
            .unwrap_or_else(|| panic!("no {label} button"))
    }

    fn expander(root: &gtk::Box, label: &str) -> gtk::Expander {
        all::<gtk::Expander>(root.upcast_ref())
            .into_iter()
            .find(|expander| expander.label().as_deref() == Some(label))
            .unwrap_or_else(|| panic!("no {label} section"))
    }

    fn person(name: &str) -> NativeParticipantState {
        NativeParticipantState {
            npub: format!("npub1{name}"),
            alias: name.to_string(),
            magic_dns_alias: name.to_string(),
            ..NativeParticipantState::default()
        }
    }

    #[test]
    fn network_options_open_from_devices_and_keep_unsaved_rules() {
        if std::env::var_os("NVPN_NETWORK_OPTIONS_UI_TEST").is_none() {
            let directory = std::env::temp_dir()
                .join(format!("nvpn-network-options-test-{}", std::process::id()));
            std::fs::create_dir_all(&directory).unwrap();
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "network_options_tests::network_options_open_from_devices_and_keep_unsaved_rules",
                    "--nocapture",
                ])
                .env("NVPN_NETWORK_OPTIONS_UI_TEST", "1")
                .env("NVPN_APP_DATA_DIR", &directory)
                .env("NVPN_CLI_PATH", "/bin/false")
                .env("G_DEBUG", "fatal-criticals")
                .status();
            std::fs::remove_dir_all(directory).unwrap();
            assert!(result.unwrap().success());
            return;
        }

        adw::init().unwrap();
        let application = adw::Application::new(
            Some("fi.siriusbusiness.nvpn.options-tests"),
            gio::ApplicationFlags::NON_UNIQUE,
        );
        application.register(gio::Cancellable::NONE).unwrap();
        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let mut model = AppModel::new(
            nostr_vpn_core::platform_paths::linux_user_config_path(),
            adw::ApplicationWindow::new(&application),
            gtk::Box::new(gtk::Orientation::Vertical, 0),
            gtk::Box::new(gtk::Orientation::Vertical, 0),
            content.clone(),
            gtk::Label::new(None),
            gtk::Box::new(gtk::Orientation::Vertical, 0),
            gtk::Switch::new(),
        );
        model.core_ready = true;
        model.state = NativeAppState {
            networks: vec![NativeNetworkState {
                id: "home".to_string(),
                name: "Home".to_string(),
                network_id: "12345678".to_string(),
                enabled: true,
                local_is_admin: true,
                participants: vec![person("server"), person("laptop")],
                policy_example_toml: "example rules".to_string(),
                ..NativeNetworkState::default()
            }, NativeNetworkState {
                id: "cabin".to_string(),
                name: "Cabin".to_string(),
                local_is_admin: true,
                ..NativeNetworkState::default()
            }],
            ..NativeAppState::default()
        };
        let state = model.state.clone();
        model.drafts.sync_from_state(&state);
        let app = Rc::new(RefCell::new(model));
        render(&app);
        assert!(!has_text(&content, "Access rules"), "Devices stays free of network options");

        find_named_control(content.upcast_ref(), "nvpn-network-options-open")
            .and_downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        assert!(app.borrow().page == Page::NetworkOptions);
        assert!(has_text(&content, "Off"));
        assert!(!has_text(&content, "Use for all DNS lookups"), "nothing to switch on yet");
        assert!(!expander(&content, "DNS by domain").is_expanded());
        assert!(!expander(&content, "Edit rules").is_expanded());

        // The network's own name and ID, and the networks kept for later.
        // The saved network has a name field as well.
        assert_eq!(count(&content, "Name"), 2);
        button(&content, "Delete network");
        let saved = expander(&content, "Saved networks (1)");
        assert!(!saved.is_expanded());
        let saved = saved.child().and_downcast::<gtk::Box>().unwrap();
        assert!(has_text(&saved, "Cabin") && !has_text(&saved, "Home"));
        button(&saved, "Activate");

        expander(&content, "Edit rules").set_expanded(true);
        let rules = || expander(&content, "Edit rules").child().and_downcast::<gtk::Box>().unwrap();
        assert!(!button(&rules(), "Save").is_sensitive());
        button(&rules(), "Start from an example").emit_clicked();
        assert!(button(&rules(), "Save").is_sensitive());

        // Another change arrives before the rules are saved.
        {
            let mut model = app.borrow_mut();
            let network = &mut model.state.networks[0];
            network.dns_node_npubs = vec!["npub1server".to_string(), "npub1laptop".to_string()];
            network.dns_override = true;
            network.split_dns_rules = vec![nostr_vpn_app_core::native_state::NativeSplitDnsRuleState {
                domain: "corp.internal".to_string(),
                display_targets: "server".to_string(),
                ..Default::default()
            }];
        }
        render(&app);
        assert!(expander(&content, "Edit rules").is_expanded(), "the open section stays open");
        assert_eq!(
            text_of(&all::<gtk::TextView>(content.upcast_ref())[0].buffer()),
            "example rules"
        );
        assert!(has_text(&content, "server · Primary") && has_text(&content, "laptop · Backup"));
        assert!(has_text(&content, "Use for all DNS lookups"));
        expander(&content, "DNS by domain (1)").set_expanded(true);
        assert!(has_text(&content, "corp.internal → server"));

        // People who are not admins only see what is in use.
        {
            let mut model = app.borrow_mut();
            let network = &mut model.state.networks[0];
            network.local_is_admin = false;
            network.dns_node_npubs.clear();
            network.dns_override = false;
            network.split_dns_rules.clear();
        }
        render(&app);
        assert!(has_text(&content, "Shared networks"));
        assert!(!has_text(&content, "Network DNS") && !has_text(&content, "Access rules"));
        assert_eq!(count(&content, "Name"), 1, "only the saved network, which is ours");
        assert!(has_text(&content, "1234-5678"));

        button(&content, "Devices").emit_clicked();
        assert!(app.borrow().page == Page::Devices);

        set_page(&app, Page::Settings);
        assert!(!has_text(&content, "Networks") && !has_text(&content, "Network ID"));
    }
}
