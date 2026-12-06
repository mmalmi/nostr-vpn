    #[cfg(unix)]
    #[test]
    fn connect_vpn_resumes_running_daemon_without_elevated_start() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_service_test_dir("nvpn-app-core-resume");
        let calls_path = dir.join("calls.txt");
        let script_path = dir.join("nvpn");
        let calls_literal = calls_path
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let script = format!(
            r#"#!/bin/sh
CALLS="{calls_literal}"
printf '%s\n' "$*" >> "$CALLS"
if [ "$1" = "service" ] && [ "$2" = "status" ]; then
  cat <<'JSON'
{{"supported":true,"installed":true,"disabled":false,"loaded":true,"running":true,"pid":123,"label":"fi.siriusbusiness.nvpn.test","binary_version":"test"}}
JSON
  exit 0
fi
if [ "$1" = "status" ]; then
  cat <<'JSON'
{{"daemon":{{"running":true,"state":{{"updated_at":1,"binary_version":"test","local_endpoint":"","advertised_endpoint":"","listen_port":0,"vpn_enabled":false,"vpn_active":false,"vpn_status":"Paused","expected_peer_count":0,"connected_peer_count":0,"mesh_ready":false,"peers":[]}}}}}}
JSON
  exit 0
fi
if [ "$1" = "resume" ]; then
  exit 0
fi
if [ "$1" = "start" ]; then
  echo "unexpected elevated start" >&2
  exit 42
fi
exit 0
"#
        );
        fs::write(&script_path, script).expect("write fake nvpn");
        let mut permissions = fs::metadata(&script_path)
            .expect("fake nvpn metadata")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).expect("make fake nvpn executable");

        let error = anyhow!("boom");
        let mut runtime = NativeAppRuntime::from_startup_error(&error);
        runtime.startup_error = None;
        runtime.last_error.clear();
        runtime.config_path = dir.join("config.toml");
        create_test_network(&mut runtime, "Home");
        runtime
            .config
            .save(&runtime.config_path)
            .expect("save test config");
        runtime.nvpn_bin = Some(script_path);

        runtime.dispatch(NativeAppAction::ConnectVpn);

        let calls = fs::read_to_string(&calls_path).expect("read fake nvpn calls");
        assert!(calls.contains("resume --config"));
        assert!(!calls.contains("start --daemon --connect"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_connect_without_service_does_not_start_or_prompt() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_service_test_dir("nvpn-app-core-no-service");
        let calls_path = dir.join("calls.txt");
        let script_path = dir.join("nvpn");
        let calls_literal = calls_path
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let script = format!(
            r#"#!/bin/sh
CALLS="{calls_literal}"
printf '%s\n' "$*" >> "$CALLS"
if [ "$1" = "service" ] && [ "$2" = "status" ]; then
  cat <<'JSON'
{{"supported":true,"installed":false,"disabled":false,"loaded":false,"running":false,"pid":null,"label":"fi.siriusbusiness.nvpn.test","binary_version":""}}
JSON
  exit 0
fi
if [ "$1" = "status" ]; then
  cat <<'JSON'
{{"daemon":{{"running":false,"state":null}}}}
JSON
  exit 0
fi
if [ "$1" = "start" ]; then
  echo "unexpected start" >&2
  exit 42
fi
exit 0
"#
        );
        fs::write(&script_path, script).expect("write fake nvpn");
        let mut permissions = fs::metadata(&script_path)
            .expect("fake nvpn metadata")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).expect("make fake nvpn executable");

        let error = anyhow!("boom");
        let mut runtime = NativeAppRuntime::from_startup_error(&error);
        runtime.startup_error = None;
        runtime.last_error.clear();
        runtime.config_path = dir.join("config.toml");
        create_test_network(&mut runtime, "Home");
        runtime
            .config
            .save(&runtime.config_path)
            .expect("save test config");
        runtime.nvpn_bin = Some(script_path);

        runtime.dispatch(NativeAppAction::ConnectVpn);

        let calls = fs::read_to_string(&calls_path).expect("read fake nvpn calls");
        assert!(calls.contains("service status --json --skip-binary-version --config"));
        assert!(calls.contains(
            "status --json --include-join-request --discover-secs 0 --config"
        ));
        assert!(!calls.contains("start --daemon --connect"));
        assert_eq!(runtime.last_error, "Install background service first");
        assert!(!runtime.vpn_enabled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_service_action_shell_command_quotes_bundled_cli_path() {
        let command = macos_service_action_shell_command(
            Path::new("/Applications/Nostr VPN.app/Contents/Resources/nvpn"),
            &["service", "install", "--force"],
        );

        assert!(command.starts_with("'/Applications/Nostr VPN.app/Contents/Resources/nvpn' "));
        assert!(command.contains(" 'service' 'install' '--force'"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_config_apply_failure_does_not_request_administrator_privileges() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct CountingPrivilegedRunner {
            calls: Arc<AtomicUsize>,
        }

        impl PrivilegedCommandRunner for CountingPrivilegedRunner {
            fn run(&self, _executable: String, _args: Vec<String>) -> PrivilegedCommandOutput {
                self.calls.fetch_add(1, Ordering::Relaxed);
                PrivilegedCommandOutput {
                    success: true,
                    cancelled: false,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                }
            }
        }

        let dir = unique_service_test_dir("nvpn-app-core-config-no-admin");
        let script_path = dir.join("nvpn");
        fs::write(&script_path, "#!/bin/sh\necho daemon unavailable >&2\nexit 1\n")
            .expect("write fake nvpn");
        let mut permissions = fs::metadata(&script_path)
            .expect("fake nvpn metadata")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).expect("make fake nvpn executable");

        let calls = Arc::new(AtomicUsize::new(0));
        let error = anyhow!("boom");
        let mut runtime = NativeAppRuntime::from_startup_error(&error);
        runtime.startup_error = None;
        runtime.config_path = dir.join("config.toml");
        runtime.nvpn_bin = Some(script_path);
        runtime.service_installed = true;
        runtime.privileged_command_runner = Some(PrivilegedCommandRunnerHandle(Arc::new(
            CountingPrivilegedRunner {
                calls: Arc::clone(&calls),
            },
        )));

        let error = runtime
            .apply_macos_config_source(&dir.join("staged.toml"))
            .expect_err("daemon failure should be surfaced");

        assert!(
            error.to_string().contains("background service"),
            "{error:#}"
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(
            !runtime.config_path.exists(),
            "failed daemon apply unexpectedly wrote the config directly"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_disabled_service_saves_config_directly() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_service_test_dir("nvpn-app-core-disabled-service-config");
        let calls_path = dir.join("calls.txt");
        let script_path = dir.join("nvpn");
        let calls_literal = calls_path
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let script = format!(
            r#"#!/bin/sh
CALLS="{calls_literal}"
printf '%s\n' "$*" >> "$CALLS"
if [ "$1" = "service" ] && [ "$2" = "status" ]; then
  cat <<'JSON'
{{"supported":true,"installed":true,"disabled":true,"loaded":false,"running":false,"pid":null,"label":"fi.siriusbusiness.nvpn.test","binary_version":"test"}}
JSON
  exit 0
fi
if [ "$1" = "status" ]; then
  cat <<'JSON'
{{"daemon":{{"running":false,"state":null}}}}
JSON
  exit 0
fi
exit 42
"#
        );
        fs::write(&script_path, script).expect("write fake nvpn");
        let mut permissions = fs::metadata(&script_path)
            .expect("fake nvpn metadata")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).expect("make fake nvpn executable");

        let error = anyhow!("boom");
        let mut runtime = NativeAppRuntime::from_startup_error(&error);
        runtime.startup_error = None;
        runtime.config_path = dir.join("config.toml");
        runtime.nvpn_bin = Some(script_path);
        runtime
            .config
            .save(&runtime.config_path)
            .expect("save initial config");

        runtime.dispatch(NativeAppAction::GetState);
        assert!(runtime.service_installed);
        assert!(runtime.service_disabled);
        assert!(!runtime.service_running);
        assert!(!runtime.daemon_running);
        runtime.dispatch(NativeAppAction::UpdateSettings {
            patch: SettingsPatch {
                node_name: Some("Disabled service edit".to_string()),
                ..SettingsPatch::default()
            },
        });

        let saved = AppConfig::load(&runtime.config_path).expect("load directly saved config");
        assert_eq!(saved.node_name, "Disabled service edit");
        assert!(runtime.last_error.is_empty(), "{}", runtime.last_error);
        let calls = fs::read_to_string(&calls_path).expect("read fake nvpn calls");
        assert!(
            !calls
                .lines()
                .any(|line| line.starts_with("apply-config-daemon ")),
            "disabled service config save invoked the daemon:\n{calls}"
        );
        assert!(
            fs::read_dir(&dir)
                .expect("read test directory")
                .flatten()
                .all(|entry| !entry.file_name().to_string_lossy().contains(".apply-")),
            "disabled service config save left a daemon apply source"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_service_config_save_requests_exactly_one_reload() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_service_test_dir("nvpn-app-core-single-config-reload");
        let calls_path = dir.join("calls.txt");
        let script_path = dir.join("nvpn");
        let calls_literal = calls_path
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let script = format!(
            r#"#!/bin/sh
CALLS="{calls_literal}"
printf '%s\n' "$*" >> "$CALLS"
if [ "$1" = "service" ] && [ "$2" = "status" ]; then
  cat <<'JSON'
{{"supported":true,"installed":true,"disabled":false,"loaded":true,"running":true,"pid":123,"label":"fi.siriusbusiness.nvpn.test","binary_version":"test"}}
JSON
  exit 0
fi
if [ "$1" = "status" ]; then
  cat <<'JSON'
{{"daemon":{{"running":true,"state":{{"updated_at":1,"binary_version":"test","local_endpoint":"","advertised_endpoint":"","listen_port":0,"vpn_enabled":true,"vpn_active":true,"vpn_status":"VPN on","expected_peer_count":0,"connected_peer_count":0,"mesh_ready":true,"peers":[]}}}}}}
JSON
fi
exit 0
"#
        );
        fs::write(&script_path, script).expect("write fake nvpn");
        let mut permissions = fs::metadata(&script_path)
            .expect("fake nvpn metadata")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).expect("make fake nvpn executable");

        let error = anyhow!("boom");
        let mut runtime = NativeAppRuntime::from_startup_error(&error);
        runtime.startup_error = None;
        runtime.last_error.clear();
        runtime.config_path = dir.join("config.toml");
        create_test_network(&mut runtime, "Home");
        runtime
            .config
            .save(&runtime.config_path)
            .expect("save initial config");
        runtime.nvpn_bin = Some(script_path);
        runtime.service_installed = false;
        runtime.service_running = false;
        runtime.daemon_running = false;

        runtime
            .save_reload_and_refresh()
            .expect("save config through running service");

        let calls = fs::read_to_string(&calls_path).expect("read fake nvpn calls");
        assert!(calls.lines().any(|line| line.starts_with("service status ")));
        assert_eq!(calls.lines().filter(|line| line.starts_with("apply-config-daemon ")).count(), 1);
        assert!(
            !calls.lines().any(|line| line.starts_with("reload ")),
            "apply-config-daemon already reloads the service; calls were:\n{calls}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_service_install_waits_for_transient_startup_transition() {
        use std::os::unix::fs::PermissionsExt;

        #[derive(Debug)]
        struct NoopPrivilegedRunner;

        impl PrivilegedCommandRunner for NoopPrivilegedRunner {
            fn run(&self, _executable: String, _args: Vec<String>) -> PrivilegedCommandOutput {
                PrivilegedCommandOutput {
                    success: true,
                    cancelled: false,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                }
            }
        }

        let dir = unique_service_test_dir("nvpn-app-core-install-transition");
        let counter_path = dir.join("status-count.txt");
        let script_path = dir.join("nvpn");
        let counter_literal = counter_path
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let script = format!(
            r#"#!/bin/sh
COUNTER="{counter_literal}"
if [ "$1" = "service" ] && [ "$2" = "status" ]; then
  count=0
  if [ -f "$COUNTER" ]; then
    count=$(cat "$COUNTER")
  fi
  count=$((count + 1))
  printf '%s' "$count" > "$COUNTER"
  if [ "$count" -lt 3 ]; then
    cat <<'JSON'
{{"supported":true,"installed":true,"disabled":false,"loaded":true,"running":false,"pid":null,"label":"fi.siriusbusiness.nvpn.test","binary_version":"4.1.27"}}
JSON
  else
    cat <<'JSON'
{{"supported":true,"installed":true,"disabled":false,"loaded":true,"running":true,"pid":456,"label":"fi.siriusbusiness.nvpn.test","binary_version":"4.1.27"}}
JSON
  fi
  exit 0
fi
if [ "$1" = "status" ]; then
  cat <<'JSON'
{{"daemon":{{"running":true,"state":{{"updated_at":1,"binary_version":"4.1.27","local_endpoint":"","advertised_endpoint":"","listen_port":0,"vpn_enabled":false,"vpn_active":false,"vpn_status":"Paused","expected_peer_count":0,"connected_peer_count":0,"mesh_ready":false,"peers":[]}}}}}}
JSON
  exit 0
fi
exit 0
"#
        );
        fs::write(&script_path, script).expect("write fake nvpn");
        let mut permissions = fs::metadata(&script_path)
            .expect("fake nvpn metadata")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).expect("make fake nvpn executable");

        let error = anyhow!("boom");
        let mut runtime = NativeAppRuntime::from_startup_error(&error);
        runtime.startup_error = None;
        runtime.last_error.clear();
        runtime.config_path = dir.join("config.toml");
        create_test_network(&mut runtime, "Home");
        runtime
            .config
            .save(&runtime.config_path)
            .expect("save test config");
        runtime.nvpn_bin = Some(script_path);
        runtime.expected_service_binary_version = "4.1.27".into();
        runtime.privileged_command_runner =
            Some(PrivilegedCommandRunnerHandle(Arc::new(NoopPrivilegedRunner)));

        runtime.dispatch(NativeAppAction::InstallSystemService);

        assert!(runtime.last_error.is_empty(), "{}", runtime.last_error);
        assert!(runtime.service_installed);
        assert!(runtime.service_running);
        assert_eq!(runtime.service_binary_version, "4.1.27");
        assert_eq!(
            fs::read_to_string(&counter_path)
                .expect("read status poll count")
                .trim(),
            "3"
        );

        let _ = fs::remove_dir_all(&dir);
    }
