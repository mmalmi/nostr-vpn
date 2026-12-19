#[cfg(test)]
mod started_runtime_journal_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn successful_start_journal_returns_the_owned_runtime() {
        let rollback_called = Arc::new(AtomicBool::new(false));
        let rollback_observer = Arc::clone(&rollback_called);
        let runtime = persist_started_runtime_or_rollback(
            42_u8,
            |_| Ok(()),
            move |_| async move {
                rollback_observer.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect("successful journal keeps runtime owned");
        assert_eq!(runtime, 42);
        assert!(!rollback_called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn failed_start_journal_rolls_back_before_returning_the_error() {
        let rollback_called = Arc::new(AtomicBool::new(false));
        let rollback_observer = Arc::clone(&rollback_called);
        let error = persist_started_runtime_or_rollback(
            42_u8,
            |_| Err(anyhow!("journal unavailable")),
            move |_| async move {
                rollback_observer.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect_err("failed journal must fail startup");
        assert!(rollback_called.load(Ordering::SeqCst));
        assert!(
            error
                .to_string()
                .contains("started runtime was rolled back")
        );
    }

    #[tokio::test]
    async fn failed_start_journal_reports_a_failed_rollback() {
        let error = persist_started_runtime_or_rollback(
            42_u8,
            |_| Err(anyhow!("journal unavailable")),
            |_| async { Err(anyhow!("route cleanup failed")) },
        )
        .await
        .expect_err("failed journal and rollback must fail startup");
        let message = error.to_string();
        assert!(message.contains("journal unavailable"));
        assert!(message.contains("route cleanup failed"));
    }
}

#[cfg(all(test, target_os = "windows"))]
mod windows_network_cleanup_journal_tests {
    use super::*;

    #[test]
    fn profile_journal_survives_replacement_and_rejects_linked_input() {
        let dir = std::env::temp_dir().join(format!("nvpn-profile-{}", rand::random::<u128>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("daemon.cleanup.json");
        let state = DaemonNetworkCleanupState::default();
        for _ in 0..2 {
            write_daemon_network_cleanup_state(&path, &state).unwrap();
            let restored = read_daemon_network_cleanup_state(&path).unwrap().unwrap();
            assert_eq!(
                serde_json::to_value(restored).unwrap(),
                serde_json::to_value(&state).unwrap()
            );
        }
        fs::hard_link(&path, dir.join("linked")).unwrap();
        assert!(read_daemon_network_cleanup_state(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    fn native_cleanup(
        owner_token: &str,
        service_owned: bool,
        config_owned: bool,
    ) -> crate::wg_upstream_runtime::WindowsNativeWireGuardCleanupState {
        serde_json::from_value(serde_json::json!({
            "name": "nvpn-wg-exit",
            "config_path": r"C:\ProgramData\nostr-vpn\wireguard\owner\nvpn-wg-exit.conf",
            "wireguard_exe": r"C:\Program Files\WireGuard\wireguard.exe",
            "owner_token": owner_token,
            "service_owned": service_owned,
            "config_owned": config_owned,
        }))
        .expect("native cleanup fixture")
    }

    #[test]
    fn periodic_persist_retains_inflight_native_intent_but_not_completed_dns() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nvpn-windows-cleanup-journal-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create test directory");
        let config_path = dir.join("config.toml");
        let cleanup_path = daemon_network_cleanup_file_path(&config_path).expect("cleanup path");
        let owner_token = "nvpn-test-periodic-persist";
        let owned = native_cleanup(owner_token, true, true);
        let routes: crate::wg_upstream_runtime::WindowsRouteCleanupSnapshot =
            serde_json::from_value(serde_json::json!({
                "owned_routes": [{
                    "prefix": "198.51.100.20/32",
                    "interface_index": 4,
                    "next_hop": "192.0.2.1",
                    "metric": 1,
                    "interface_identity": "test-interface"
                }]
            }))
            .expect("route cleanup fixture");

        persist_windows_native_wireguard_cleanup_intent(&config_path, &owned)
            .expect("persist native intent");
        persist_windows_route_cleanup_intent(&config_path, &routes, true)
            .expect("persist route intent");
        persist_fips_secure_dns_cleanup_intent(
            &config_path,
            &crate::secure_dns_runtime::SystemDnsCleanupIntent::WindowsInterface(47),
        )
        .expect("persist secure DNS intent");

        // Native startup has not yet installed the handle in
        // runtime.wg_upstream. Periodic state persistence must retain its
        // write-ahead ownership while retiring successfully-cleaned DNS.
        persist_fips_daemon_network_cleanup_state(&config_path, None).expect("periodic persist");
        let retained = read_daemon_network_cleanup_state(&cleanup_path)
            .expect("read retained state")
            .expect("native ownership remains");
        assert_eq!(retained.native_wireguard.len(), 1);
        assert_eq!(
            serde_json::to_value(&retained.native_wireguard[0])
                .expect("serialize retained native state")["owner_token"],
            owner_token
        );
        assert!(
            !retained.routes.is_empty(),
            "periodic persistence must retain write-ahead route ownership"
        );
        assert!(retained.secure_dns_interface_indexes.is_empty());

        let completed = native_cleanup(owner_token, false, false);
        persist_windows_native_wireguard_cleanup_intent(&config_path, &completed)
            .expect("remove exact completed native intent");
        persist_windows_route_cleanup_intent(&config_path, &routes, false)
            .expect("remove exact completed route intent");
        persist_fips_daemon_network_cleanup_state(&config_path, None)
            .expect("periodic persist after cleanup");
        assert!(
            !cleanup_path.exists(),
            "successful exact native cleanup must not be resurrected"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_cleanup_journal_files {
    use super::*;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{MetadataExt as _, symlink};

    fn fixture() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("nvpn-cleanup-trust-{}", rand::random::<u128>()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn private_cleanup_journal_round_trip_preserves_padded_snapshot() {
        let dir = fixture();
        let path = dir.join("cleanup/daemon.cleanup.json");
        assert!(read_daemon_network_cleanup_state(&path).unwrap().is_none());
        let state = DaemonNetworkCleanupState::default();
        write_daemon_network_cleanup_state(&path, &state).unwrap();
        let mut padded = fs::read(&path).unwrap();
        padded.extend_from_slice(b"\n\0\0");
        fs::write(&path, &padded).unwrap();
        let restored = read_daemon_network_cleanup_state(&path).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(restored).unwrap(),
            serde_json::to_value(state).unwrap()
        );
        assert_eq!(fs::read(&path).unwrap(), padded);
        fs::remove_file(&path).unwrap();
        assert!(read_daemon_network_cleanup_state(&path).unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unsafe_cleanup_journal_permissions_are_not_repaired_or_discarded() {
        let dir = fixture();
        let path = dir.join("cleanup/daemon.cleanup.json");
        let state = DaemonNetworkCleanupState::default();
        write_daemon_network_cleanup_state(&path, &state).unwrap();
        let original = fs::read(&path).unwrap();
        for mode in [0o640, 0o666] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(read_daemon_network_cleanup_state(&path).is_err());
            assert!(write_daemon_network_cleanup_state(&path, &state).is_err());
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, mode);
            assert_eq!(fs::read(&path).unwrap(), original);
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let parent = path.parent().unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read_daemon_network_cleanup_state(&path).is_err());
        assert!(write_daemon_network_cleanup_state(&path, &state).is_err());
        assert_eq!(fs::metadata(parent).unwrap().mode() & 0o777, 0o777);
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cleanup_journal_links_and_fifo_are_rejected_without_mutation() {
        let dir = fixture();
        let path = dir.join("cleanup/daemon.cleanup.json");
        let state = DaemonNetworkCleanupState::default();
        write_daemon_network_cleanup_state(&path, &state).unwrap();
        let target = dir.join("target");
        fs::rename(&path, &target).unwrap();
        let original = fs::read(&target).unwrap();
        for hard_link in [false, true] {
            if hard_link {
                fs::hard_link(&target, &path).unwrap();
            } else {
                symlink(&target, &path).unwrap();
            }
            assert!(read_daemon_network_cleanup_state(&path).is_err());
            assert!(write_daemon_network_cleanup_state(&path, &state).is_err());
            assert_eq!(fs::read(&target).unwrap(), original);
            assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);
            fs::remove_file(&path).unwrap();
        }
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(read_daemon_network_cleanup_state(&path).is_err());
        assert!(write_daemon_network_cleanup_state(&path, &state).is_err());
        assert!(!fs::metadata(&path).unwrap().is_file());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cleanup_read_remains_bound_to_validated_directory_and_file() {
        let dir = fixture();
        let path = dir.join("cleanup/daemon.cleanup.json");
        write_daemon_network_cleanup_state(&path, &DaemonNetworkCleanupState::default()).unwrap();
        let original = fs::read(&path).unwrap();
        let directory = open_linux_daemon_cleanup_directory(&path, false)
            .unwrap()
            .unwrap();
        let retained = dir.join("retained");
        fs::rename(path.parent().unwrap(), &retained).unwrap();
        let replacement = dir.join("replacement");
        fs::create_dir(&replacement).unwrap();
        fs::write(
            replacement.join("daemon.cleanup.json"),
            b"untrusted replacement",
        )
        .unwrap();
        symlink(&replacement, path.parent().unwrap()).unwrap();
        assert!(read_daemon_network_cleanup_state(&path).is_err());
        let mut file = open_linux_daemon_cleanup_file(&directory, &path)
            .unwrap()
            .unwrap();
        let retained_file = retained.join("daemon.cleanup.json");
        fs::rename(&retained_file, retained.join("opened.json")).unwrap();
        fs::write(&retained_file, b"another replacement").unwrap();
        let mut read = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut read).unwrap();
        assert_eq!(read, original);
        assert_eq!(
            fs::read(replacement.join("daemon.cleanup.json")).unwrap(),
            b"untrusted replacement"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[ignore = "requires root; isolated filesystem fixtures only"]
    fn root_cleanup_journal_rejects_unprivileged_ownership() {
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "run this ownership regression as root"
        );
        let dir = fixture();
        let path = dir.join("cleanup/daemon.cleanup.json");
        let state = DaemonNetworkCleanupState::default();
        write_daemon_network_cleanup_state(&path, &state).unwrap();
        let original = fs::read(&path).unwrap();
        std::os::unix::fs::chown(&path, Some(1), None).unwrap();
        assert!(read_daemon_network_cleanup_state(&path).is_err());
        assert!(write_daemon_network_cleanup_state(&path, &state).is_err());
        assert_eq!(fs::metadata(&path).unwrap().uid(), 1);
        assert_eq!(fs::read(&path).unwrap(), original);
        std::os::unix::fs::chown(&path, Some(0), None).unwrap();
        std::os::unix::fs::chown(path.parent().unwrap(), Some(1), None).unwrap();
        assert!(read_daemon_network_cleanup_state(&path).is_err());
        assert!(write_daemon_network_cleanup_state(&path, &state).is_err());
        assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().uid(), 1);
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_dir_all(dir).unwrap();
    }
}
