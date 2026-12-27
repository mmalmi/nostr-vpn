//! Filesystem regression tests for Linux root-owned service artifacts and logs.
#![cfg(target_os = "linux")]

#[path = "../src/linux_privileged_files.rs"]
mod linux_privileged_files;

use linux_privileged_files::*;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};

struct Fixture(PathBuf);

impl Fixture {
    fn user() -> Self {
        let path = std::env::temp_dir().join(format!(
            "nvpn-linux-files-fixture-{:032x}",
            rand::random::<u128>()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn root() -> Self {
        require_root().expect("run this fixture as root explicitly");
        let path = Path::new("/var/log").join(format!(
            "nvpn-privileged-fixture-{:032x}",
            rand::random::<u128>()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_protected(path: &Path, mode: u32) {
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_file());
    assert_eq!((metadata.uid(), metadata.gid()), (0, 0));
    assert_eq!(metadata.mode() & 0o7777, mode);
    assert_eq!(metadata.nlink(), 1);
    validate_artifact(path).unwrap();
}

#[test]
fn log_file_path_lives_under_var_log_nvpn_and_resolves_symlink_aliases() {
    let fixture = Fixture::user();
    let config = fixture.path("config.toml");
    fs::write(&config, "").unwrap();
    let alias = fixture.path("alias.toml");
    symlink(&config, &alias).unwrap();

    let log = log_file_path(&config).unwrap();
    assert!(log.starts_with("/var/log/nvpn"));
    assert_eq!(log.file_name().and_then(|v| v.to_str()), Some("daemon.log"));
    assert!(!log.starts_with(&fixture.0));
    assert_eq!(log_file_path(&alias).unwrap(), log);

    let missing = fixture.path("missing/config.toml");
    let missing_log = log_file_path(&missing).unwrap();
    assert!(missing_log.starts_with("/var/log/nvpn"));
    assert_ne!(missing_log, log);
}

#[test]
fn non_root_privileged_operations_fail_without_writing() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = Fixture::user();
    let log = fixture.path("daemon.log");
    let target = fixture.path("artifact");
    assert!(open_daemon_log(&log).is_err());
    assert!(publish(&mut &b"unit"[..], &target, 0o644, false).is_err());
    assert!(install_executable(Path::new("/bin/true"), &target).is_err());
    assert!(!log.exists());
    assert!(!target.exists());
}

#[test]
fn protected_directory_rejects_relative_parent_traversal_and_untrusted_dirs() {
    assert!(protected_directory(Path::new("relative/dir"), false).is_err());
    assert!(protected_directory(Path::new("/var/log/../tmp"), false).is_err());
    let fixture = Fixture::user();
    // /tmp is world-writable (1777) and fixture is user-owned when non-root.
    assert!(protected_directory(&fixture.0, false).is_err());
}

#[test]
#[ignore = "requires root; only creates isolated filesystem fixtures"]
fn root_daemon_log_is_user_readable_and_blocks_symlinks_hardlinks_and_parent_swaps() {
    let fixture = Fixture::root();
    let log_dir = fixture.path("site-a");
    let log = log_dir.join("daemon.log");

    let mut file = open_daemon_log(&log).unwrap();
    writeln!(file, "hello service log").unwrap();
    drop(file);
    assert_protected(&log, 0o644);
    assert_eq!(
        fs::symlink_metadata(&log_dir).unwrap().mode() & 0o777,
        0o755
    );

    // Unprivileged reader can read daemon.log, but cannot write or unlink it.
    let path_c = std::ffi::CString::new(log.as_os_str().as_bytes()).unwrap();
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        unsafe {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(65534) != 0
                || libc::setuid(65534) != 0
            {
                libc::_exit(2);
            }
            if libc::open(path_c.as_ptr(), libc::O_RDONLY) < 0 {
                libc::_exit(3);
            }
            if libc::open(path_c.as_ptr(), libc::O_WRONLY) >= 0
                || libc::unlink(path_c.as_ptr()) == 0
            {
                libc::_exit(4);
            }
            libc::_exit(0);
        }
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert_eq!(status, 0, "unprivileged users must read but not mutate log");

    // Compaction writes daemon.log.1 inside the protected directory.
    let mut file = open_daemon_log(&log).unwrap();
    write!(file, "line-one\nline-two\nline-three\n").unwrap();
    drop(file);
    assert!(compact_daemon_log(&log, 20, 18, 12345).unwrap());
    assert_protected(&log, 0o644);
    assert_protected(&log_dir.join("daemon.log.1"), 0o644);
    assert!(
        fs::read_to_string(&log)
            .unwrap()
            .contains("compacted at 12345")
    );

    // Leaf symlink and hardlink are rejected without touching victim.
    let victim = fixture.path("victim");
    fs::write(&victim, b"preserved").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o640)).unwrap();

    for hard in [false, true] {
        let linked = log_dir.join("linked.log");
        if hard {
            fs::hard_link(&victim, &linked).unwrap();
        } else {
            symlink(&victim, &linked).unwrap();
        }
        assert!(open_daemon_log(&linked).is_err());
        assert!(compact_daemon_log(&linked, 1, 1, 12345).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"preserved");
        assert_eq!(fs::symlink_metadata(&victim).unwrap().mode() & 0o777, 0o640);
        fs::remove_file(&linked).unwrap();
    }

    // Swapped parent directory symlink is rejected without touching victim dir.
    let victim_dir = fixture.path("victim-dir");
    fs::create_dir(&victim_dir).unwrap();
    let swapped = fixture.path("swapped");
    symlink(&victim_dir, &swapped).unwrap();
    assert!(open_daemon_log(&swapped.join("daemon.log")).is_err());
    assert!(!victim_dir.join("daemon.log").exists());

    // Group-writable or non-root log directory is rejected.
    let bad_dir = fixture.path("bad-dir");
    fs::create_dir(&bad_dir).unwrap();
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(open_daemon_log(&bad_dir.join("daemon.log")).is_err());
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o755)).unwrap();
    chown(&bad_dir, Some(65534), None).unwrap();
    assert!(open_daemon_log(&bad_dir.join("daemon.log")).is_err());

    // Publish replaces a symlink atomically without writing through to victim.
    let unit = fixture.path("nvpn.service");
    symlink(&victim, &unit).unwrap();
    publish(&mut &b"[Unit]\n"[..], &unit, 0o644, true).unwrap();
    assert_protected(&unit, 0o644);
    assert_eq!(fs::read(&unit).unwrap(), b"[Unit]\n");
    assert_eq!(fs::read(&victim).unwrap(), b"preserved");

    // install_executable copies into a root-owned 0755 inode.
    let src_dir = fixture.path("src-user");
    fs::create_dir(&src_dir).unwrap();
    let src_bin = src_dir.join("nvpn");
    fs::write(&src_bin, b"#!/bin/sh\n").unwrap();
    chown(&src_bin, Some(65534), Some(65534)).unwrap();
    let dest_bin = fixture.path("installed-nvpn");
    install_executable(&src_bin, &dest_bin).unwrap();
    assert_protected(&dest_bin, 0o755);
}
