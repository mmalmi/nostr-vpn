//! Windows machine-config and service-directory security regression tests.
//! Never touches an installed `NvpnService` or `C:\ProgramData\Nostr VPN`;
//! isolates every scenario under a temporary `PROGRAMDATA` root.
#![cfg(target_os = "windows")]

use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use nostr_vpn_core::config::AppConfig;
use nostr_vpn_core::windows_file_security::{
    ensure_protected_machine_dir, ensure_windows_service_config_path_safe,
    harden_windows_cleanup_file, open_exclusive_windows_instance_lock,
    read_optional_verified_file_to_string, read_verified_file_to_string,
    verify_protected_machine_dir_strict, verify_windows_service_config_for_reload,
};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
};

static PROGRAM_DATA_ENV_LOCK: Mutex<()> = Mutex::new(());

struct ProgramDataFixture {
    root: PathBuf,
    previous_program_data: Option<std::ffi::OsString>,
}

impl ProgramDataFixture {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "nvpn-win-svc-sec-{name}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).expect("create ProgramData fixture root");
        let previous_program_data = std::env::var_os("PROGRAMDATA");
        unsafe {
            std::env::set_var("PROGRAMDATA", &root);
        }
        Self {
            root,
            previous_program_data,
        }
    }

    fn machine_dir(&self) -> PathBuf {
        self.root.join("Nostr VPN")
    }

    fn config_path(&self) -> PathBuf {
        self.machine_dir().join("config.toml")
    }

    fn lock_path(&self) -> PathBuf {
        self.root
            .join("nVPN")
            .join("to.nostrvpn.nvpn.daemon.instance.lock")
    }
}

impl Drop for ProgramDataFixture {
    fn drop(&mut self) {
        unsafe {
            match &self.previous_program_data {
                Some(value) => std::env::set_var("PROGRAMDATA", value),
                None => std::env::remove_var("PROGRAMDATA"),
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn apply_dacl_sddl(path: &Path, is_dir: bool, protected: bool, sddl: &str) {
    let file = OpenOptions::new()
        .read(true)
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(if is_dir {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        })
        .open(path)
        .expect("open path for test DACL");
    let encoded: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut sd = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            encoded.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        )
    };
    assert_ne!(ok, 0, "parse test SDDL {sddl}");
    let mut present = 0;
    let mut acl = null_mut();
    let mut defaulted = 0;
    let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) };
    assert_ne!(ok, 0, "extract test DACL");
    let flags = DACL_SECURITY_INFORMATION
        | if protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    let err = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            flags,
            null_mut(),
            null_mut(),
            acl,
            null(),
        )
    };
    unsafe {
        LocalFree(sd);
    }
    assert_eq!(err, 0, "apply test DACL on {}", path.display());
}

fn create_directory_junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &link.display().to_string(),
            &target.display().to_string(),
        ])
        .status()
        .expect("invoke mklink /J");
    assert!(status.success(), "mklink /J failed");
}

#[test]
fn fresh_machine_config_creates_strict_admin_directory_and_protects_sidecars() {
    let _guard = PROGRAM_DATA_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let fixture = ProgramDataFixture::new("fresh");
    let config_path = fixture.config_path();

    ensure_windows_service_config_path_safe(&config_path)
        .expect("fresh machine config directory should be created securely");
    verify_protected_machine_dir_strict(&fixture.machine_dir())
        .expect("machine config dir must have strict protected Administrators/SYSTEM DACL");

    let mut config = AppConfig::generated();
    config.node_name = "fresh-admin-node".to_string();
    config
        .save(&config_path)
        .expect("save protected machine config");

    verify_windows_service_config_for_reload(&config_path)
        .expect("reload check must accept protected machine config");
    let loaded = AppConfig::load(&config_path).expect("load protected machine config");
    assert_eq!(loaded.node_name, "fresh-admin-node");

    // Control file fast-path returns None when missing, and verifies when present.
    let control_path = fixture.machine_dir().join("daemon.control");
    assert_eq!(
        read_optional_verified_file_to_string(&control_path).expect("missing control file"),
        None
    );
    fs::write(&control_path, "reload\n").expect("write control file");
    assert_eq!(
        read_optional_verified_file_to_string(&control_path).expect("valid control file"),
        Some("reload\n".to_string())
    );
}

#[test]
fn refuses_pre_planted_directory_with_non_admin_write_acl_without_touching_config() {
    let _guard = PROGRAM_DATA_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let fixture = ProgramDataFixture::new("preplanted");
    let machine_dir = fixture.machine_dir();
    let config_path = fixture.config_path();

    fs::create_dir_all(&machine_dir).expect("create pre-planted dir");
    // Simulate a directory writable/deletable by Users (explicit Modify ACE).
    apply_dacl_sddl(
        &machine_dir,
        true,
        true,
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)",
    );
    let planted = "node_name = \"planted-marker\"\nautoconnect = false\n";
    fs::write(&config_path, planted).expect("write planted config");

    let error = ensure_windows_service_config_path_safe(&config_path)
        .expect_err("must refuse pre-planted non-admin writable directory");
    assert!(
        error
            .to_string()
            .contains("refusing untrusted Windows service"),
        "unexpected error: {error:#}"
    );
    assert!(
        AppConfig::load(&config_path).is_err(),
        "AppConfig::load must refuse untrusted machine config"
    );
    assert!(
        verify_windows_service_config_for_reload(&config_path).is_err(),
        "reload must refuse untrusted machine config"
    );
    // File must not have been rewritten or merged.
    assert_eq!(
        fs::read_to_string(&config_path).expect("read untouched planted file"),
        planted
    );
}

#[test]
fn upgrades_legitimate_admin_inherited_programdata_dir_and_rejects_untrusted_child() {
    let _guard = PROGRAM_DATA_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let fixture = ProgramDataFixture::new("legacy-upgrade");
    let machine_dir = fixture.machine_dir();
    let config_path = fixture.config_path();

    // Give the fixture root ProgramData-like ACEs (`Users: RX` + `Users: CI Write`)
    // and let `Nostr VPN` inherit them, matching a legitimate v4.1.24 admin install.
    apply_dacl_sddl(
        &fixture.root,
        true,
        true,
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)",
    );
    fs::create_dir(&machine_dir).expect("create legacy inherited dir");
    fs::write(&config_path, "node_name = \"legacy-admin\"\n").expect("write legacy config");

    // Pre-hardening dir fails strict check before upgrade.
    assert!(verify_protected_machine_dir_strict(&machine_dir).is_err());

    // Safe preparation hardens the admin-owned dir and existing file in place.
    ensure_windows_service_config_path_safe(&config_path)
        .expect("legitimate admin-owned legacy dir should harden in place");
    verify_protected_machine_dir_strict(&machine_dir)
        .expect("upgraded directory must pass strict check");
    verify_windows_service_config_for_reload(&config_path)
        .expect("upgraded config must pass strict reload check");
    assert_eq!(
        read_verified_file_to_string(&config_path).expect("read upgraded config"),
        "node_name = \"legacy-admin\"\n"
    );

    // If a legacy dir has a child file writable by Users, upgrade must refuse.
    let fixture2 = ProgramDataFixture::new("legacy-tainted-child");
    let dir2 = fixture2.machine_dir();
    let cfg2 = fixture2.config_path();
    apply_dacl_sddl(
        &fixture2.root,
        true,
        true,
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)",
    );
    fs::create_dir(&dir2).expect("create legacy dir");
    fs::write(&cfg2, "node_name = \"ok\"\n").expect("write config");
    apply_dacl_sddl(
        &cfg2,
        false,
        true,
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;BU)",
    );
    assert!(
        ensure_windows_service_config_path_safe(&cfg2).is_err(),
        "must refuse legacy dir containing a Users-writable file"
    );
}

#[test]
fn rejects_directory_junction_and_hardlink_for_machine_and_user_configs() {
    let _guard = PROGRAM_DATA_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let fixture = ProgramDataFixture::new("reparse");
    let target_dir = fixture.root.join("real-target");
    fs::create_dir(&target_dir).expect("create junction target");
    fs::write(target_dir.join("config.toml"), "node_name = \"target\"\n").expect("write target");

    create_directory_junction(&fixture.machine_dir(), &target_dir);
    assert!(
        ensure_windows_service_config_path_safe(&fixture.config_path()).is_err(),
        "must refuse junction at machine config directory"
    );
    assert!(
        ensure_protected_machine_dir(&fixture.machine_dir()).is_err(),
        "ensure_protected_machine_dir must refuse junction"
    );

    // Hard link inside a non-ProgramData per-user directory must also be rejected.
    let user_dir = fixture.root.join("user-profile");
    fs::create_dir(&user_dir).expect("create user dir");
    let backing = user_dir.join("backing.toml");
    let hardlinked = user_dir.join("config.toml");
    fs::write(&backing, "node_name = \"backing\"\n").expect("write backing");
    fs::hard_link(&backing, &hardlinked).expect("create hard link");
    assert!(ensure_windows_service_config_path_safe(&hardlinked).is_err());
    assert!(read_verified_file_to_string(&hardlinked).is_err());
}

#[test]
fn protects_instance_lock_and_cleanup_journal_and_rejects_weak_lock_dir() {
    let _guard = PROGRAM_DATA_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let fixture = ProgramDataFixture::new("lock-and-cleanup");
    let lock_path = fixture.lock_path();

    let lock = open_exclusive_windows_instance_lock(&lock_path)
        .expect("acquire protected Windows instance lock");
    verify_protected_machine_dir_strict(lock_path.parent().unwrap())
        .expect("instance lock directory must have strict protected ACL");
    // Second open must fail while exclusive lock is held.
    assert!(open_exclusive_windows_instance_lock(&lock_path).is_err());
    drop(lock);

    // Weakening the lock dir must cause lock acquisition to fail.
    apply_dacl_sddl(
        lock_path.parent().unwrap(),
        true,
        true,
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)",
    );
    assert!(open_exclusive_windows_instance_lock(&lock_path).is_err());

    // Cleanup journal in protected machine dir gets hardened and rejects hardlinks.
    ensure_protected_machine_dir(&fixture.machine_dir()).expect("create machine dir");
    let cleanup = fixture.machine_dir().join("daemon.cleanup.json");
    fs::write(&cleanup, "{}").expect("write cleanup");
    harden_windows_cleanup_file(&cleanup).expect("harden cleanup journal");

    let decoy = fixture.machine_dir().join("decoy.json");
    fs::write(&decoy, "{}").expect("write decoy");
    fs::remove_file(&cleanup).expect("remove cleanup");
    fs::hard_link(&decoy, &cleanup).expect("hardlink cleanup");
    assert!(harden_windows_cleanup_file(&cleanup).is_err());
}
