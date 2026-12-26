#[cfg(any(target_os = "linux", test))]
const LINUX_EGRESS_GUARD_UNIT: &str = "nvpn-egress-guard.service";

#[cfg(target_os = "linux")]
fn linux_guard_service_unit_path() -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{LINUX_EGRESS_GUARD_UNIT}"))
}

#[cfg(target_os = "linux")]
fn linux_service_unit_path() -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{LINUX_SERVICE_UNIT_NAME}"))
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_service_binary_path() -> PathBuf {
    PathBuf::from("/usr/local/bin/nvpn")
}

// `enable --now` and `disable --now` need systemd v220+. Some NAS and embedded
// hosts ship older systemd that rejects `--now`, so run the equivalent steps
// separately.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_service_enable_steps(unit: &str) -> [[&str; 2]; 2] {
    [["enable", unit], ["start", unit]]
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_service_disable_steps(unit: &str) -> [[&str; 2]; 2] {
    [["stop", unit], ["disable", unit]]
}

#[cfg(target_os = "linux")]
fn linux_install_service(
    executable: &Path,
    config_path: &Path,
    iface: &str,
    mesh_refresh_interval_secs: u64,
    force: bool,
) -> Result<()> {
    crate::linux_privileged_files::require_root()?;
    if !linux_systemctl_available() {
        return Err(anyhow!("systemd (systemctl) is not available on this host"));
    }

    let unit_path = linux_service_unit_path();
    if unit_path.exists() && !force {
        let existing = fs::read_to_string(&unit_path).unwrap_or_default();
        let needs_security_rewrite = linux_service_unit_matches_config(&existing, config_path)
            && linux_service_unit_has_legacy_log_redirect(&existing);
        if !needs_security_rewrite {
            println!(
                "service already installed at {} (pass --force to reinstall)",
                unit_path.display()
            );
            return Ok(());
        }
    }

    let service_executable = linux_service_binary_path();
    let unit = linux_service_unit_content(
        &service_executable,
        config_path,
        iface,
        mesh_refresh_interval_secs,
    )?;
    let guard_unit = linux_guard_service_unit_content(&service_executable, config_path)?;
    for step in linux_service_disable_steps(LINUX_SERVICE_UNIT_NAME) {
        let _ = run_systemctl_allow_missing(&step, "disable/stop existing service", true);
    }
    stop_existing_daemons_before_service_install(config_path)?;
    // Persist protection in root storage before installing/enabling the boot
    // unit. It remains readable when the user's home is locked at boot.
    {
        let _lock = acquire_daemon_instance_lock(config_path)?;
        crate::linux_exit_intent::initialize(config_path, None)?;
    }
    let log_dir = crate::linux_privileged_files::log_directory(config_path)?;
    crate::linux_privileged_files::protected_directory(&log_dir, true)?;
    crate::linux_privileged_files::install_executable(executable, &service_executable)?;
    crate::linux_privileged_files::publish(&mut unit.as_bytes(), &unit_path, 0o644, true)?;
    crate::linux_privileged_files::publish(
        &mut guard_unit.as_bytes(),
        &linux_guard_service_unit_path(),
        0o644,
        true,
    )?;
    run_systemctl_checked(&["daemon-reload"], "reload systemd")?;
    for step in linux_service_enable_steps(LINUX_EGRESS_GUARD_UNIT) {
        run_systemctl_checked(&step, "enable/start egress protection")?;
    }
    for step in linux_service_enable_steps(LINUX_SERVICE_UNIT_NAME) {
        run_systemctl_checked(&step, "enable/start service")?;
    }
    println!("installed system service: {}", unit_path.display());
    println!("label: {LINUX_SERVICE_UNIT_NAME}");
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_uninstall_service(config_path: &Path) -> Result<()> {
    if !linux_systemctl_available() {
        return Err(anyhow!("systemd (systemctl) is not available on this host"));
    }

    let identity = fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
    let config_path = identity.as_path();
    let unit_path = linux_service_unit_path();
    if unit_path.exists() && !linux_service_unit_matches_config(&fs::read_to_string(&unit_path)?, config_path) {
        return Err(anyhow!("installed Linux service belongs to another configuration"));
    }
    for step in linux_service_disable_steps(LINUX_SERVICE_UNIT_NAME) {
        run_systemctl_allow_missing(&step, "disable/stop service", true)?;
    }

    let _lock = acquire_daemon_instance_lock(config_path)?;
    crate::linux_exit_intent::release_for_uninstall(config_path)?;
    for step in linux_service_disable_steps(LINUX_EGRESS_GUARD_UNIT) {
        run_systemctl_allow_missing(&step, "disable/stop egress protection service", true)?;
    }
    let guard_unit_path = linux_guard_service_unit_path();
    if guard_unit_path.exists() {
        fs::remove_file(guard_unit_path)?;
    }
    let unit_path = linux_service_unit_path();
    if unit_path.exists() {
        fs::remove_file(&unit_path)
            .with_context(|| format!("failed to remove {}", unit_path.display()))?;
        println!("removed system service unit: {}", unit_path.display());
    } else {
        println!("system service unit not found: {}", unit_path.display());
    }

    run_systemctl_checked(&["daemon-reload"], "reload systemd")?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_query_service_status(
    config_path: &Path,
    include_binary_version: bool,
) -> Result<ServiceStatusView> {
    let unit_path = linux_service_unit_path();
    let unit = fs::read_to_string(&unit_path).ok();
    let installed = unit
        .as_deref()
        .is_some_and(|unit| linux_service_unit_matches_config(unit, config_path));
    let service_binary = installed
        .then(|| linux_service_executable_path(&unit_path))
        .flatten();
    let binary_version = if include_binary_version {
        service_binary
            .as_ref()
            // Status may itself be run as root. Never execute an unsafe
            // binary merely to discover its version.
            .filter(|path| crate::linux_privileged_files::validate_artifact(path).is_ok())
            .and_then(|path| query_binary_version(path))
            .unwrap_or_default()
    } else {
        String::new()
    };
    if !linux_systemctl_available() {
        return Ok(ServiceStatusView {
            supported: false,
            installed,
            disabled: false,
            loaded: false,
            running: false,
            pid: None,
            label: LINUX_SERVICE_UNIT_NAME.to_string(),
            plist_path: unit_path.display().to_string(),
            binary_path: service_binary
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            binary_version,
        });
    }

    if !installed {
        return Ok(ServiceStatusView {
            supported: true,
            installed: false,
            disabled: false,
            loaded: false,
            running: false,
            pid: None,
            label: LINUX_SERVICE_UNIT_NAME.to_string(),
            plist_path: unit_path.display().to_string(),
            binary_path: String::new(),
            binary_version: String::new(),
        });
    }

    let output = run_systemctl_raw(
        &[
            "show",
            LINUX_SERVICE_UNIT_NAME,
            "--property=LoadState,ActiveState,SubState,MainPID",
            "--no-pager",
        ],
        "query service",
    )?;

    if !output.status.success() {
        return Ok(ServiceStatusView {
            supported: true,
            installed,
            disabled: false,
            loaded: false,
            running: false,
            pid: None,
            label: LINUX_SERVICE_UNIT_NAME.to_string(),
            plist_path: unit_path.display().to_string(),
            binary_path: service_binary
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            binary_version,
        });
    }

    let show = String::from_utf8_lossy(&output.stdout);
    let (loaded, running, pid) = linux_service_status_from_show_output(&show);

    Ok(ServiceStatusView {
        supported: true,
        installed,
        disabled: false,
        loaded,
        running,
        pid,
        label: LINUX_SERVICE_UNIT_NAME.to_string(),
        plist_path: unit_path.display().to_string(),
        binary_path: service_binary
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
        binary_version,
    })
}

#[cfg(target_os = "linux")]
fn linux_service_executable_path(unit_path: &Path) -> Option<PathBuf> {
    let unit = fs::read_to_string(unit_path).ok()?;
    linux_service_executable_path_from_unit_contents(&unit).map(PathBuf::from)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_service_executable_path_from_unit_contents(unit: &str) -> Option<String> {
    for line in unit.lines() {
        let Some(command) = line.trim().strip_prefix("ExecStart=") else {
            continue;
        };
        if let Some(quoted) = command.strip_prefix('"') {
            let executable = quoted.split_once('"')?.0;
            if !executable.trim().is_empty() {
                return Some(executable.to_string());
            }
        }
        let executable = command.split_whitespace().next()?.trim();
        if !executable.is_empty() {
            return Some(executable.to_string());
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
pub(crate) use nostr_vpn_core::platform_paths::linux_service_config_path_from_unit_contents;

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_service_unit_matches_config(unit: &str, config_path: &Path) -> bool {
    let identity = fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
    linux_service_config_path_from_unit_contents(unit)
        .is_some_and(|installed| installed == identity.display().to_string())
}


#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_service_unit_has_legacy_log_redirect(unit: &str) -> bool {
    let mut in_service = false;
    for line in unit.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_service = trimmed == "[Service]";
            continue;
        }
        if in_service
            && (trimmed.starts_with("StandardOutput=") || trimmed.starts_with("StandardError="))
        {
            return true;
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn strip_legacy_linux_service_log_redirects(unit: &str) -> Option<String> {
    if !linux_service_unit_has_legacy_log_redirect(unit) {
        return None;
    }
    let mut in_service = false;
    let mut out = String::with_capacity(unit.len());
    for line in unit.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_service = trimmed == "[Service]";
        }
        if in_service
            && (trimmed.starts_with("StandardOutput=") || trimmed.starts_with("StandardError="))
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    Some(out)
}

#[cfg(target_os = "linux")]
pub(crate) fn remediate_legacy_linux_service_unit_if_needed(config_path: &Path) -> Result<bool> {
    if unsafe { libc::geteuid() } != 0 {
        return Ok(false);
    }
    let unit_path = linux_service_unit_path();
    let unit = match fs::read_to_string(&unit_path) {
        Ok(unit) => unit,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", unit_path.display()));
        }
    };
    if !linux_service_unit_matches_config(&unit, config_path) {
        return Ok(false);
    }
    let Some(remediated) = strip_legacy_linux_service_log_redirects(&unit) else {
        return Ok(false);
    };
    crate::linux_privileged_files::publish(&mut remediated.as_bytes(), &unit_path, 0o644, true)?;
    if linux_systemctl_available() {
        run_systemctl_checked(&["daemon-reload"], "reload systemd")?;
    }
    Ok(true)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_service_unit_content(
    executable: &Path,
    config_path: &Path,
    iface: &str,
    mesh_refresh_interval_secs: u64,
) -> Result<String> {
    for (label, value) in [
        ("executable path", executable.to_string_lossy()),
        ("config path", config_path.to_string_lossy()),
        ("interface", std::borrow::Cow::Borrowed(iface)),
    ] {
        if value.chars().any(char::is_control) {
            return Err(anyhow!(
                "systemd {label} must not contain control characters"
            ));
        }
    }
    let exec = systemd_quote(&executable.display().to_string());
    let config = systemd_quote(&config_path.display().to_string().replace('$', "$$"));
    let iface = systemd_quote(&iface.replace('$', "$$"));
    // Never point systemd's StandardOutput/StandardError at a path in a user
    // config directory: systemd opens append targets as root and follows
    // symlinks. Early startup errors go to journald; the daemon itself opens
    // its root-owned log under /var/log/nvpn with O_NOFOLLOW directory walks.
    Ok(format!(
        "[Unit]\nDescription=Nostr VPN daemon\nAfter={LINUX_EGRESS_GUARD_UNIT} network-online.target\nRequires={LINUX_EGRESS_GUARD_UNIT}\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={exec} daemon --service --config {config} --iface {iface} --mesh-refresh-interval-secs {mesh_refresh_interval_secs}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n"
    ))
}

#[cfg(target_os = "linux")]
fn linux_systemctl_available() -> bool {
    ProcessCommand::new("systemctl")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn run_systemctl_checked(args: &[&str], context: &str) -> Result<()> {
    let output = run_systemctl_raw(args, context)?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    Err(anyhow!(
        "systemctl {context} failed\nstdout: {}\nstderr: {}",
        stdout.trim(),
        stderr.trim()
    ))
}

#[cfg(target_os = "linux")]
fn run_systemctl_allow_missing(args: &[&str], context: &str, ignore_missing: bool) -> Result<()> {
    let output = run_systemctl_raw(args, context)?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let details = format!("{}\n{}", stdout.trim(), stderr.trim());
    if ignore_missing && systemctl_missing_service_message(&details) {
        return Ok(());
    }

    Err(anyhow!(
        "systemctl {context} failed\nstdout: {}\nstderr: {}",
        stdout.trim(),
        stderr.trim()
    ))
}

#[cfg(target_os = "linux")]
fn run_systemctl_raw(args: &[&str], context: &str) -> Result<std::process::Output> {
    ProcessCommand::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("failed to systemctl {context}"))
}

#[cfg(target_os = "linux")]
fn systemctl_missing_service_message(details: &str) -> bool {
    let lowered = details.to_ascii_lowercase();
    lowered.contains("could not be found")
        || lowered.contains("not loaded")
        || lowered.contains("no such file")
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_service_status_from_show_output(show: &str) -> (bool, bool, Option<u32>) {
    let mut load_state = None;
    let mut active_state = None;
    let mut sub_state = None;
    let mut pid = None;

    for line in show.lines() {
        if let Some(value) = line.strip_prefix("LoadState=") {
            load_state = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("ActiveState=") {
            active_state = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("SubState=") {
            sub_state = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("MainPID=") {
            pid = parse_nonzero_pid(value);
        }
    }

    let loaded = load_state.as_deref() == Some("loaded");
    let running =
        active_state.as_deref() == Some("active") && sub_state.as_deref() == Some("running");
    (loaded, running, pid)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_guard_service_unit_content(executable: &Path, config_path: &Path) -> Result<String> {
    for path in [executable, config_path] {
        if !path.is_absolute() || path.to_string_lossy().chars().any(char::is_control) {
            return Err(anyhow!("egress guard requires absolute paths without control characters"));
        }
    }
    let exec = systemd_quote(&executable.display().to_string());
    let config = systemd_quote(&config_path.display().to_string().replace('$', "$$"));
    Ok(format!("[Unit]\nDescription=Nostr VPN saved egress protection\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target {LINUX_SERVICE_UNIT_NAME}\nWants=network-pre.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={exec} egress-guard --config {config}\n\n[Install]\nWantedBy=multi-user.target\n"))
}
