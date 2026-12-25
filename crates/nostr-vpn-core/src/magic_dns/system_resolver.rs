#[cfg(target_os = "linux")]
use std::collections::HashMap;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::fs;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::io::ErrorKind;
#[cfg(target_os = "macos")]
use std::io::Write as _;
use std::net::Ipv4Addr;
#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::process::Stdio;

#[cfg(target_os = "linux")]
use anyhow::Context as _;
use anyhow::{Result, anyhow};

use super::MagicDnsResolverConfig;

pub(crate) fn resolver_suffixes_with_extra(suffix: &str, extra_domains: &[String]) -> Vec<String> {
    let suffix = suffix.trim().trim_matches('.').to_ascii_lowercase();
    let mut suffixes = vec!["fips".to_string()];
    if !suffix.is_empty() && suffix != "fips" {
        suffixes.push(suffix);
    }
    for domain in extra_domains {
        let normalized = domain.trim().trim_matches('.').to_ascii_lowercase();
        if !normalized.is_empty() && !suffixes.contains(&normalized) {
            suffixes.push(normalized);
        }
    }
    suffixes
}

#[cfg(test)]
pub(super) fn resolver_suffixes(suffix: &str) -> Vec<String> {
    resolver_suffixes_with_extra(suffix, &[])
}

pub fn install_system_resolver(config: &MagicDnsResolverConfig) -> Result<()> {
    let suffix = config.suffix.trim().trim_matches('.').to_ascii_lowercase();
    let suffixes = resolver_suffixes_with_extra(&suffix, &config.extra_domains);

    #[cfg(target_os = "macos")]
    {
        for (index, domain) in suffixes.iter().enumerate() {
            if let Err(error) = install_macos_resolver(domain, config.nameserver, config.port) {
                for installed in &suffixes[..index] {
                    if let Err(cleanup) = uninstall_macos_resolver(installed) {
                        eprintln!("magicdns: failed to roll back .{installed}: {cleanup}");
                    }
                }
                return Err(error);
            }
        }
        // Register the same match domains in macOS SystemConfiguration dynamic
        // store so mDNSResponder picks them up immediately without waiting for
        // a network interface bounce (#71).
        if let Err(error) = install_macos_magic_dns_store(&suffixes, config.nameserver, config.port)
        {
            eprintln!(
                "magicdns: dynamic store registration failed (continuing with /etc/resolver): {error}"
            );
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        for (index, domain) in suffixes.iter().enumerate() {
            if let Err(error) = install_windows_resolver(domain, config.nameserver, config.port) {
                for installed in &suffixes[..index] {
                    if let Err(cleanup) = uninstall_windows_resolver(installed) {
                        eprintln!("magicdns: failed to roll back .{installed}: {cleanup}");
                    }
                }
                return Err(error);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        install_linux_resolver(
            &suffix,
            &suffixes,
            config.nameserver,
            config.port,
            &config.records,
        )
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = suffixes;
        Err(anyhow!(
            "system magic dns is unsupported on this platform (suffix '{}')",
            suffix
        ))
    }
}

pub fn uninstall_system_resolver(suffix: &str) -> Result<()> {
    uninstall_system_resolver_with_domains(suffix, &[])
}

pub fn uninstall_system_resolver_with_domains(
    suffix: &str,
    extra_domains: &[String],
) -> Result<()> {
    let suffix = suffix.trim().trim_matches('.').to_ascii_lowercase();
    let suffixes = resolver_suffixes_with_extra(&suffix, extra_domains);

    #[cfg(target_os = "macos")]
    {
        let mut failures: Vec<_> = suffixes
            .iter()
            .filter_map(|domain| uninstall_macos_resolver(domain).err())
            .map(|error| error.to_string())
            .collect();
        if let Err(error) = remove_owned_macos_magic_dns_store() {
            failures.push(error.to_string());
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(failures.join("; ")))
        }
    }

    #[cfg(target_os = "windows")]
    {
        let failures: Vec<_> = suffixes
            .iter()
            .filter_map(|domain| uninstall_windows_resolver(domain).err())
            .map(|error| error.to_string())
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(failures.join("; ")))
        }
    }

    #[cfg(target_os = "linux")]
    {
        let _ = suffixes;
        uninstall_linux_resolver(&suffix)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = suffixes;
        Err(anyhow!(
            "system magic dns uninstall is unsupported on this platform (suffix '{}')",
            suffix
        ))
    }
}

#[cfg(target_os = "macos")]
const MACOS_MAGIC_DNS_MARKER: &str = "# Managed by nvpn MagicDNS\n";
#[cfg(target_os = "macos")]
const MACOS_MAGIC_DNS_STORE_KEY: &str = "State:/Network/Service/to.nostrvpn.nvpn-magic-dns/DNS";

#[cfg(target_os = "macos")]
fn install_macos_resolver(suffix: &str, nameserver: Ipv4Addr, port: u16) -> Result<()> {
    let resolver_path = macos_resolver_path(suffix);
    write_macos_resolver(&resolver_path, nameserver, port)
}

#[cfg(target_os = "macos")]
pub(super) fn write_macos_resolver(
    resolver_path: &Path,
    nameserver: Ipv4Addr,
    port: u16,
) -> Result<()> {
    if let Some(parent) = resolver_path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            if error.kind() == ErrorKind::PermissionDenied {
                anyhow!(
                    "permission denied creating {}; run with admin privileges",
                    parent.display()
                )
            } else {
                anyhow!(
                    "failed to create resolver directory {}: {error}",
                    parent.display()
                )
            }
        })?;
    }

    let legacy_body =
        format!("nameserver {nameserver}\nport {port}\noptions timeout:1 attempts:1\n");
    match fs::symlink_metadata(resolver_path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                return Err(anyhow!(
                    "refusing to replace non-regular resolver {}",
                    resolver_path.display()
                ));
            }
            let current = fs::read_to_string(resolver_path)?;
            if current != legacy_body && !current.starts_with(MACOS_MAGIC_DNS_MARKER) {
                return Err(anyhow!(
                    "refusing to replace foreign resolver {}",
                    resolver_path.display()
                ));
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let body = format!("{MACOS_MAGIC_DNS_MARKER}{legacy_body}");
    fs::write(resolver_path, body).map_err(|error| {
        if error.kind() == ErrorKind::PermissionDenied {
            anyhow!(
                "permission denied writing {}; run with admin privileges",
                resolver_path.display()
            )
        } else {
            anyhow!(
                "failed to write resolver file {}: {error}",
                resolver_path.display()
            )
        }
    })?;

    Ok(())
}

#[cfg(target_os = "macos")]
fn uninstall_macos_resolver(suffix: &str) -> Result<()> {
    let resolver_path = macos_resolver_path(suffix);
    remove_macos_resolver(&resolver_path)
}

#[cfg(target_os = "macos")]
pub(super) fn remove_macos_resolver(resolver_path: &Path) -> Result<()> {
    match fs::symlink_metadata(resolver_path) {
        Ok(metadata) if !metadata.file_type().is_file() => return Ok(()),
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    if !fs::read_to_string(resolver_path)?.starts_with(MACOS_MAGIC_DNS_MARKER) {
        return Ok(());
    }

    fs::remove_file(resolver_path).map_err(|error| {
        if error.kind() == ErrorKind::PermissionDenied {
            anyhow!(
                "permission denied removing {}; run with admin privileges",
                resolver_path.display()
            )
        } else {
            anyhow!(
                "failed to remove resolver file {}: {error}",
                resolver_path.display()
            )
        }
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_resolver_path(suffix: &str) -> PathBuf {
    PathBuf::from("/etc/resolver").join(suffix)
}

#[cfg(target_os = "macos")]
pub(super) fn macos_magic_dns_store_commands(
    suffixes: &[String],
    nameserver: Ipv4Addr,
    port: u16,
) -> String {
    let domains = suffixes.join(" ");
    format!(
        concat!(
            "d.init\n",
            "d.add ServerAddresses * {nameserver}\n",
            "d.add ServerPort # {port}\n",
            "d.add SupplementalMatchDomains * {domains}\n",
            "d.add SupplementalMatchOrders * 50000\n",
            "set {key}\n",
        ),
        nameserver = nameserver,
        port = port,
        domains = domains,
        key = MACOS_MAGIC_DNS_STORE_KEY,
    )
}

#[cfg(target_os = "macos")]
fn install_macos_magic_dns_store(
    suffixes: &[String],
    nameserver: Ipv4Addr,
    port: u16,
) -> Result<()> {
    if suffixes.is_empty() {
        return Ok(());
    }
    let output = run_macos_scutil(&macos_magic_dns_store_commands(suffixes, nameserver, port))?;
    if !output.trim().is_empty() {
        return Err(anyhow!("scutil set {MACOS_MAGIC_DNS_STORE_KEY}: {output}"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn remove_owned_macos_magic_dns_store() -> Result<()> {
    let output = run_macos_scutil(&format!("remove {MACOS_MAGIC_DNS_STORE_KEY}\n"))?;
    if !output.trim().is_empty() && !output.contains("No such key") {
        return Err(anyhow!(
            "scutil remove {MACOS_MAGIC_DNS_STORE_KEY}: {output}"
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_macos_scutil(commands: &str) -> Result<String> {
    let mut child = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| anyhow!("failed to spawn scutil: {error}"))?;
    child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("scutil stdin was not piped"))?
        .write_all(commands.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(anyhow!(
            "scutil exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(target_os = "linux")]
const LINUX_HOSTS_BEGIN: &str = "# BEGIN nostr-vpn MagicDNS";
#[cfg(target_os = "linux")]
const LINUX_HOSTS_END: &str = "# END nostr-vpn MagicDNS";
#[cfg(target_os = "linux")]
const LINUX_HOSTS_PATH: &str = "/etc/hosts";

#[cfg(target_os = "linux")]
fn install_linux_resolver(
    suffix: &str,
    suffixes: &[String],
    nameserver: Ipv4Addr,
    port: u16,
    records: &HashMap<String, Ipv4Addr>,
) -> Result<()> {
    let resolver = if port == 53 {
        nameserver.to_string()
    } else {
        format!("{nameserver}:{port}")
    };

    let resolved_install = (|| -> Result<()> {
        run_linux_resolvectl(&["dns", "lo", &resolver])?;
        let domains: Vec<_> = suffixes.iter().map(|domain| format!("~{domain}")).collect();
        let mut args = vec!["domain", "lo"];
        args.extend(domains.iter().map(String::as_str));
        run_linux_resolvectl(&args)?;
        let _ = run_linux_resolvectl(&["flush-caches"]);
        Ok(())
    })();

    match resolved_install {
        Ok(()) => {
            let _ = uninstall_linux_hosts_fallback();
            Ok(())
        }
        Err(resolved_error) => install_linux_hosts_fallback(suffix, records).with_context(|| {
            format!("systemd-resolved setup failed ({resolved_error}) and hosts fallback failed")
        }),
    }
}

#[cfg(target_os = "linux")]
fn uninstall_linux_resolver(_suffix: &str) -> Result<()> {
    let resolved_uninstall = run_linux_resolvectl(&["revert", "lo"]);
    let hosts_uninstall = uninstall_linux_hosts_fallback();

    match (resolved_uninstall, hosts_uninstall) {
        (Ok(()), Ok(_)) => Ok(()),
        (Err(_), Ok(true)) => Ok(()),
        (Err(resolved_error), Ok(false)) => Err(resolved_error),
        (Ok(()), Err(hosts_error)) => Err(hosts_error),
        (Err(resolved_error), Err(hosts_error)) => Err(anyhow!(
            "resolvectl cleanup failed ({resolved_error}); hosts cleanup failed ({hosts_error})"
        )),
    }
}

#[cfg(target_os = "linux")]
fn run_linux_resolvectl(args: &[&str]) -> Result<()> {
    let output = Command::new("resolvectl").args(args).output();
    let output = match output {
        Ok(output) => output,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(anyhow!(
                "resolvectl not found; install systemd-resolved tooling or configure DNS manually"
            ));
        }
        Err(error) => {
            return Err(anyhow!("failed to execute resolvectl: {error}"));
        }
    };

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let details = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    Err(anyhow!("resolvectl {} failed: {details}", args.join(" ")))
}

#[cfg(target_os = "linux")]
fn install_linux_hosts_fallback(suffix: &str, records: &HashMap<String, Ipv4Addr>) -> Result<()> {
    let suffix = suffix.trim().trim_matches('.').to_ascii_lowercase();
    let mut entries = records
        .iter()
        .filter_map(|(name, ip)| {
            let name = name.trim().trim_matches('.').to_ascii_lowercase();
            if name.ends_with(&format!(".{suffix}")) {
                Some((name, *ip))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    entries.dedup_by(|left, right| left.0 == right.0);

    if entries.is_empty() {
        return Err(anyhow!(
            "no .{suffix} MagicDNS records available for hosts fallback"
        ));
    }

    let current = read_linux_hosts_file()?;
    let mut next = remove_linux_hosts_magic_dns_block(&current);
    if !next.ends_with('\n') && !next.is_empty() {
        next.push('\n');
    }
    next.push_str(LINUX_HOSTS_BEGIN);
    next.push('\n');
    next.push_str("# Managed by nostr-vpn. Changes inside this block will be overwritten.\n");
    for (name, ip) in entries {
        next.push_str(&format!("{ip}\t{name}\n"));
    }
    next.push_str(LINUX_HOSTS_END);
    next.push('\n');

    write_linux_hosts_file(&next)
}

#[cfg(target_os = "linux")]
pub fn refresh_linux_hosts_fallback_if_active(
    suffix: &str,
    records: &HashMap<String, Ipv4Addr>,
) -> Result<()> {
    let current = read_linux_hosts_file()?;
    if !current.contains(LINUX_HOSTS_BEGIN) {
        return Ok(());
    }
    install_linux_hosts_fallback(suffix, records)
}

#[cfg(target_os = "linux")]
fn uninstall_linux_hosts_fallback() -> Result<bool> {
    let current = read_linux_hosts_file()?;
    let next = remove_linux_hosts_magic_dns_block(&current);
    if next == current {
        return Ok(false);
    }
    write_linux_hosts_file(&next)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn read_linux_hosts_file() -> Result<String> {
    match fs::read_to_string(LINUX_HOSTS_PATH) {
        Ok(contents) => Ok(contents),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => Err(anyhow!(
            "permission denied reading {LINUX_HOSTS_PATH}; run with admin privileges"
        )),
        Err(error) => Err(anyhow!("failed to read {LINUX_HOSTS_PATH}: {error}")),
    }
}

#[cfg(target_os = "linux")]
fn write_linux_hosts_file(contents: &str) -> Result<()> {
    fs::write(LINUX_HOSTS_PATH, contents).map_err(|error| {
        if error.kind() == ErrorKind::PermissionDenied {
            anyhow!("permission denied writing {LINUX_HOSTS_PATH}; run with admin privileges")
        } else {
            anyhow!("failed to write {LINUX_HOSTS_PATH}: {error}")
        }
    })
}

#[cfg(target_os = "linux")]
fn remove_linux_hosts_magic_dns_block(contents: &str) -> String {
    let mut out = String::new();
    let mut in_block = false;
    for line in contents.lines() {
        if line.trim() == LINUX_HOSTS_BEGIN {
            in_block = true;
            continue;
        }
        if line.trim() == LINUX_HOSTS_END {
            in_block = false;
            continue;
        }
        if !in_block {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn windows_nameserver(nameserver: Ipv4Addr, port: u16) -> Result<String> {
    if port != 53 {
        return Err(anyhow!(
            "Windows split DNS requires the local MagicDNS server to listen on port 53"
        ));
    }
    Ok(nameserver.to_string())
}

#[cfg(any(target_os = "windows", test))]
fn windows_nrpt_display_name(suffix: &str) -> String {
    format!("nostr-vpn MagicDNS ({suffix})")
}

#[cfg(any(target_os = "windows", test))]
fn windows_nrpt_comment(suffix: &str) -> String {
    format!("nostr-vpn split DNS for {suffix}")
}

#[cfg(any(target_os = "windows", test))]
fn windows_powershell_quote(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('\'');
    for ch in value.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            escaped.push(ch);
        }
        escaped.push(ch);
    }
    escaped.push('\'');
    escaped
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn windows_install_nrpt_script(
    suffix: &str,
    nameserver: Ipv4Addr,
    port: u16,
) -> Result<String> {
    let namespace = suffix.trim().trim_matches('.').to_ascii_lowercase();
    let display_name = windows_nrpt_display_name(&namespace);
    let comment = windows_nrpt_comment(&namespace);
    let name_servers = windows_nameserver(nameserver, port)?;

    Ok(format!(
        concat!(
            "$ErrorActionPreference = 'Stop'\n",
            "$namespace = {}\n",
            "$displayName = {}\n",
            "$comment = {}\n",
            "$nameServers = {}\n",
            "Get-DnsClientNrptRule -ErrorAction SilentlyContinue |\n",
            "  Where-Object {{\n",
            "    $_.DisplayName -eq $displayName -or $_.Comment -eq $comment -or $_.Namespace -contains $namespace\n",
            "  }} |\n",
            "  ForEach-Object {{\n",
            "    $_ | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue | Out-Null\n",
            "  }}\n",
            "Add-DnsClientNrptRule -Namespace $namespace -NameServers $nameServers -DisplayName $displayName -Comment $comment -ErrorAction Stop | Out-Null\n",
        ),
        windows_powershell_quote(&namespace),
        windows_powershell_quote(&display_name),
        windows_powershell_quote(&comment),
        windows_powershell_quote(&name_servers),
    ))
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn windows_uninstall_nrpt_script(suffix: &str) -> String {
    let namespace = suffix.trim().trim_matches('.').to_ascii_lowercase();
    let display_name = windows_nrpt_display_name(&namespace);
    let comment = windows_nrpt_comment(&namespace);

    format!(
        concat!(
            "$namespace = {}\n",
            "$displayName = {}\n",
            "$comment = {}\n",
            "Get-DnsClientNrptRule -ErrorAction SilentlyContinue |\n",
            "  Where-Object {{\n",
            "    $_.DisplayName -eq $displayName -or $_.Comment -eq $comment -or $_.Namespace -contains $namespace\n",
            "  }} |\n",
            "  ForEach-Object {{\n",
            "    $_ | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue | Out-Null\n",
            "  }}\n",
        ),
        windows_powershell_quote(&namespace),
        windows_powershell_quote(&display_name),
        windows_powershell_quote(&comment),
    )
}

#[cfg(target_os = "windows")]
fn install_windows_resolver(suffix: &str, nameserver: Ipv4Addr, port: u16) -> Result<()> {
    let script = windows_install_nrpt_script(suffix, nameserver, port)?;
    run_windows_powershell(&script)
}

#[cfg(target_os = "windows")]
fn uninstall_windows_resolver(suffix: &str) -> Result<()> {
    run_windows_powershell(&windows_uninstall_nrpt_script(suffix))
}

#[cfg(target_os = "windows")]
fn run_windows_powershell(script: &str) -> Result<()> {
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(anyhow!(
                "powershell not found; configure Windows NRPT manually for split DNS"
            ));
        }
        Err(error) => {
            return Err(anyhow!("failed to execute powershell: {error}"));
        }
    };

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let details = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    Err(anyhow!("powershell NRPT update failed: {details}"))
}
