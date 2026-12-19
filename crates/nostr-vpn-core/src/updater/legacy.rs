fn legacy_selection(
    current_version: &str,
    source: ProductUpdateSource,
    mode: ProductUpdateMode,
) -> Result<LegacySelection> {
    let (manifest_url, manifest) = fetch_first_manifest(source)?;
    let newer = version_is_newer(&manifest.tag, current_version);
    let asset = preferred_asset(&manifest, mode).ok_or_else(|| {
        anyhow!(
            "release {} has no {} asset for {}",
            manifest.tag,
            asset_policy().noun(mode),
            current_target()
        )
    })?;
    let asset_url = manifest_asset_url(&manifest_url, &asset.path)?;
    let source_name = if manifest_url.contains("api.github.com") {
        GITHUB_SOURCE_NAME
    } else {
        LEGACY_HTREE_SOURCE_NAME
    };

    Ok(LegacySelection {
        manifest,
        asset,
        asset_url,
        source_name,
        update_available: newer,
    })
}

async fn download_selection(
    selection: &UpdateSelection,
    download_dir: Option<&Path>,
) -> Result<PathBuf> {
    match selection {
        UpdateSelection::Secure(selection) => {
            download_product_selection(selection, download_dir, &asset_policy())
                .await
                .with_context(|| {
                    format!(
                        "failed to download verified hashtree asset {}",
                        selection.asset.name
                    )
                })
        }
        UpdateSelection::Legacy(selection) => {
            let destination = selected_download_path(download_dir, &selection.asset.name)?;
            download_asset(&selection.asset_url, &destination)?;
            Ok(destination)
        }
    }
}

fn should_use_secure_hashtree(source: ProductUpdateSource) -> bool {
    std::env::var("NVPN_UPDATE_MANIFEST_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .is_none()
        && !matches!(source, ProductUpdateSource::Github)
}

#[must_use]
pub fn should_try_github_fallback(source: ProductUpdateSource, secure_available: bool) -> bool {
    matches!(source, ProductUpdateSource::Auto) && !secure_available
}

fn blossom_read_servers() -> Vec<String> {
    env_csv("NVPN_UPDATE_BLOSSOM_SERVERS").unwrap_or_else(|| {
        dedupe_nonempty(
            DEFAULT_BLOSSOM_READ_SERVERS
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
        )
    })
}

fn asset_policy() -> ProductAssetPolicy {
    ProductAssetPolicy::new("nvpn", "nvpn CLI", "Nostr VPN app")
        .with_app_asset_suffixes(app_asset_suffixes())
        .with_download_file_name_fallback("nvpn-update-archive")
}

fn app_asset_suffixes() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let release = fs::read_to_string("/etc/os-release")
            .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
            .unwrap_or_default();
        linux_assets::app_asset_suffixes(&release, std::env::consts::ARCH)
    }
    #[cfg(not(target_os = "linux"))]
    {
        hashtree_updater::platform_app_asset_suffixes()
            .iter()
            .map(|suffix| (*suffix).to_string())
            .collect()
    }
}

fn current_target() -> &'static str {
    current_archive_target()
}

fn legacy_update_manifest(manifest: &ReleaseManifest) -> UpdateManifest {
    UpdateManifest {
        tag: Some(manifest.tag.clone()),
        assets: manifest
            .assets
            .iter()
            .map(|asset| UpdateAsset {
                name: asset.name.clone(),
                path: asset.path.clone(),
                ..UpdateAsset::default()
            })
            .collect(),
        ..UpdateManifest::default()
    }
}

fn release_asset_from_update_asset(asset: UpdateAsset) -> ReleaseAsset {
    ReleaseAsset {
        name: asset.name,
        path: asset.path,
    }
}

fn preferred_asset(manifest: &ReleaseManifest, mode: ProductUpdateMode) -> Option<ReleaseAsset> {
    match mode {
        ProductUpdateMode::Cli => preferred_cli_asset(manifest),
        ProductUpdateMode::App => preferred_legacy_app_asset(manifest),
    }
}

fn preferred_cli_asset(manifest: &ReleaseManifest) -> Option<ReleaseAsset> {
    let update_manifest = legacy_update_manifest(manifest);
    preferred_cli_asset_for_target(&update_manifest, "nvpn", current_target())
        .map(release_asset_from_update_asset)
}

fn preferred_legacy_app_asset(manifest: &ReleaseManifest) -> Option<ReleaseAsset> {
    let update_manifest = legacy_update_manifest(manifest);
    preferred_app_asset_for_suffixes(&update_manifest, &app_asset_suffixes())
        .map(release_asset_from_update_asset)
}

fn selected_download_path(download_dir: Option<&Path>, asset_name: &str) -> Result<PathBuf> {
    shared_selected_download_path(download_dir, asset_name, "nvpn-update-archive")
        .with_context(|| format!("failed to choose update download path for {asset_name}"))
}

fn fetch_first_manifest(source: ProductUpdateSource) -> Result<(String, ReleaseManifest)> {
    let mut last_error = None;
    for url in manifest_urls(source) {
        match fetch_manifest(&url) {
            Ok(manifest) => return Ok((url, manifest)),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no update manifest URL configured")))
}

fn manifest_urls(source: ProductUpdateSource) -> Vec<String> {
    manifest_urls_for(
        source,
        std::env::var("NVPN_UPDATE_MANIFEST_URL")
            .ok()
            .filter(|value| !value.trim().is_empty()),
    )
}

fn manifest_urls_for(source: ProductUpdateSource, override_url: Option<String>) -> Vec<String> {
    if let Some(override_url) = override_url.filter(|value| !value.trim().is_empty()) {
        return vec![override_url];
    }

    match source {
        ProductUpdateSource::Auto => vec![
            HTREE_MANIFEST_URL.to_string(),
            GITHUB_LATEST_RELEASE_URL.to_string(),
        ],
        ProductUpdateSource::Github => vec![GITHUB_LATEST_RELEASE_URL.to_string()],
        ProductUpdateSource::Hashtree => vec![HTREE_MANIFEST_URL.to_string()],
    }
}

fn curl_protocol_restriction(url: &str) -> Result<&'static str> {
    if url.starts_with("https://") {
        Ok("=https")
    } else if url.starts_with("file://") {
        Ok("=file")
    } else {
        Err(anyhow!(
            "update URL must use https (or explicit local file override), got {url}"
        ))
    }
}

fn fetch_manifest(url: &str) -> Result<ReleaseManifest> {
    let proto = curl_protocol_restriction(url)?;
    let mut command = Command::new("curl");
    command.args([
        "-fsSL",
        "--proto",
        proto,
        "--proto-redir",
        proto,
        "--connect-timeout",
        UPDATE_CONNECT_TIMEOUT_SECS,
        "--max-time",
        UPDATE_MANIFEST_TIMEOUT_SECS,
    ]);
    if url.contains("api.github.com") {
        command
            .arg("-H")
            .arg("Accept: application/vnd.github+json")
            .arg("-H")
            .arg(format!("User-Agent: {UPDATE_USER_AGENT}"));
    }
    let output = command
        .arg("--")
        .arg(url)
        .output()
        .with_context(|| format!("failed to run curl for {url}"))?;
    if !output.status.success() {
        return Err(anyhow!("{}", command_error("update check failed", &output)));
    }
    serde_json::from_slice(&output.stdout).context("failed to parse release manifest")
}

fn manifest_asset_url(manifest_url: &str, path: &str) -> Result<String> {
    match path.split_once("://") {
        Some(("https", _)) => Ok(path.to_string()),
        Some((scheme, _)) => Err(anyhow!(
            "update asset URL must use https, got {scheme} in {path}"
        )),
        None => {
            let base = manifest_url
                .rsplit_once('/')
                .map(|(base, _)| base)
                .unwrap_or(manifest_url);
            Ok(format!("{}/{}", base, path.trim_start_matches('/')))
        }
    }
}

fn download_asset(url: &str, destination: &Path) -> Result<()> {
    let proto = curl_protocol_restriction(url)?;
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let output = Command::new("curl")
        .arg("-fL")
        .args(["--proto", proto, "--proto-redir", proto])
        .arg("--connect-timeout")
        .arg(UPDATE_CONNECT_TIMEOUT_SECS)
        .arg("--max-time")
        .arg(UPDATE_DOWNLOAD_TIMEOUT_SECS)
        .arg("-o")
        .arg(destination)
        .arg("--")
        .arg(url)
        .output()
        .with_context(|| format!("failed to run curl for {url}"))?;
    if !output.status.success() {
        return Err(anyhow!(
            "{}",
            command_error("update download failed", &output)
        ));
    }
    Ok(())
}

fn command_error(prefix: &str, output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stderr.is_empty() {
        format!("{prefix}: {stderr}")
    } else if !stdout.is_empty() {
        format!("{prefix}: {stdout}")
    } else {
        format!("{prefix}: exit {}", output.status)
    }
}

#[must_use]
pub fn version_is_newer(candidate: &str, current: &str) -> bool {
    let left = version_parts(candidate);
    let right = version_parts(current);
    for index in 0..left.len().max(right.len()) {
        let left_value = left.get(index).copied().unwrap_or_default();
        let right_value = right.get(index).copied().unwrap_or_default();
        if left_value != right_value {
            return left_value > right_value;
        }
    }
    false
}

fn version_parts(value: &str) -> Vec<u32> {
    value
        .trim_matches(|ch: char| ch == 'v' || ch == 'V' || ch.is_whitespace())
        .split(|ch: char| !ch.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u32>().unwrap_or_default())
        .collect()
}
