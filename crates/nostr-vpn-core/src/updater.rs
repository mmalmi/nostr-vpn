#[cfg(target_os = "macos")]
use crate::macos_file_io as fs;
#[cfg(not(target_os = "macos"))]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use crate::config::{AppConfig, split_peer_transport_addr};
use anyhow::{Context, Result, anyhow, ensure};
use fips_core::config::{
    PeerAddress, PeerConfig, RoutingMode, TransportInstances, UdpConfig, WebSocketConfig,
};
use fips_core::{Config as FipsConfig, FipsEndpoint};
pub use hashtree_updater::{
    DownloadCallback, DownloadEvent, HapsInstallInfo, HapsManagedUpdateResult, ProductUpdateMode,
    SECURE_SOURCE_NAME, UpdateAutoCheckPolicy, UpdateEventCache, UpdateRef,
    apply_haps_managed_update, current_haps_install, detect_haps_install, haps_release_event_id,
    is_haps_managed_executable, is_haps_managed_install,
};
use hashtree_updater::{
    DownloadOptions, ProductAssetPolicy, SecurePubsubBlossomConfig, SecurePubsubBlossomSelection,
    UpdateAsset, UpdateManifest, build_secure_pubsub_blossom_updater, current_archive_target,
    dedupe_nonempty, download_product_selection, env_csv, preferred_app_asset_for_suffixes,
    preferred_cli_asset_for_target, select_product_update_unified,
    select_product_update_with_fallback, selected_download_path as shared_selected_download_path,
    update_ref_from_override, write_downloaded_asset,
};
use nostr_pubsub::NostrEventSubscriber;
use nostr_pubsub_fips::{FipsPubsubClient, FipsPubsubClientOptions};
use serde::{Deserialize, Serialize};

mod cache;
#[cfg(any(target_os = "linux", test))]
mod linux_assets;

pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/mmalmi/nostr-vpn/releases/latest";
pub const HTREE_MANIFEST_URL: &str = "https://upload.iris.to/npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/releases%2Fnostr-vpn/latest/release.json";
pub const HAPS_APP_UPDATE_REF: &str =
    "haps://npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/nostr-vpn";
pub const HAPS_CLI_UPDATE_REF: &str =
    "haps://npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/nvpn";
pub const HTREE_UPDATE_REF: &str = "htree://npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/releases%2Fnostr-vpn/latest";
pub const LEGACY_HTREE_SOURCE_NAME: &str = "legacy-htree-url";
pub const GITHUB_SOURCE_NAME: &str = "github";

const UPDATE_CONNECT_TIMEOUT_SECS: &str = "4";
const UPDATE_MANIFEST_TIMEOUT_SECS: &str = "8";
const UPDATE_DOWNLOAD_TIMEOUT_SECS: &str = "180";
const UPDATE_USER_AGENT: &str = "nvpn-updater";
const UPDATE_WORKER_STACK_SIZE: usize = 4 * 1024 * 1024;
/// Hashtree stores files in 2 MiB chunks. Smaller progress reads would fetch
/// each chunk several times.
const UPDATE_PROGRESS_CHUNK: u64 = 2 * 1024 * 1024;
const DEFAULT_BLOSSOM_READ_SERVERS: &[&str] = &[
    "https://cdn.iris.to",
    "https://upload.iris.to",
    "https://blossom.primal.net",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProductUpdateSource {
    Auto,
    Github,
    Hashtree,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductUpdateResult {
    pub available: bool,
    pub current_version: String,
    pub latest_version: String,
    pub tag: String,
    pub asset: String,
    pub source: String,
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReleaseManifest {
    #[serde(alias = "tag_name")]
    tag: String,
    assets: Vec<ReleaseAsset>,
}

#[derive(Clone, Debug, Deserialize)]
struct ReleaseAsset {
    name: String,
    #[serde(alias = "browser_download_url")]
    path: String,
}

struct LegacySelection {
    manifest: ReleaseManifest,
    asset: ReleaseAsset,
    asset_url: String,
    source_name: &'static str,
    update_available: bool,
}

enum UpdateSelection {
    Secure(Box<SecurePubsubBlossomSelection>),
    Legacy(LegacySelection),
}

pub fn check_product_update_blocking(
    current_version: &str,
    mode: ProductUpdateMode,
    source: ProductUpdateSource,
) -> Result<ProductUpdateResult> {
    check_product_update_blocking_with_config(current_version, mode, source, None)
}

pub fn check_product_update_blocking_with_config(
    current_version: &str,
    mode: ProductUpdateMode,
    source: ProductUpdateSource,
    config_path: Option<&Path>,
) -> Result<ProductUpdateResult> {
    let current_version = current_version.to_owned();
    let config_path = config_path.map(Path::to_path_buf);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(UPDATE_WORKER_STACK_SIZE)
        .build()
        .context("failed to start update runtime")?;
    // block_on polls its root future on the caller. Swift's cooperative pool
    // has a small stack, so FIPS startup must run on our runtime workers.
    runtime
        .block_on(runtime.spawn(async move {
            check_product_update_with_config(&current_version, mode, source, config_path.as_deref())
                .await
        }))
        .context("update check task failed")?
}

pub async fn check_product_update(
    current_version: &str,
    mode: ProductUpdateMode,
    source: ProductUpdateSource,
) -> Result<ProductUpdateResult> {
    check_product_update_with_config(current_version, mode, source, None).await
}

pub async fn check_product_update_with_config(
    current_version: &str,
    mode: ProductUpdateMode,
    source: ProductUpdateSource,
    config_path: Option<&Path>,
) -> Result<ProductUpdateResult> {
    let selection = select_update(current_version, mode, source, config_path).await?;
    Ok(result_from_selection(current_version, &selection, None))
}

pub fn download_product_update_blocking(
    current_version: &str,
    mode: ProductUpdateMode,
    source: ProductUpdateSource,
    download_dir: Option<&Path>,
) -> Result<ProductUpdateResult> {
    download_product_update_blocking_with_config(current_version, mode, source, download_dir, None)
}

pub fn download_product_update_blocking_with_config(
    current_version: &str,
    mode: ProductUpdateMode,
    source: ProductUpdateSource,
    download_dir: Option<&Path>,
    config_path: Option<&Path>,
) -> Result<ProductUpdateResult> {
    let current_version = current_version.to_owned();
    let download_dir = download_dir.map(Path::to_path_buf);
    let config_path = config_path.map(Path::to_path_buf);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(UPDATE_WORKER_STACK_SIZE)
        .build()
        .context("failed to start update runtime")?;
    runtime
        .block_on(runtime.spawn(async move {
            download_product_update_with_config(
                &current_version,
                mode,
                source,
                download_dir.as_deref(),
                config_path.as_deref(),
            )
            .await
        }))
        .context("update download task failed")?
}

pub async fn download_product_update(
    current_version: &str,
    mode: ProductUpdateMode,
    source: ProductUpdateSource,
    download_dir: Option<&Path>,
) -> Result<ProductUpdateResult> {
    download_product_update_with_config(current_version, mode, source, download_dir, None).await
}

pub async fn download_product_update_with_config(
    current_version: &str,
    mode: ProductUpdateMode,
    source: ProductUpdateSource,
    download_dir: Option<&Path>,
    config_path: Option<&Path>,
) -> Result<ProductUpdateResult> {
    let selection = select_update(current_version, mode, source, config_path).await?;
    let destination = download_selection(&selection, download_dir).await?;
    Ok(result_from_selection(
        current_version,
        &selection,
        Some(&destination),
    ))
}

/// The signed desktop app release chosen for an install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAppRelease {
    pub tag: String,
    pub asset: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedAppDownload {
    UpToDate {
        tag: String,
    },
    Downloaded {
        release: VerifiedAppRelease,
        path: PathBuf,
    },
}

/// Resolve the signed app release over the mesh, then download it with byte
/// progress. `on_found` runs before any asset bytes are read.
pub fn download_verified_app_update_blocking(
    current_version: &str,
    config_path: Option<&Path>,
    download_dir: Option<&Path>,
    on_found: Box<dyn FnOnce(&VerifiedAppRelease) + Send>,
    on_event: DownloadCallback,
) -> Result<VerifiedAppDownload> {
    let current_version = current_version.to_owned();
    let config_path = config_path.map(Path::to_path_buf);
    let download_dir = download_dir.map(Path::to_path_buf);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(UPDATE_WORKER_STACK_SIZE)
        .build()
        .context("failed to start update runtime")?;
    runtime
        .block_on(runtime.spawn(async move {
            let selection = secure_selection(
                &current_version,
                ProductUpdateMode::App,
                config_path.as_deref(),
            )
            .await?;
            if !selection.update_available {
                return Ok(VerifiedAppDownload::UpToDate { tag: selection.tag });
            }
            let release = VerifiedAppRelease {
                tag: selection.tag.clone(),
                asset: selection.asset.name.clone(),
            };
            on_found(&release);
            let path = selected_download_path(download_dir.as_deref(), &release.asset)?;
            let downloaded = selection
                .updater
                .download(
                    &selection.check,
                    DownloadOptions {
                        progress_chunk: Some(UPDATE_PROGRESS_CHUNK),
                        ..DownloadOptions::default()
                    },
                    Some(on_event),
                )
                .await
                .with_context(|| format!("failed to download {}", release.asset))?;
            write_downloaded_asset(&path, &downloaded.bytes)
                .with_context(|| format!("failed to save {}", path.display()))?;
            Ok(VerifiedAppDownload::Downloaded { release, path })
        }))
        .context("update download task failed")?
}

async fn select_update(
    current_version: &str,
    mode: ProductUpdateMode,
    source: ProductUpdateSource,
    config_path: Option<&Path>,
) -> Result<UpdateSelection> {
    if !should_use_secure_hashtree(source) {
        return legacy_selection(current_version, source, mode).map(UpdateSelection::Legacy);
    }

    let secure = secure_selection(current_version, mode, config_path).await;
    let selection = match secure {
        Ok(selection) => selection,
        Err(error) if should_try_github_fallback(source, false) => {
            return legacy_selection(current_version, ProductUpdateSource::Github, mode)
                .map(UpdateSelection::Legacy)
                .with_context(|| format!("secure hashtree update check failed: {error}"));
        }
        Err(error) => return Err(error),
    };

    if should_try_github_fallback(source, selection.update_available)
        && let Ok(legacy) = legacy_selection(current_version, ProductUpdateSource::Github, mode)
        && legacy.update_available
    {
        return Ok(UpdateSelection::Legacy(legacy));
    }

    Ok(UpdateSelection::Secure(Box::new(selection)))
}

fn result_from_selection(
    current_version: &str,
    selection: &UpdateSelection,
    path: Option<&Path>,
) -> ProductUpdateResult {
    match selection {
        UpdateSelection::Secure(selection) => ProductUpdateResult {
            available: selection.update_available,
            current_version: current_version.to_string(),
            latest_version: selection.tag.trim_start_matches('v').to_string(),
            tag: selection.tag.clone(),
            asset: selection.asset.name.clone(),
            source: SECURE_SOURCE_NAME.to_string(),
            verified: true,
            url: None,
            path: path.map(|value| value.display().to_string()),
        },
        UpdateSelection::Legacy(selection) => ProductUpdateResult {
            available: selection.update_available,
            current_version: current_version.to_string(),
            latest_version: selection.manifest.tag.trim_start_matches('v').to_string(),
            tag: selection.manifest.tag.clone(),
            asset: selection.asset.name.clone(),
            source: selection.source_name.to_string(),
            verified: false,
            url: Some(selection.asset_url.clone()),
            path: path.map(|value| value.display().to_string()),
        },
    }
}

async fn secure_selection(
    current_version: &str,
    mode: ProductUpdateMode,
    config_path: Option<&Path>,
) -> Result<SecurePubsubBlossomSelection> {
    let explicit_override = explicit_update_override()?;
    let app = match config_path {
        Some(path) if path.exists() => AppConfig::load(path)?,
        _ => AppConfig::default(),
    };
    ensure!(app.nostr.pubsub.enabled(), "Nostr pubsub is disabled");
    let endpoint_config = update_endpoint_config(&app);
    let has_remote_peers = !endpoint_config.peers.is_empty()
        || !endpoint_config
            .transports
            .websocket
            .iter()
            .all(|(_, ws)| ws.seed_urls.is_empty());
    let manifest_timeout = if has_remote_peers {
        Duration::from_secs(8)
    } else {
        Duration::from_millis(50)
    };
    let (endpoint, client) = tokio::time::timeout(
        Duration::from_secs(4),
        update_pubsub_with_config(&app, endpoint_config),
    )
    .await
    .context("timed out starting update pubsub")??;
    let selection = match explicit_override {
        Some(reference) => {
            secure_selection_with_pubsub_timeout(
                current_version,
                mode,
                Arc::new(client.fresh_subscriber()),
                reference,
                config_path,
                manifest_timeout,
            )
            .await
        }
        None => {
            secure_selection_with_pubsub_fallback(
                current_version,
                mode,
                Arc::new(client.fresh_subscriber()),
                default_haps_update_ref(mode)?,
                UpdateRef::parse(HTREE_UPDATE_REF)?,
                config_path,
                manifest_timeout,
            )
            .await
        }
    };
    client.shutdown_shared().await;
    endpoint
        .shutdown()
        .await
        .context("failed to stop update pubsub endpoint")?;
    selection
}

/// Check signed announcements with an application's existing pubsub provider.
/// The provider must freshly query its peers instead of replaying a local cache.
pub async fn check_product_update_with_pubsub(
    current_version: &str,
    mode: ProductUpdateMode,
    provider: Arc<dyn NostrEventSubscriber>,
) -> Result<ProductUpdateResult> {
    let selection = match explicit_update_override()? {
        Some(reference) => {
            secure_selection_with_pubsub(current_version, mode, provider, reference, None).await?
        }
        None => {
            secure_selection_with_pubsub_fallback(
                current_version,
                mode,
                provider,
                default_haps_update_ref(mode)?,
                UpdateRef::parse(HTREE_UPDATE_REF)?,
                None,
                Duration::from_secs(8),
            )
            .await?
        }
    };
    Ok(result_from_selection(
        current_version,
        &UpdateSelection::Secure(Box::new(selection)),
        None,
    ))
}

fn default_haps_update_ref(mode: ProductUpdateMode) -> Result<UpdateRef> {
    UpdateRef::parse(match mode {
        ProductUpdateMode::App => HAPS_APP_UPDATE_REF,
        ProductUpdateMode::Cli => HAPS_CLI_UPDATE_REF,
    })
    .context("invalid Haps update ref")
}

fn explicit_update_override() -> Result<Option<UpdateRef>> {
    std::env::var("NVPN_UPDATE_HTREE_REF")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|raw| UpdateRef::parse(&raw).context("invalid update hashtree ref"))
        .transpose()
}

async fn secure_selection_with_pubsub(
    current_version: &str,
    mode: ProductUpdateMode,
    provider: Arc<dyn NostrEventSubscriber>,
    reference: UpdateRef,
    config_path: Option<&Path>,
) -> Result<SecurePubsubBlossomSelection> {
    secure_selection_with_pubsub_timeout(
        current_version,
        mode,
        provider,
        reference,
        config_path,
        Duration::from_secs(8),
    )
    .await
}

async fn secure_selection_with_pubsub_timeout(
    current_version: &str,
    mode: ProductUpdateMode,
    provider: Arc<dyn NostrEventSubscriber>,
    reference: UpdateRef,
    config_path: Option<&Path>,
    manifest_timeout: Duration,
) -> Result<SecurePubsubBlossomSelection> {
    let updater = build_secure_pubsub_blossom_updater(
        provider,
        SecurePubsubBlossomConfig {
            manifest_timeout,
            download_timeout: Duration::from_secs(180),
            blossom_read_servers: blossom_read_servers(),
        },
    )
    .await?;
    for event in cache::update_watermark(&reference, config_path, None)?.resolver_events() {
        updater.resolver().ingest_event(event).await?;
    }
    if let Some(config_path) = config_path {
        let path = crate::control_pubsub::control_pubsub_store_path(config_path);
        match cached_update_events(&path) {
            Ok(events) => {
                for event in events {
                    // A verified cached root prevents rollback; only a fresh
                    // peer response can make this update check conclusive.
                    let _ = updater.resolver().ingest_event(event).await;
                }
            }
            Err(error) => tracing::warn!(%error, "ignored invalid update announcement cache"),
        }
    }
    let resolver = updater.resolver().clone();
    let selection = select_product_update_unified(
        updater,
        reference.clone(),
        current_version,
        mode,
        &asset_policy(),
    )
    .await
    .context("failed to resolve a fresh signed hashtree release over pubsub");
    // Retain authenticated observations even if freshness or content retrieval
    // failed, so the next independently built updater cannot accept an older root.
    if let Some(event) = resolver.latest_event(&reference.resolver_key()).await? {
        let observed = event.id;
        let saved = cache::update_watermark(&reference, config_path, Some(event))?;
        ensure!(
            saved
                .latest()
                .is_some_and(|latest| latest.as_event().id == observed),
            "update check inconclusive: a newer release announcement was observed concurrently"
        );
    }
    selection
}

async fn secure_selection_with_pubsub_fallback(
    current_version: &str,
    mode: ProductUpdateMode,
    provider: Arc<dyn NostrEventSubscriber>,
    primary: UpdateRef,
    fallback: UpdateRef,
    config_path: Option<&Path>,
    manifest_timeout: Duration,
) -> Result<SecurePubsubBlossomSelection> {
    let updater = build_secure_pubsub_blossom_updater(
        provider,
        SecurePubsubBlossomConfig {
            manifest_timeout,
            download_timeout: Duration::from_secs(180),
            blossom_read_servers: blossom_read_servers(),
        },
    )
    .await?;
    for reference in [&primary, &fallback] {
        if let Ok(watermark) = cache::update_watermark(reference, config_path, None) {
            for event in watermark.resolver_events() {
                let _ = updater.resolver().ingest_event(event).await;
            }
        }
    }
    if let Some(config_path) = config_path {
        let path = crate::control_pubsub::control_pubsub_store_path(config_path);
        match cached_update_events(&path) {
            Ok(events) => {
                for event in events {
                    let _ = updater.resolver().ingest_event(event).await;
                }
            }
            Err(error) => tracing::warn!(%error, "ignored invalid update announcement cache"),
        }
    }
    let resolver = updater.resolver().clone();
    let selection = select_product_update_with_fallback(
        updater,
        primary.clone(),
        fallback.clone(),
        current_version,
        mode,
        &asset_policy(),
    )
    .await
    .context("failed to resolve a fresh signed hashtree release over pubsub");
    for reference in [&primary, &fallback] {
        if let Some(event) = resolver.latest_event(&reference.resolver_key()).await? {
            let observed = event.id;
            let saved = cache::update_watermark(reference, config_path, Some(event))?;
            ensure!(
                saved
                    .latest()
                    .is_some_and(|latest| latest.as_event().id == observed),
                "update check inconclusive: a newer release announcement was observed concurrently"
            );
        }
    }
    selection
}

fn cached_update_events(path: &Path) -> Result<Vec<nostr_sdk::Event>> {
    #[derive(Deserialize)]
    struct CachedEvents {
        events: Vec<nostr_sdk::Event>,
    }
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice::<CachedEvents>(&bytes)?.events),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

pub fn configured_update_ref() -> Result<UpdateRef> {
    update_ref_from_override(None, Some("NVPN_UPDATE_HTREE_REF"), HTREE_UPDATE_REF)
        .context("invalid update hashtree ref")
}

// Standalone CLI/desktop checks have no VPN runtime in this process. Join the
// same FIPS mesh with an ephemeral identity, without a tunnel or relay client.
#[cfg(test)]
async fn update_pubsub(app: &AppConfig) -> Result<(Arc<FipsEndpoint>, Arc<FipsPubsubClient>)> {
    update_pubsub_with_config(app, update_endpoint_config(app)).await
}

async fn update_pubsub_with_config(
    app: &AppConfig,
    endpoint_config: FipsConfig,
) -> Result<(Arc<FipsEndpoint>, Arc<FipsPubsubClient>)> {
    let endpoint = Arc::new(
        FipsEndpoint::builder()
            .config(endpoint_config)
            .local_rendezvous()
            .without_system_tun()
            .bind()
            .await?,
    );
    let client = FipsPubsubClient::start(
        Arc::clone(&endpoint),
        FipsPubsubClientOptions {
            fanout: app.nostr.pubsub.fanout,
            max_hops: app.nostr.pubsub.max_hops,
            max_frame_bytes: app
                .nostr
                .pubsub
                .max_event_bytes
                .saturating_add(4 * 1024)
                .min(crate::control_pubsub::CONTROL_PUBSUB_MAX_WIRE_BYTES),
            ..FipsPubsubClientOptions::default()
        },
    )
    .await?;
    Ok((endpoint, Arc::new(client)))
}

fn update_endpoint_config(app: &AppConfig) -> FipsConfig {
    let mut config = FipsConfig::new();
    config.node.control.enabled = false;
    config.node.discovery.nostr.enabled = false;
    config.node.discovery.lan.enabled = false;
    config.node.routing.mode = RoutingMode::ReplyLearned;
    config.dns.enabled = false;
    config.transports.udp = TransportInstances::Single(UdpConfig {
        bind_addr: Some("0.0.0.0:0".to_string()),
        accept_connections: Some(false),
        outbound_only: Some(true),
        ..UdpConfig::default()
    });
    config.transports.tcp = TransportInstances::Single(Default::default());
    config.transports.websocket = TransportInstances::Single(WebSocketConfig {
        seed_urls: if app.fips_bootstrap_enabled {
            app.fips_websocket_seed_urls.clone()
        } else {
            Vec::new()
        },
        ..WebSocketConfig::default()
    });
    let mut peers = app
        .fips_bootstrap_peer_endpoints()
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    for (npub, addresses) in app.fips_static_peer_endpoints() {
        peers.entry(npub).or_default().extend(addresses);
    }
    config.peers = peers
        .into_iter()
        .map(|(npub, addresses)| PeerConfig {
            npub,
            addresses: addresses
                .iter()
                .map(|address| {
                    let (transport, address) = split_peer_transport_addr(address);
                    PeerAddress::new(transport, address)
                })
                .collect(),
            ..PeerConfig::default()
        })
        .collect();
    config
}

include!("updater/legacy.rs");

#[cfg(test)]
mod tests;
