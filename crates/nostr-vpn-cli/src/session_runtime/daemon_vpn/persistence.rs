use super::*;
use std::sync::{Arc, Condvar, Mutex as StdMutex};

pub(super) struct DaemonStatePersistContext<'a> {
    pub(super) state_file: &'a Path,
    pub(super) config_path: &'a Path,
    pub(super) app: &'a AppConfig,
    pub(super) vpn_enabled: bool,
    pub(super) expected_peers: usize,
    pub(super) tunnel_runtime: &'a CliTunnelRuntime,
    pub(super) fips_tunnel_runtime: &'a Option<crate::fips_private_mesh::FipsPrivateTunnelRuntime>,
    pub(super) endpoint_peer_signature: &'a EndpointPeerSignature,
    pub(super) vpn_status: &'a str,
    pub(super) network_snapshot: &'a crate::diagnostics::NetworkSnapshot,
    pub(super) network_changed_at: Option<u64>,
    pub(super) captive_portal: Option<bool>,
    pub(super) port_mapping_runtime: &'a PortMappingRuntime,
}

struct OwnedDaemonStatePersistJob {
    state_file: PathBuf,
    config_path: PathBuf,
    app: AppConfig,
    vpn_enabled: bool,
    vpn_active: bool,
    expected_peers: usize,
    tunnel_runtime: CliTunnelRuntime,
    fips_peer_statuses: Vec<MeshPeerStatus>,
    fips_relay_statuses: Vec<DaemonRelayState>,
    fips_endpoint_peers: Vec<DaemonFipsEndpointPeerState>,
    advertised_routes_by_participant: HashMap<String, Vec<String>>,
    vpn_status: String,
    network: NetworkSummary,
    port_mapping: PortMappingStatus,
    fips_cleanup: FipsNetworkCleanupSnapshot,
    force_cleanup_sync: bool,
    waiters: Vec<tokio::sync::oneshot::Sender<bool>>,
}

#[derive(Default)]
struct PersistQueue {
    daemon_state: Option<OwnedDaemonStatePersistJob>,
    recent_peers: Option<(PathBuf, nostr_vpn_core::recent_peers::RecentPeerEndpoints)>,
    log_compact_config: Option<PathBuf>,
    closed: bool,
}

#[derive(Default)]
struct CleanupPersistCache {
    last_fips: Option<(PathBuf, u64, Option<Vec<u8>>)>,
}

impl CleanupPersistCache {
    fn sync_fips_cleanup(
        &mut self,
        config_path: &Path,
        snapshot: &FipsNetworkCleanupSnapshot,
        force: bool,
        persist_fn: &mut impl FnMut(&Path, &FipsNetworkCleanupSnapshot) -> Result<()>,
    ) -> bool {
        let fingerprint = match snapshot.fingerprint() {
            Ok(fingerprint) => Some(fingerprint),
            Err(error) => {
                eprintln!(
                    "daemon: failed to fingerprint FIPS network cleanup ownership: {error:#}"
                );
                None
            }
        };
        let current_gen = cleanup_journal_generation();
        if !force
            && let Some(ref fingerprint) = fingerprint
            && self
                .last_fips
                .as_ref()
                .is_some_and(|(last_path, last_gen, last_fp)| {
                    last_path == config_path && *last_gen == current_gen && last_fp == fingerprint
                })
        {
            return false;
        }
        match persist_fn(config_path, snapshot) {
            Ok(()) => {
                if let Some(fingerprint) = fingerprint {
                    self.last_fips = Some((
                        config_path.to_path_buf(),
                        cleanup_journal_generation(),
                        fingerprint,
                    ));
                }
            }
            Err(error) => {
                eprintln!("daemon: failed to persist FIPS network cleanup ownership: {error:#}");
            }
        }
        true
    }
}

trait DaemonPersistBackend: Send + 'static {
    fn persist_fips_cleanup(
        &mut self,
        config_path: &Path,
        snapshot: &FipsNetworkCleanupSnapshot,
    ) -> Result<()>;
    fn persist_runtime_state(&mut self, job: &OwnedDaemonStatePersistJob) -> bool;
    fn persist_recent_peers(
        &mut self,
        path: &Path,
        recent_peers: &nostr_vpn_core::recent_peers::RecentPeerEndpoints,
    ) -> Result<()>;
    fn compact_daemon_log(&mut self, config_path: &Path) -> Result<bool>;
}

struct SystemDaemonPersistBackend;

impl DaemonPersistBackend for SystemDaemonPersistBackend {
    fn persist_fips_cleanup(
        &mut self,
        config_path: &Path,
        snapshot: &FipsNetworkCleanupSnapshot,
    ) -> Result<()> {
        persist_fips_network_cleanup_snapshot(config_path, snapshot)
    }

    fn persist_runtime_state(&mut self, job: &OwnedDaemonStatePersistJob) -> bool {
        persist_daemon_runtime_and_cleanup_state(
            &job.state_file,
            &job.config_path,
            DaemonRuntimeStateInput {
                app: &job.app,
                vpn_enabled: job.vpn_enabled,
                vpn_active: job.vpn_active,
                expected_peers: job.expected_peers,
                tunnel_runtime: &job.tunnel_runtime,
                fips_peer_statuses: &job.fips_peer_statuses,
                fips_relay_statuses: &job.fips_relay_statuses,
                fips_endpoint_peers: &job.fips_endpoint_peers,
                advertised_routes_by_participant: &job.advertised_routes_by_participant,
                vpn_status: &job.vpn_status,
                network: &job.network,
                port_mapping: &job.port_mapping,
            },
        )
    }

    fn persist_recent_peers(
        &mut self,
        path: &Path,
        recent_peers: &nostr_vpn_core::recent_peers::RecentPeerEndpoints,
    ) -> Result<()> {
        crate::recent_peers_store::write_recent_peers(path, recent_peers)
    }

    fn compact_daemon_log(&mut self, config_path: &Path) -> Result<bool> {
        compact_daemon_log_if_needed(config_path)
    }
}

pub(crate) struct DaemonStatePersister {
    shared: Arc<(StdMutex<PersistQueue>, Condvar)>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl DaemonStatePersister {
    pub(super) fn spawn() -> Result<Self> {
        Self::spawn_with_backend(SystemDaemonPersistBackend)
    }

    fn spawn_with_backend<B: DaemonPersistBackend>(backend: B) -> Result<Self> {
        let shared = Arc::new((StdMutex::new(PersistQueue::default()), Condvar::new()));
        let worker_shared = Arc::clone(&shared);
        let worker = std::thread::Builder::new()
            .name("nvpn-state-io".to_string())
            .spawn(move || run_persist_worker(worker_shared, backend))
            .context("failed to start daemon state persistence worker")?;
        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }

    pub(super) async fn schedule_periodic_daemon_state(
        &self,
        context: DaemonStatePersistContext<'_>,
    ) {
        let job = build_persist_job(context, false).await;
        let _ = self.enqueue_daemon_state(job, false);
    }

    pub(super) async fn persist_daemon_state_and_wait(
        &self,
        context: DaemonStatePersistContext<'_>,
    ) -> bool {
        let job = build_persist_job(context, true).await;
        let Some(rx) = self.enqueue_daemon_state(job, true) else {
            return false;
        };
        rx.await.unwrap_or(false)
    }

    pub(crate) fn schedule_recent_peers(
        &self,
        path: PathBuf,
        recent_peers: nostr_vpn_core::recent_peers::RecentPeerEndpoints,
    ) {
        let (lock, condvar) = &*self.shared;
        let mut queue = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if queue.closed {
            return;
        }
        queue.recent_peers = Some((path, recent_peers));
        condvar.notify_one();
    }

    pub(super) fn schedule_log_compaction(&self, config_path: PathBuf) {
        let (lock, condvar) = &*self.shared;
        let mut queue = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if queue.closed {
            return;
        }
        queue.log_compact_config = Some(config_path);
        condvar.notify_one();
    }

    pub(super) async fn shutdown(mut self) {
        self.mark_closed();
        if let Some(worker) = self.worker.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = worker.join();
            })
            .await;
        }
    }

    fn mark_closed(&self) {
        let (lock, condvar) = &*self.shared;
        let mut queue = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        queue.closed = true;
        queue.recent_peers = None;
        queue.log_compact_config = None;
        if queue
            .daemon_state
            .as_ref()
            .is_some_and(|job| job.waiters.is_empty())
        {
            queue.daemon_state = None;
        }
        condvar.notify_all();
    }

    fn enqueue_daemon_state(
        &self,
        mut job: OwnedDaemonStatePersistJob,
        await_result: bool,
    ) -> Option<tokio::sync::oneshot::Receiver<bool>> {
        let (lock, condvar) = &*self.shared;
        let mut queue = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if queue.closed {
            return None;
        }
        if let Some(previous) = queue.daemon_state.take() {
            job.waiters.extend(previous.waiters);
            job.force_cleanup_sync |= previous.force_cleanup_sync;
        }
        let rx = if await_result {
            let (tx, rx) = tokio::sync::oneshot::channel();
            job.waiters.push(tx);
            Some(rx)
        } else {
            None
        };
        queue.daemon_state = Some(job);
        condvar.notify_one();
        rx
    }
}

impl Drop for DaemonStatePersister {
    fn drop(&mut self) {
        self.mark_closed();
    }
}

async fn build_persist_job(
    context: DaemonStatePersistContext<'_>,
    force_cleanup_sync: bool,
) -> OwnedDaemonStatePersistJob {
    let fips_cleanup = FipsNetworkCleanupSnapshot::capture(context.fips_tunnel_runtime.as_ref());
    let fips_peer_statuses = current_fips_peer_statuses!(context.fips_tunnel_runtime);
    let fips_relay_statuses = current_fips_relay_statuses!(context.fips_tunnel_runtime).await;
    let fips_endpoint_peers = current_fips_endpoint_peer_states!(context.endpoint_peer_signature);
    let advertised_routes_by_participant =
        current_fips_advertised_routes!(context.fips_tunnel_runtime, context.app);
    let network = context
        .network_snapshot
        .summary(context.network_changed_at, context.captive_portal);
    let port_mapping = context.port_mapping_runtime.status();
    let mut tunnel_runtime = context.tunnel_runtime.clone();
    tunnel_runtime.sync_fips_state(context.fips_tunnel_runtime.as_ref());
    OwnedDaemonStatePersistJob {
        state_file: context.state_file.to_path_buf(),
        config_path: context.config_path.to_path_buf(),
        app: context.app.clone(),
        vpn_enabled: context.vpn_enabled,
        vpn_active: daemon_vpn_active(context.vpn_enabled, context.expected_peers),
        expected_peers: context.expected_peers,
        tunnel_runtime,
        fips_peer_statuses,
        fips_relay_statuses,
        fips_endpoint_peers,
        advertised_routes_by_participant,
        vpn_status: context.vpn_status.to_string(),
        network,
        port_mapping,
        fips_cleanup,
        force_cleanup_sync,
        waiters: Vec::new(),
    }
}

fn run_persist_worker<B: DaemonPersistBackend>(
    shared: Arc<(StdMutex<PersistQueue>, Condvar)>,
    mut backend: B,
) {
    let mut cleanup_cache = CleanupPersistCache::default();
    let (lock, condvar) = &*shared;
    loop {
        let next = {
            let mut queue = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !queue.closed
                && queue.daemon_state.is_none()
                && queue.recent_peers.is_none()
                && queue.log_compact_config.is_none()
            {
                queue = condvar
                    .wait(queue)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            if let Some(job) = queue.daemon_state.take() {
                if queue.closed && job.waiters.is_empty() {
                    break;
                }
                PersistWork::DaemonState(Box::new(job))
            } else if queue.closed {
                break;
            } else if let Some((path, recent_peers)) = queue.recent_peers.take() {
                PersistWork::RecentPeers(path, recent_peers)
            } else if let Some(config_path) = queue.log_compact_config.take() {
                PersistWork::LogCompact(config_path)
            } else {
                continue;
            }
        };

        match next {
            PersistWork::DaemonState(job) => {
                cleanup_cache.sync_fips_cleanup(
                    &job.config_path,
                    &job.fips_cleanup,
                    job.force_cleanup_sync,
                    &mut |config_path, snapshot| {
                        backend.persist_fips_cleanup(config_path, snapshot)
                    },
                );
                let persisted = backend.persist_runtime_state(&job);
                for waiter in job.waiters {
                    let _ = waiter.send(persisted);
                }
            }
            PersistWork::RecentPeers(path, recent_peers) => {
                if let Err(error) = backend.persist_recent_peers(&path, &recent_peers) {
                    eprintln!(
                        "daemon: failed to write recent peers cache {}: {error}",
                        path.display()
                    );
                }
            }
            PersistWork::LogCompact(config_path) => {
                if let Err(error) = backend.compact_daemon_log(&config_path) {
                    eprintln!("daemon: failed to compact service log: {error}");
                }
            }
        }
    }
}

enum PersistWork {
    DaemonState(Box<OwnedDaemonStatePersistJob>),
    RecentPeers(PathBuf, nostr_vpn_core::recent_peers::RecentPeerEndpoints),
    LogCompact(PathBuf),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    struct BlockingTestBackend {
        started_tx: Option<mpsc::Sender<()>>,
        release_rx: Option<mpsc::Receiver<()>>,
        written_statuses: Arc<StdMutex<Vec<String>>>,
        cleanup_calls: Arc<AtomicUsize>,
        recent_peer_writes: Arc<StdMutex<Vec<PathBuf>>>,
        fail_cleanup_once: bool,
        runtime_persist_result: bool,
    }

    impl DaemonPersistBackend for BlockingTestBackend {
        fn persist_fips_cleanup(
            &mut self,
            _config_path: &Path,
            _snapshot: &FipsNetworkCleanupSnapshot,
        ) -> Result<()> {
            self.cleanup_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_cleanup_once {
                self.fail_cleanup_once = false;
                return Err(anyhow!("synthetic cleanup write failure"));
            }
            Ok(())
        }

        fn persist_runtime_state(&mut self, job: &OwnedDaemonStatePersistJob) -> bool {
            if let Some(started_tx) = self.started_tx.take() {
                let _ = started_tx.send(());
            }
            if let Some(release_rx) = self.release_rx.take() {
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
            }
            self.written_statuses
                .lock()
                .unwrap()
                .push(job.vpn_status.clone());
            self.runtime_persist_result
        }

        fn persist_recent_peers(
            &mut self,
            path: &Path,
            _recent_peers: &nostr_vpn_core::recent_peers::RecentPeerEndpoints,
        ) -> Result<()> {
            if let Some(started_tx) = self.started_tx.take() {
                let _ = started_tx.send(());
            }
            if let Some(release_rx) = self.release_rx.take() {
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
            }
            self.recent_peer_writes
                .lock()
                .unwrap()
                .push(path.to_path_buf());
            Ok(())
        }

        fn compact_daemon_log(&mut self, _config_path: &Path) -> Result<bool> {
            Ok(false)
        }
    }

    fn test_job(
        config_path: &Path,
        status: &str,
        force_cleanup_sync: bool,
    ) -> OwnedDaemonStatePersistJob {
        OwnedDaemonStatePersistJob {
            state_file: config_path.with_file_name("daemon.state.json"),
            config_path: config_path.to_path_buf(),
            app: AppConfig::default(),
            vpn_enabled: false,
            vpn_active: false,
            expected_peers: 0,
            tunnel_runtime: CliTunnelRuntime::new("nvpn0"),
            fips_peer_statuses: Vec::new(),
            fips_relay_statuses: Vec::new(),
            fips_endpoint_peers: Vec::new(),
            advertised_routes_by_participant: HashMap::new(),
            vpn_status: status.to_string(),
            network: NetworkSummary::default(),
            port_mapping: PortMappingStatus::default(),
            fips_cleanup: FipsNetworkCleanupSnapshot::default(),
            force_cleanup_sync,
            waiters: Vec::new(),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn periodic_daemon_state_persistence_is_non_blocking_and_coalesces_latest_snapshot() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let written_statuses = Arc::new(StdMutex::new(Vec::new()));
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let persister = DaemonStatePersister::spawn_with_backend(BlockingTestBackend {
            started_tx: Some(started_tx),
            release_rx: Some(release_rx),
            written_statuses: Arc::clone(&written_statuses),
            cleanup_calls: Arc::clone(&cleanup_calls),
            recent_peer_writes: Arc::new(StdMutex::new(Vec::new())),
            fail_cleanup_once: false,
            runtime_persist_result: true,
        })
        .expect("spawn persister");

        let config_path = PathBuf::from("/tmp/nvpn-persister-coalesce/config.toml");
        assert!(
            persister
                .enqueue_daemon_state(test_job(&config_path, "tick-1", false), false)
                .is_none()
        );
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("first background write started");

        // While the worker thread is blocked on disk I/O, scheduling additional
        // periodic snapshots returns immediately without stalling Tokio.
        let before = Instant::now();
        persister.enqueue_daemon_state(test_job(&config_path, "tick-2-superseded", false), false);
        persister.enqueue_daemon_state(test_job(&config_path, "tick-3-latest", false), false);
        assert!(
            before.elapsed() < Duration::from_millis(50),
            "periodic enqueue must not wait on disk I/O"
        );

        // An explicit control confirmation waits until its snapshot is written
        // in strict order after the in-flight write finishes.
        let control_rx = persister
            .enqueue_daemon_state(test_job(&config_path, "control-reload", true), true)
            .expect("explicit control persist returns receiver");
        release_tx.send(()).expect("unblock worker");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), control_rx)
                .await
                .expect("control persist completed")
                .expect("control result received")
        );

        persister.shutdown().await;
        assert_eq!(
            *written_statuses.lock().unwrap(),
            vec!["tick-1".to_string(), "control-reload".to_string()]
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unchanged_cleanup_state_is_skipped_on_periodic_ticks_and_retried_after_failure() {
        let written_statuses = Arc::new(StdMutex::new(Vec::new()));
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let persister = DaemonStatePersister::spawn_with_backend(BlockingTestBackend {
            started_tx: None,
            release_rx: None,
            written_statuses: Arc::clone(&written_statuses),
            cleanup_calls: Arc::clone(&cleanup_calls),
            recent_peer_writes: Arc::new(StdMutex::new(Vec::new())),
            fail_cleanup_once: true,
            runtime_persist_result: true,
        })
        .expect("spawn persister");

        let config_path = PathBuf::from("/tmp/nvpn-persister-cleanup-skip/config.toml");

        // First call fails cleanup persist, so it must NOT be cached as synced.
        let rx1 = persister
            .enqueue_daemon_state(test_job(&config_path, "tick-1", false), true)
            .unwrap();
        assert!(rx1.await.unwrap());
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);

        // Second call retries and succeeds, caching the clean snapshot.
        let rx2 = persister
            .enqueue_daemon_state(test_job(&config_path, "tick-2", false), true)
            .unwrap();
        assert!(rx2.await.unwrap());
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 2);

        // Third periodic call has unchanged cleanup state and generation -> skipped!
        let rx3 = persister
            .enqueue_daemon_state(test_job(&config_path, "tick-3", false), true)
            .unwrap();
        assert!(rx3.await.unwrap());
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 2);

        // Forced sync (explicit control request) runs cleanup sync even when unchanged.
        let rx4 = persister
            .enqueue_daemon_state(test_job(&config_path, "control-pause", true), true)
            .unwrap();
        assert!(rx4.await.unwrap());
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 3);

        // Subsequent periodic tick skips again.
        let rx5 = persister
            .enqueue_daemon_state(test_job(&config_path, "tick-5", false), true)
            .unwrap();
        assert!(rx5.await.unwrap());
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 3);

        // An external cleanup journal mutation bumps the generation counter,
        // forcing the next periodic tick to resync cleanup state.
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let temp_cleanup = std::env::temp_dir().join(format!(
            "nvpn-cleanup-gen-bump-{}-{nonce}",
            std::process::id()
        ));
        let _ = remove_runtime_file_if_exists(&temp_cleanup);
        let rx6 = persister
            .enqueue_daemon_state(test_job(&config_path, "tick-6-after-mutation", false), true)
            .unwrap();
        assert!(rx6.await.unwrap());
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 4);

        // And the next unchanged periodic tick skips once more.
        let rx7 = persister
            .enqueue_daemon_state(test_job(&config_path, "tick-7-unchanged", false), true)
            .unwrap();
        assert!(rx7.await.unwrap());
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 4);

        persister.shutdown().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn recent_peers_schedule_is_non_blocking_and_coalesces() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let recent_peer_writes = Arc::new(StdMutex::new(Vec::new()));
        let persister = DaemonStatePersister::spawn_with_backend(BlockingTestBackend {
            started_tx: Some(started_tx),
            release_rx: Some(release_rx),
            written_statuses: Arc::new(StdMutex::new(Vec::new())),
            cleanup_calls: Arc::new(AtomicUsize::new(0)),
            recent_peer_writes: Arc::clone(&recent_peer_writes),
            fail_cleanup_once: false,
            runtime_persist_result: true,
        })
        .expect("spawn persister");

        let local = fips_core::Identity::generate().npub();
        let scope = nostr_vpn_core::recent_peers::recent_peers_scope("persister-test");
        let peers = nostr_vpn_core::recent_peers::RecentPeerEndpoints::new(&local, &scope).unwrap();

        persister.schedule_recent_peers(PathBuf::from("/tmp/recent-1.json"), peers.clone());
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("first recent-peers write started");

        let before = Instant::now();
        persister.schedule_recent_peers(
            PathBuf::from("/tmp/recent-2-superseded.json"),
            peers.clone(),
        );
        persister.schedule_recent_peers(PathBuf::from("/tmp/recent-3-latest.json"), peers);
        assert!(before.elapsed() < Duration::from_millis(50));

        release_tx.send(()).expect("unblock recent-peers worker");
        // Wait via an explicit daemon state barrier so recent-3 completes before shutdown.
        let barrier = persister
            .enqueue_daemon_state(
                test_job(
                    Path::new("/tmp/nvpn-recent-barrier/config.toml"),
                    "barrier",
                    false,
                ),
                true,
            )
            .unwrap();
        assert!(barrier.await.unwrap());
        // Give the worker a brief moment to drain recent-3 if daemon_state jumped ahead.
        let deadline = Instant::now() + Duration::from_secs(1);
        while recent_peer_writes.lock().unwrap().len() < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        persister.shutdown().await;

        assert_eq!(
            *recent_peer_writes.lock().unwrap(),
            vec![
                PathBuf::from("/tmp/recent-1.json"),
                PathBuf::from("/tmp/recent-3-latest.json"),
            ]
        );
    }
}
