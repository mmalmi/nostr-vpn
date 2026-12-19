fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

pub fn control_pubsub_store_file_path(config_path: &Path) -> PathBuf {
    crate::control_pubsub::control_pubsub_store_path(config_path)
}

fn control_pubsub_outbox_directory_from_store_path(store_path: &Path) -> PathBuf {
    store_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("control-pubsub-outbox")
}

pub fn control_pubsub_outbox_directory(config_path: &Path) -> PathBuf {
    control_pubsub_outbox_directory_from_store_path(&control_pubsub_store_file_path(config_path))
}

pub fn queue_control_pubsub_event(config_path: &Path, event: &Event) -> Result<bool> {
    validate_control_pubsub_event(event)?;
    let bytes = serde_json::to_vec(event).context("failed to encode control pubsub event")?;

    let directory = control_pubsub_outbox_directory(config_path);
    fs::create_dir_all(&directory)
        .with_context(|| format!("failed to create {}", directory.display()))?;
    let destination = directory.join(format!("{}.json", event.id.to_hex()));
    if destination.exists() {
        return Ok(false);
    }
    crate::config::write_private_file_preserving_user_owner(&destination, &bytes)
        .with_context(|| format!("failed to queue {}", destination.display()))?;
    notify_outbox_enqueued(&directory);
    Ok(true)
}

fn validate_control_pubsub_event(event: &Event) -> Result<()> {
    event
        .verify()
        .map_err(|error| anyhow!("invalid signed control pubsub event: {error}"))?;
    let kind = u16::from(event.kind);
    #[cfg(feature = "updater")]
    let update_events = configured_update_events()?;
    if !is_control_event(
        event,
        #[cfg(feature = "updater")]
        &update_events,
    ) {
        anyhow::bail!("unsupported control pubsub event kind or filter {kind}");
    }
    let bytes = serde_json::to_vec(event).context("failed to encode control pubsub event")?;
    if bytes.len() > CONTROL_PUBSUB_MAX_EVENT_BYTES {
        anyhow::bail!(
            "control pubsub event is {} bytes, maximum is {}",
            bytes.len(),
            CONTROL_PUBSUB_MAX_EVENT_BYTES
        );
    }
    Ok(())
}

fn control_pubsub_outbox_event_paths(directory: &Path) -> Vec<PathBuf> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            tracing::warn!(%error, path = %directory.display(), "failed to scan control pubsub outbox");
            return Vec::new();
        }
    };
    let mut paths = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths.truncate(OUTBOX_BATCH);
    paths
}

type OutboxNotifierEntry = (PathBuf, Weak<Notify>);

static OUTBOX_NOTIFIERS: OnceLock<StdMutex<Vec<OutboxNotifierEntry>>> = OnceLock::new();

fn outbox_notify_key(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(canonical_parent) = std::fs::canonicalize(parent)
    {
        return canonical_parent.join(name);
    }
    path.to_path_buf()
}

fn register_outbox_notifier(outbox_path: &Path) -> Arc<Notify> {
    let notify = Arc::new(Notify::new());
    let registry = OUTBOX_NOTIFIERS.get_or_init(|| StdMutex::new(Vec::new()));
    let mut entries = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    entries.retain(|(_, weak)| weak.strong_count() > 0);
    entries.push((outbox_path.to_path_buf(), Arc::downgrade(&notify)));
    notify
}

fn notify_outbox_enqueued(directory: &Path) {
    let Some(registry) = OUTBOX_NOTIFIERS.get() else {
        return;
    };
    let canonical = outbox_notify_key(directory);
    let mut entries = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    entries.retain(|(registered, weak)| {
        let Some(notify) = weak.upgrade() else {
            return false;
        };
        if registered == directory || outbox_notify_key(registered) == canonical {
            notify.notify_one();
        }
        true
    });
}

struct OutboxWatcher {
    outbox_path: PathBuf,
    watch: Option<crate::dir_watch::DirectoryWatch>,
    watching_outbox: bool,
    notify: Arc<Notify>,
    next_poll_at: Option<tokio::time::Instant>,
    next_poll_retry: bool,
}

impl OutboxWatcher {
    fn new(outbox_path: PathBuf) -> Self {
        let notify = register_outbox_notifier(&outbox_path);
        let mut watcher = Self {
            outbox_path,
            watch: None,
            watching_outbox: false,
            notify,
            next_poll_at: None,
            next_poll_retry: false,
        };
        watcher.arm();
        watcher
    }

    const fn poll_interval(retry_pending: bool) -> Duration {
        if retry_pending {
            OUTBOX_POLL_INTERVAL
        } else {
            OUTBOX_IDLE_POLL_INTERVAL
        }
    }

    fn arm(&mut self) {
        if !crate::dir_watch::DirectoryWatch::is_event_driven() {
            return;
        }
        if let Ok(watch) =
            crate::dir_watch::DirectoryWatch::watch_existing(self.outbox_path.clone())
        {
            self.watch = Some(watch);
            self.watching_outbox = true;
            return;
        }
        self.watching_outbox = false;
        self.watch = self
            .outbox_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .and_then(|parent| {
                crate::dir_watch::DirectoryWatch::watch_existing(parent.to_path_buf()).ok()
            });
    }

    fn next_poll_deadline(&mut self, retry_pending: bool) -> tokio::time::Instant {
        match self.next_poll_at {
            Some(existing) if self.next_poll_retry == retry_pending => existing,
            _ => {
                let deadline = tokio::time::Instant::now() + Self::poll_interval(retry_pending);
                self.next_poll_at = Some(deadline);
                self.next_poll_retry = retry_pending;
                deadline
            }
        }
    }

    async fn wait(&mut self, retry_pending: bool) {
        if self.watch.is_none() {
            self.arm();
        }
        let has_watch = self.watch.is_some();
        let deadline = if !has_watch || retry_pending {
            Some(self.next_poll_deadline(retry_pending))
        } else {
            self.next_poll_at = None;
            None
        };
        match self.watch.as_mut() {
            Some(watch) if retry_pending => {
                let deadline = deadline.expect("retry poll deadline is set");
                let changed = tokio::select! {
                    result = watch.changed() => Some(result),
                    () = self.notify.notified() => None,
                    () = tokio::time::sleep_until(deadline) => None,
                };
                self.next_poll_at = None;
                if let Some(Err(_)) = changed {
                    self.watch = None;
                    self.watching_outbox = false;
                    self.arm();
                } else if !self.watching_outbox && self.outbox_path.exists() {
                    self.arm();
                }
            }
            Some(watch) => {
                let changed = tokio::select! {
                    result = watch.changed() => Some(result),
                    () = self.notify.notified() => None,
                };
                self.next_poll_at = None;
                if let Some(Err(_)) = changed {
                    self.watch = None;
                    self.watching_outbox = false;
                    self.arm();
                } else if !self.watching_outbox && self.outbox_path.exists() {
                    self.arm();
                }
            }
            None => {
                let deadline = deadline.expect("fallback poll deadline is set");
                tokio::select! {
                    () = self.notify.notified() => {}
                    () = tokio::time::sleep_until(deadline) => {}
                }
                self.next_poll_at = None;
                self.arm();
            }
        }
    }
}

#[cfg(test)]
mod outbox_watcher_tests {
    use super::*;
    use nostr_sdk::prelude::{EventBuilder, Keys, Kind};

    fn signed_rating_event() -> Event {
        EventBuilder::new(Kind::Custom(RATING_FACT_KIND), "outbox wakeup test")
            .sign_with_keys(&Keys::generate())
            .expect("signed rating event")
    }

    #[test]
    fn idle_outbox_backs_off_to_idle_poll_interval() {
        assert_eq!(
            OutboxWatcher::poll_interval(false),
            OUTBOX_IDLE_POLL_INTERVAL
        );
        assert_eq!(OutboxWatcher::poll_interval(true), OUTBOX_POLL_INTERVAL);
        assert_eq!(OUTBOX_IDLE_POLL_INTERVAL, MAINTENANCE_IDLE_TICK_INTERVAL);
    }

    #[tokio::test]
    async fn polling_outbox_sleeps_when_idle_and_wakes_immediately_on_enqueue() {
        let dir = std::env::temp_dir().join(format!(
            "nvpn-outbox-notify-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let config_path = dir.join("config.toml");
        let outbox_path = control_pubsub_outbox_directory(&config_path);
        // `dir` does not exist yet, so `watch` starts as `None` (fallback poll path).
        let mut watcher = OutboxWatcher::new(outbox_path.clone());
        assert!(watcher.watch.is_none());

        assert!(
            tokio::time::timeout(Duration::from_millis(120), watcher.wait(false))
                .await
                .is_err(),
            "idle polling watcher must not wake immediately when outbox is empty"
        );
        let remaining = watcher
            .next_poll_at
            .expect("idle deadline preserved across cancellation")
            .saturating_duration_since(tokio::time::Instant::now());
        assert!(
            remaining > Duration::from_secs(5),
            "idle fallback poll should back off toward 10s, got {remaining:?}"
        );

        let event = signed_rating_event();
        let config_for_enqueue = config_path.clone();
        let enqueue = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            assert!(queue_control_pubsub_event(&config_for_enqueue, &event).unwrap());
        });
        tokio::time::timeout(Duration::from_millis(500), watcher.wait(false))
            .await
            .expect("enqueue must wake idle outbox watcher immediately via Notify");
        enqueue.await.unwrap();
        assert_eq!(control_pubsub_outbox_event_paths(&outbox_path).len(), 1);

        // Enqueueing before entering `wait(false)` must retain a Notify permit.
        let second = signed_rating_event();
        assert!(queue_control_pubsub_event(&config_path, &second).unwrap());
        tokio::time::timeout(Duration::from_millis(200), watcher.wait(false))
            .await
            .expect("stored Notify permit must wake next wait immediately");
        assert_eq!(control_pubsub_outbox_event_paths(&outbox_path).len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(any(feature = "paid-exit", test))]
pub fn load_control_pubsub_events(config_path: &Path) -> Result<Vec<Event>> {
    #[cfg(feature = "updater")]
    let update_events = configured_update_events()?;
    Ok(ControlEventStore::load(
        Some(control_pubsub_store_file_path(config_path)),
        #[cfg(feature = "updater")]
        update_events,
    )?
    .snapshot())
}
