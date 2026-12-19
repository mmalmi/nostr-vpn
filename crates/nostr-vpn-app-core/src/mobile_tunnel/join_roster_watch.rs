use std::io;
use std::path::Path;

use nostr_vpn_core::dir_watch::DirectoryWatch;

pub(super) struct JoinRosterWatch {
    changes: DirectoryWatch,
}

impl JoinRosterWatch {
    pub(super) fn new(config_path: &Path) -> io::Result<Self> {
        Ok(Self {
            changes: DirectoryWatch::new(
                nostr_vpn_core::join_delivery::join_roster_outbox_directory(config_path),
            )?,
        })
    }

    pub(super) async fn changed(&mut self) -> io::Result<()> {
        self.changes.changed().await
    }
}

#[cfg(all(
    test,
    any(target_vendor = "apple", target_os = "linux", target_os = "android")
))]
mod tests {
    use super::*;
    use nostr_vpn_core::join_delivery::join_roster_outbox_directory;
    use std::fs;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn join_roster_watch_sleeps_until_atomic_publish_and_survives_replacement() {
        let root = std::env::temp_dir().join(format!(
            "nvpn-join-watch-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let config = root.join("config.toml");
        let outbox = join_roster_outbox_directory(&config);
        let mut watch = JoinRosterWatch::new(&config).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), watch.changed())
                .await
                .is_err(),
            "an unchanged outbox must not wake the tunnel"
        );

        // Delivery uses a private temporary file followed by an atomic rename.
        let temporary = root.join("pending.tmp");
        fs::write(&temporary, b"approval").unwrap();
        fs::rename(&temporary, outbox.join("approval.json")).unwrap();
        tokio::time::timeout(Duration::from_secs(1), watch.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fs::read(outbox.join("approval.json")).unwrap(), b"approval");
        assert!(
            tokio::time::timeout(Duration::from_millis(120), watch.changed())
                .await
                .is_err()
        );

        fs::rename(&outbox, root.join("old-outbox")).unwrap();
        fs::create_dir(&outbox).unwrap();
        fs::write(outbox.join("replacement.json"), b"new approval").unwrap();
        tokio::time::timeout(Duration::from_secs(1), watch.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::read(outbox.join("replacement.json")).unwrap(),
            b"new approval"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(120), watch.changed())
                .await
                .is_err()
        );

        fs::write(&temporary, b"after replacement").unwrap();
        fs::rename(&temporary, outbox.join("later.json")).unwrap();
        tokio::time::timeout(Duration::from_secs(1), watch.changed())
            .await
            .unwrap()
            .unwrap();
        drop(watch);
        fs::remove_dir_all(root).unwrap();
    }
}
