//! Event-driven directory change notifications for queue/outbox folders.
//!
//! Uses `kqueue` (`EVFILT_VNODE`) on Apple platforms and `inotify` on Linux and
//! Android so idle background tunnels wake only when a file is published or the
//! directory is replaced. Other targets fall back to a short timer.

use std::io;
use std::path::PathBuf;
#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
use std::time::Duration;

pub struct DirectoryWatch {
    #[cfg(target_vendor = "apple")]
    changes: apple::DirectoryChanges,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    changes: linux::DirectoryChanges,
}

impl DirectoryWatch {
    /// Watch `path`, creating it (`0o700`) if missing or replaced.
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux", target_os = "android")),
        allow(clippy::unnecessary_wraps)
    )]
    pub fn new(path: PathBuf) -> io::Result<Self> {
        Self::open(path, true)
    }

    /// Watch an existing directory without creating directories or following a
    /// symlink at the final path component.
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux", target_os = "android")),
        allow(clippy::unnecessary_wraps)
    )]
    pub fn watch_existing(path: PathBuf) -> io::Result<Self> {
        Self::open(path, false)
    }

    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux", target_os = "android")),
        allow(clippy::unnecessary_wraps)
    )]
    fn open(path: PathBuf, create_if_missing: bool) -> io::Result<Self> {
        #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
        let _ = (path, create_if_missing);
        Ok(Self {
            #[cfg(target_vendor = "apple")]
            changes: apple::DirectoryChanges::new(path, create_if_missing)?,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            changes: linux::DirectoryChanges::new(path, create_if_missing)?,
        })
    }

    pub const fn is_event_driven() -> bool {
        cfg!(any(
            target_vendor = "apple",
            target_os = "linux",
            target_os = "android"
        ))
    }

    pub async fn changed(&mut self) -> io::Result<()> {
        #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
        self.changes.changed().await?;
        #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
        tokio::time::sleep(Duration::from_millis(250)).await;
        Ok(())
    }
}

#[cfg(target_vendor = "apple")]
mod apple {
    use std::fs::{DirBuilder, File, OpenOptions};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::path::PathBuf;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    pub(super) struct DirectoryChanges {
        path: PathBuf,
        create_if_missing: bool,
        directory: Option<File>,
        notifications: AsyncFd<OwnedFd>,
    }

    impl DirectoryChanges {
        pub(super) fn new(path: PathBuf, create_if_missing: bool) -> io::Result<Self> {
            // SAFETY: kqueue returns a new descriptor owned by this watcher.
            let descriptor = unsafe { libc::kqueue() };
            if descriptor < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the successful descriptor has no other owner.
            let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
            // SAFETY: the descriptor remains open throughout this call.
            if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: The owned kqueue descriptor stays open and unchanged
            // for the lifetime of this AsyncFd.
            let notifications =
                unsafe { AsyncFd::register_with_interest(descriptor, Interest::READABLE)? };
            let mut watcher = Self {
                path,
                create_if_missing,
                directory: None,
                notifications,
            };
            watcher.arm()?;
            Ok(watcher)
        }

        fn arm(&mut self) -> io::Result<()> {
            // Closing the old vnode also removes any queued events for it.
            // Reopen after a notification so replacing the directory cannot
            // leave us watching its unlinked predecessor. Register before the
            // caller scans: concurrent atomic publishes stay queued for us.
            self.directory = None;
            if self.create_if_missing {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&self.path)?;
            }
            let directory = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_EVTONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&self.path)?;
            let change = libc::kevent {
                ident: libc::uintptr_t::try_from(directory.as_raw_fd())
                    .expect("an open file has a nonnegative descriptor"),
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_CLEAR,
                fflags: libc::NOTE_WRITE
                    | libc::NOTE_DELETE
                    | libc::NOTE_RENAME
                    | libc::NOTE_REVOKE,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            // SAFETY: the queue and directory are live descriptors; change
            // points to one initialized event and no output array is requested.
            if unsafe {
                libc::kevent(
                    self.notifications.get_ref().as_raw_fd(),
                    &raw const change,
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            self.directory = Some(directory);
            Ok(())
        }

        pub(super) async fn changed(&mut self) -> io::Result<()> {
            loop {
                let mut ready = self.notifications.readable().await?;
                let result = ready.try_io(|queue| {
                    // SAFETY: zero is a valid initial representation for these
                    // C structs. kevent writes at most the one provided event.
                    let mut event: libc::kevent = unsafe { std::mem::zeroed() };
                    let timeout = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    };
                    let count = unsafe {
                        libc::kevent(
                            queue.get_ref().as_raw_fd(),
                            std::ptr::null(),
                            0,
                            &raw mut event,
                            1,
                            &raw const timeout,
                        )
                    };
                    match count {
                        -1 => Err(io::Error::last_os_error()),
                        0 => Err(io::ErrorKind::WouldBlock.into()),
                        _ if event.flags & libc::EV_ERROR != 0 => {
                            let error = i32::try_from(event.data).map_err(io::Error::other)?;
                            Err(io::Error::from_raw_os_error(error))
                        }
                        _ => Ok(()),
                    }
                });
                match result {
                    Ok(Ok(())) => break,
                    Ok(Err(error)) if error.kind() != io::ErrorKind::Interrupted => {
                        return Err(error);
                    }
                    _ => {}
                }
            }
            self.arm()
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use std::ffi::CString;
    use std::fs::DirBuilder;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    const WATCH_MASK: u32 = libc::IN_CREATE
        | libc::IN_MOVED_TO
        | libc::IN_CLOSE_WRITE
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF
        | libc::IN_DONT_FOLLOW
        | libc::IN_ONLYDIR;

    pub(super) struct DirectoryChanges {
        path: PathBuf,
        create_if_missing: bool,
        watch_descriptor: Option<libc::c_int>,
        notifications: AsyncFd<OwnedFd>,
    }

    impl DirectoryChanges {
        pub(super) fn new(path: PathBuf, create_if_missing: bool) -> io::Result<Self> {
            // SAFETY: inotify_init1 returns a new descriptor owned by this watcher.
            let descriptor = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if descriptor < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the successful descriptor has no other owner.
            let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
            // SAFETY: The owned inotify descriptor stays open and unchanged
            // for the lifetime of this AsyncFd.
            let notifications =
                unsafe { AsyncFd::register_with_interest(descriptor, Interest::READABLE)? };
            let mut watcher = Self {
                path,
                create_if_missing,
                watch_descriptor: None,
                notifications,
            };
            watcher.arm()?;
            Ok(watcher)
        }

        fn drain_pending_events(&self) {
            let fd = self.notifications.get_ref().as_raw_fd();
            let mut buffer = [0u8; 4096];
            loop {
                // SAFETY: fd is a live non-blocking inotify descriptor and buffer is valid.
                let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
                if read > 0 {
                    continue;
                }
                if read < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }

        fn arm(&mut self) -> io::Result<()> {
            let fd = self.notifications.get_ref().as_raw_fd();
            if let Some(wd) = self.watch_descriptor.take() {
                // SAFETY: fd is live and wd is nonnegative; EINVAL is expected
                // if the kernel already dropped the watch after unlink.
                // Android's libc takes u32 while glibc/musl take c_int.
                #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
                unsafe {
                    libc::inotify_rm_watch(fd, wd as _);
                }
            }
            // Discard any synchronous IN_IGNORED or stale events from the old
            // watch before arming on the current inode.
            self.drain_pending_events();
            if self.create_if_missing {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&self.path)?;
            }
            let c_path = CString::new(self.path.as_os_str().as_bytes())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            // SAFETY: fd is live and c_path is NUL-terminated.
            let wd = unsafe { libc::inotify_add_watch(fd, c_path.as_ptr(), WATCH_MASK) };
            if wd < 0 {
                return Err(io::Error::last_os_error());
            }
            self.watch_descriptor = Some(wd);
            Ok(())
        }

        pub(super) async fn changed(&mut self) -> io::Result<()> {
            loop {
                let mut ready = self.notifications.readable().await?;
                let result = ready.try_io(|queue| {
                    let mut buffer = [0u8; 4096];
                    // SAFETY: queue wraps a live non-blocking inotify descriptor.
                    let read = unsafe {
                        libc::read(
                            queue.get_ref().as_raw_fd(),
                            buffer.as_mut_ptr().cast(),
                            buffer.len(),
                        )
                    };
                    if read > 0 {
                        Ok(())
                    } else if read == 0 {
                        Err(io::ErrorKind::WouldBlock.into())
                    } else {
                        Err(io::Error::last_os_error())
                    }
                });
                match result {
                    Ok(Ok(())) => break,
                    Ok(Err(error)) if error.kind() != io::ErrorKind::Interrupted => {
                        return Err(error);
                    }
                    _ => {}
                }
            }
            self.arm()
        }
    }
}

#[cfg(all(
    test,
    any(target_vendor = "apple", target_os = "linux", target_os = "android")
))]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn directory_watch_sleeps_until_atomic_publish_and_survives_replacement() {
        let root = std::env::temp_dir().join(format!(
            "nvpn-dir-watch-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let watched = root.join("queue");
        let mut watch = DirectoryWatch::new(watched.clone()).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), watch.changed())
                .await
                .is_err(),
            "an unchanged directory must not wake the watcher"
        );

        let temporary = root.join("pending.tmp");
        fs::write(&temporary, b"item").unwrap();
        fs::rename(&temporary, watched.join("item.json")).unwrap();
        tokio::time::timeout(Duration::from_secs(1), watch.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fs::read(watched.join("item.json")).unwrap(), b"item");
        assert!(
            tokio::time::timeout(Duration::from_millis(120), watch.changed())
                .await
                .is_err()
        );

        fs::rename(&watched, root.join("old-queue")).unwrap();
        fs::create_dir(&watched).unwrap();
        fs::write(watched.join("replacement.json"), b"replaced").unwrap();
        tokio::time::timeout(Duration::from_secs(1), watch.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::read(watched.join("replacement.json")).unwrap(),
            b"replaced"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(120), watch.changed())
                .await
                .is_err()
        );

        fs::write(&temporary, b"later").unwrap();
        fs::rename(&temporary, watched.join("later.json")).unwrap();
        tokio::time::timeout(Duration::from_secs(1), watch.changed())
            .await
            .unwrap()
            .unwrap();
        drop(watch);
        fs::remove_dir_all(root).unwrap();
    }
}
