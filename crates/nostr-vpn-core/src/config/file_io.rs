const MAX_SHARED_ROSTER_FUTURE_SECS: u64 = 600;

fn next_shared_roster_updated_at(previous: u64) -> u64 {
    current_unix_timestamp().max(previous.saturating_add(1))
}

pub(crate) fn read_config_file_to_string(path: &Path) -> std::io::Result<String> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_file_io::read_to_string(path)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "config path is not a regular file",
            ));
        }
        let mut raw = String::new();
        file.read_to_string(&mut raw)?;
        Ok(raw)
    }
    #[cfg(target_os = "windows")]
    {
        crate::windows_file_security::read_verified_file_to_string(path)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        fs::read_to_string(path)
    }
}

/// Atomically writes a private file while retaining an existing non-root owner.
pub fn write_private_file_preserving_user_owner(
    path: &Path,
    raw: &[u8],
) -> std::io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    #[cfg(unix)]
    let existing_owner = match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to overwrite non-regular private file",
                ));
            }
            Some((metadata.uid(), metadata.gid()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    #[cfg(unix)]
    let parent_owner = {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::symlink_metadata(parent)
            .ok()
            .map(|metadata| (metadata.uid(), metadata.gid()))
    };
    #[cfg(unix)]
    let desired_owner = preferred_private_file_owner(existing_owner, parent_owner);
    #[cfg(not(unix))]
    let desired_owner = None;
    write_private_file_with_owner(path, raw, desired_owner)
}

#[cfg(target_os = "macos")]
pub(crate) fn write_private_file_with_owner(
    path: &Path,
    raw: &[u8],
    desired_owner: Option<(u32, u32)>,
) -> std::io::Result<()> {
    crate::macos_file_io::write_atomic(path, raw, 0o600, desired_owner, true)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn write_private_file_with_owner(
    path: &Path,
    raw: &[u8],
    desired_owner: Option<(u32, u32)>,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::{
        ffi::OsStrExt as _,
        fs::{MetadataExt as _, OpenOptionsExt as _},
    };

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private file path is missing a filename",
        )
    })?;
    let target_name = CString::new(file_name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in file name")
    })?;
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)?;
    let dir_fd = dir_file.as_raw_fd();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let file_name_display = file_name.to_str().unwrap_or("config");
    let mut temp_name = None;
    let mut temp_file = None;
    for attempt in 0..128u32 {
        let candidate = CString::new(format!(
            ".{file_name_display}.tmp-{}-{nonce}-{attempt}",
            std::process::id()
        ))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in temp name"))?;
        // SAFETY: dir_fd is an open directory fd and candidate is a valid NUL-terminated string.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                candidate.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd >= 0 {
            temp_name = Some(candidate);
            // SAFETY: fd was freshly opened by openat above.
            temp_file = Some(unsafe { fs::File::from_raw_fd(fd) });
            break;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            continue;
        }
        return Err(error);
    }
    let temp_name = temp_name.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique config temp file",
        )
    })?;
    let mut file = temp_file.expect("temp file set with temp name");
    let result = (|| -> std::io::Result<()> {
        file.write_all(raw)?;
        if let Some((uid, gid)) = desired_owner {
            let metadata = file.metadata()?;
            if metadata.uid() != uid || metadata.gid() != gid {
                match std::os::unix::fs::fchown(&file, Some(uid), Some(gid)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
                    Err(error) => return Err(error),
                }
            }
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.sync_all()?;
        drop(file);
        // SAFETY: dir_fd is open; temp_name and target_name are valid NUL-terminated names.
        if unsafe { libc::renameat(dir_fd, temp_name.as_ptr(), dir_fd, target_name.as_ptr()) } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        dir_file.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        // SAFETY: best-effort cleanup of the temp file we created in dir_fd.
        unsafe { libc::unlinkat(dir_fd, temp_name.as_ptr(), 0) };
    }
    result
}

#[cfg(not(unix))]
pub(crate) fn write_private_file_with_owner(
    path: &Path,
    raw: &[u8],
    desired_owner: Option<(u32, u32)>,
) -> std::io::Result<()> {
    let _ = desired_owner;

    #[cfg(target_os = "windows")]
    let (_ancestor_guards, protected_machine_target) =
        crate::windows_file_security::prepare_private_write_target(path)?;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("config");
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let mut temp_path = None;
    let mut temp_file = None;
    for attempt in 0..128u32 {
        let candidate = parent.join(format!(
            ".{file_name}.tmp-{}-{nonce}-{attempt}",
            std::process::id()
        ));
        #[cfg(target_os = "windows")]
        let options = {
            use std::os::windows::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Storage::FileSystem::{
                READ_CONTROL, WRITE_DAC, WRITE_OWNER,
            };

            let mut options = crate::windows_file_security::open_options_no_reparse();
            options.create_new(true).write(true);
            if protected_machine_target {
                options
                    .read(true)
                    .access_mode(0xC000_0000 | READ_CONTROL | WRITE_DAC | WRITE_OWNER);
            }
            options
        };
        #[cfg(not(target_os = "windows"))]
        let options = {
            let mut options = OpenOptions::new();
            options.create_new(true).write(true);
            options
        };
        match options.open(&candidate) {
            Ok(file) => {
                temp_path = Some(candidate);
                temp_file = Some(file);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    let temp_path = temp_path.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique config temp file",
        )
    })?;
    let mut file = temp_file.expect("temp file set with temp path");
    #[cfg(target_os = "windows")]
    if protected_machine_target
        && let Err(error) =
            crate::windows_file_security::finalize_protected_temp_file(&file, &temp_path)
    {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    if let Err(error) = file.write_all(raw) {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    if let Err(error) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    drop(file);
    if let Err(error) = replace_private_file(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn replace_private_file(temporary: &Path, destination: &Path) -> std::io::Result<()> {
    fs::rename(temporary, destination)
}

#[cfg(windows)]
fn replace_private_file(temporary: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    const RETRY_DELAYS_MS: [u64; 7] = [10, 20, 40, 80, 160, 320, 640];

    let temporary = temporary
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let destination = destination
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut retry = 0;
    loop {
        // SAFETY: both arguments are valid, NUL-terminated UTF-16 paths for this call.
        let moved = unsafe {
            MoveFileExW(
                temporary.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved != 0 {
            return Ok(());
        }

        let error = std::io::Error::last_os_error();
        let retriable = matches!(
            error.raw_os_error(),
            Some(code)
                if code == ERROR_ACCESS_DENIED as i32
                    || code == ERROR_SHARING_VIOLATION as i32
                    || code == ERROR_LOCK_VIOLATION as i32
        );
        if !retriable || retry == RETRY_DELAYS_MS.len() {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(RETRY_DELAYS_MS[retry]));
        retry += 1;
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::time::Duration;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    #[test]
    fn private_file_replace_retries_a_transient_share_lock() {
        let directory = std::env::temp_dir().join(format!(
            "nvpn-config-replace-retry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos()
        ));
        std::fs::create_dir(&directory).expect("create test directory");
        let destination = directory.join("config.toml");
        let temporary = directory.join("config.toml.tmp");
        std::fs::write(&destination, b"old").expect("write destination");
        std::fs::write(&temporary, b"new").expect("write replacement");

        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&destination)
            .expect("hold destination without delete sharing");
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(75));
            drop(held);
        });

        super::replace_private_file(&temporary, &destination)
            .expect("replace after transient share lock clears");
        release.join().expect("release destination lock");
        assert_eq!(
            std::fs::read(&destination).expect("read replaced destination"),
            b"new"
        );
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }
}

#[cfg(unix)]
pub(crate) fn preferred_private_file_owner(
    existing_owner: Option<(u32, u32)>,
    parent_owner: Option<(u32, u32)>,
) -> Option<(u32, u32)> {
    match (existing_owner, parent_owner) {
        (Some((0, _)), Some((parent_uid, parent_gid))) if parent_uid != 0 => {
            Some((parent_uid, parent_gid))
        }
        (Some(owner), _) => Some(owner),
        (None, Some((parent_uid, parent_gid))) if parent_uid != 0 => Some((parent_uid, parent_gid)),
        (None, _) => None,
    }
}
