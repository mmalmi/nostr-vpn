//! Root-owned Linux systemd service artifacts and daemon logs.
//! Walk with directory descriptors, never through user-replaceable symlinks.

use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};

fn c_name(value: &OsStr) -> io::Result<CString> {
    CString::new(value.as_bytes()).map_err(|_| io::Error::other("NUL in file path"))
}

fn opened(fd: i32) -> io::Result<File> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn single_filename(path: &Path) -> Result<CString> {
    let filename = path
        .file_name()
        .context("system artifact has no filename")?;
    let mut components = Path::new(filename).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => {
            c_name(filename).map_err(Into::into)
        }
        _ => bail!("system artifact requires a single normal filename"),
    }
}

fn error_is_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io_error| io_error.kind() == io::ErrorKind::NotFound)
    })
}

pub(crate) fn require_root() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("installing or managing a Linux system service requires root privileges");
    }
    Ok(())
}

/// Root-owned log directory keyed by config identity so service logs never live
/// inside a user-writable configuration directory.
pub(crate) fn log_directory(config_path: &Path) -> Result<PathBuf> {
    let identity = fs::canonicalize(config_path)
        .or_else(|_| std::path::absolute(config_path))
        .with_context(|| format!("resolve config path {}", config_path.display()))?;
    let digest = format!("{:x}", Sha256::digest(identity.as_os_str().as_bytes()));
    Ok(Path::new("/var/log/nvpn").join(digest))
}

pub(crate) fn log_file_path(config_path: &Path) -> Result<PathBuf> {
    Ok(log_directory(config_path)?.join("daemon.log"))
}

fn validate_protected_dir_metadata(current: &Path, metadata: &fs::Metadata) -> Result<()> {
    let mode = metadata.mode() & 0o777;
    // Some Linux distributions (e.g. Ubuntu with rsyslog) configure /var/log as
    // 0775 root:syslog. Require root ownership and no world write on /var/log,
    // and strictly forbid group or world write on every other component
    // (including /var/log/nvpn and below).
    let forbidden_write_bits = if current == Path::new("/var/log") {
        0o002
    } else {
        0o022
    };
    if !metadata.is_dir() || metadata.uid() != 0 || mode & forbidden_write_bits != 0 {
        bail!(
            "system directory is not root-owned and protected: {} (uid {} mode {:03o})",
            current.display(),
            metadata.uid(),
            mode
        );
    }
    Ok(())
}

/// Validate from `/` down via directory descriptors so an unprivileged process
/// cannot exchange an ancestor with a symlink between checks and file access.
pub(crate) fn protected_directory(path: &Path, create: bool) -> Result<File> {
    if !path.is_absolute() {
        bail!("system artifact directory must be absolute");
    }
    let root_c = CString::new("/").expect("static root");
    let mut dir = opened(unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })
    .context("open root directory")?;
    validate_protected_dir_metadata(Path::new("/"), &dir.metadata()?)?;

    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(segment) => {
                current.push(segment);
                let seg_c = c_name(segment)?;
                let open_flags =
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                let mut created = false;
                let next = match opened(unsafe {
                    libc::openat(dir.as_raw_fd(), seg_c.as_ptr(), open_flags)
                }) {
                    Ok(file) => file,
                    Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                        require_root()?;
                        let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), seg_c.as_ptr(), 0o755) };
                        if rc == 0 {
                            created = true;
                        } else if io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists
                        {
                            return Err(io::Error::last_os_error()).with_context(|| {
                                format!("create protected directory {}", current.display())
                            });
                        }
                        opened(unsafe {
                            libc::openat(dir.as_raw_fd(), seg_c.as_ptr(), open_flags)
                        })
                        .with_context(|| {
                            format!("open protected directory {}", current.display())
                        })?
                    }
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("open protected directory {}", current.display())
                        });
                    }
                };
                if created {
                    fchown(&next, Some(0), Some(0)).with_context(|| {
                        format!("set owner on protected directory {}", current.display())
                    })?;
                    next.set_permissions(fs::Permissions::from_mode(0o755))
                        .with_context(|| {
                            format!("set mode on protected directory {}", current.display())
                        })?;
                }
                validate_protected_dir_metadata(&current, &next.metadata()?)?;
                dir = next;
            }
            _ => bail!("system artifact directory must not contain parent or relative segments"),
        }
    }
    Ok(dir)
}

pub(crate) fn validate_protected_file(file: &File, path: &Path) -> Result<fs::Metadata> {
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect protected file {}", path.display()))?;
    let mode = metadata.mode() & 0o777;
    if !metadata.is_file() || metadata.uid() != 0 || mode & 0o022 != 0 || metadata.nlink() != 1 {
        bail!(
            "unsafe system file {}; expected root-owned regular single-link file without group/other write (uid {} mode {:03o} links {})",
            path.display(),
            metadata.uid(),
            mode,
            metadata.nlink()
        );
    }
    Ok(metadata)
}

pub(crate) fn validate_artifact(path: &Path) -> Result<()> {
    let parent = path.parent().context("system artifact has no parent")?;
    let dir = protected_directory(parent, false)?;
    let name = single_filename(path)?;
    let file = opened(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    })
    .with_context(|| format!("open system artifact {}", path.display()))?;
    validate_protected_file(&file, path)?;
    Ok(())
}

pub(crate) fn open_daemon_log(path: &Path) -> Result<File> {
    require_root()?;
    let parent = path.parent().context("daemon log has no parent")?;
    let dir = protected_directory(parent, true)?;
    let name = single_filename(path)?;
    let file = opened(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY
                | libc::O_APPEND
                | libc::O_CREAT
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
            0o644 as libc::c_uint,
        )
    })
    .with_context(|| format!("failed to open daemon log {}", path.display()))?;
    validate_protected_file(&file, path)?;
    fchown(&file, Some(0), Some(0))
        .with_context(|| format!("failed to set owner on daemon log {}", path.display()))?;
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .with_context(|| format!("failed to protect daemon log {}", path.display()))?;
    Ok(file)
}

pub(crate) fn compact_daemon_log(
    path: &Path,
    max_bytes: u64,
    retain_bytes: u64,
    timestamp: u64,
) -> Result<bool> {
    if max_bytes == 0 || retain_bytes == 0 || retain_bytes > max_bytes {
        return Ok(false);
    }
    let parent = path.parent().context("daemon log has no parent")?;
    let dir = match protected_directory(parent, false) {
        Ok(dir) => dir,
        Err(error) if error_is_not_found(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let name = single_filename(path)?;
    let mut file = match opened(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    }) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to open {}", path.display()));
        }
    };
    let original_len = validate_protected_file(&file, path)?.len();
    if original_len <= max_bytes {
        return Ok(false);
    }

    let retain_start = original_len.saturating_sub(retain_bytes);
    file.seek(SeekFrom::Start(retain_start))
        .with_context(|| format!("failed to seek {}", path.display()))?;
    let mut retained = Vec::with_capacity(retain_bytes as usize);
    Read::take(&mut file, retain_bytes)
        .read_to_end(&mut retained)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if retain_start > 0
        && let Some(newline) = retained.iter().position(|byte| *byte == b'\n')
    {
        retained.drain(..=newline);
    }

    let archive_path = path.with_extension("log.1");
    let archive_name = single_filename(&archive_path)?;
    publish_in_directory(&dir, &archive_name, &mut retained.as_slice(), 0o644, false)?;

    let header = format!(
        "[nvpn] daemon log compacted at {timestamp}; archived {} bytes from {original_len} bytes in daemon.log.1\n",
        retained.len()
    );
    file.set_len(0)
        .with_context(|| format!("failed to compact {}", path.display()))?;
    file.seek(SeekFrom::Start(0))
        .with_context(|| format!("failed to rewind {}", path.display()))?;
    file.write_all(header.as_bytes())
        .with_context(|| format!("failed to write compaction header to {}", path.display()))?;
    file.flush()
        .with_context(|| format!("failed to flush {}", path.display()))?;
    Ok(true)
}

fn publish_in_directory(
    dir: &File,
    filename: &CString,
    contents: &mut impl Read,
    mode: u32,
    durable: bool,
) -> Result<()> {
    require_root()?;
    let base_name = filename.to_string_lossy();
    let mut temporary = None;
    for _ in 0..128 {
        let candidate = CString::new(format!(".{base_name}.{:032x}", rand::random::<u128>()))
            .map_err(|_| anyhow!("invalid staging filename"))?;
        match opened(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                candidate.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        }) {
            Ok(file) => {
                temporary = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create system artifact staging file"),
        }
    }
    let (temporary, mut file) = temporary.context("allocate system artifact staging file")?;
    let result = (|| -> Result<()> {
        io::copy(contents, &mut file)?;
        fchown(&file, Some(0), Some(0))?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        if durable {
            file.sync_all()?;
        }
        drop(file);
        if unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                temporary.as_ptr(),
                dir.as_raw_fd(),
                filename.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error()).context("replace protected system artifact");
        }
        if durable {
            dir.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), temporary.as_ptr(), 0);
        }
    }
    result.context("publish protected system artifact")
}

pub(crate) fn publish(
    contents: &mut impl Read,
    destination: &Path,
    mode: u32,
    durable: bool,
) -> Result<()> {
    require_root()?;
    let parent = destination
        .parent()
        .context("system artifact has no parent")?;
    let dir = protected_directory(parent, true)?;
    let filename = single_filename(destination)?;
    publish_in_directory(&dir, &filename, contents, mode, durable)
}

pub(crate) fn install_executable(source: &Path, destination: &Path) -> Result<()> {
    require_root()?;
    if fs::canonicalize(destination).ok().as_deref() == Some(source)
        && validate_artifact(destination).is_ok()
    {
        return Ok(());
    }
    let mut source_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(source)
        .with_context(|| format!("open service executable {}", source.display()))?;
    if !source_file.metadata()?.is_file() {
        bail!("service executable must be a regular file");
    }
    publish(&mut source_file, destination, 0o755, true)
}
