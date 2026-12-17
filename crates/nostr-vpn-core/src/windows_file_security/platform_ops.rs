fn create_protected_directory_atomically(dir: &Path) -> Result<bool> {
    let owner_sddl = desired_owner_sddl()?;
    let sddl = format!("O:{owner_sddl}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let descriptor = sddl_to_security_descriptor(&sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let wide_path = wide(dir);
    let ok = unsafe { CreateDirectoryW(wide_path.as_ptr(), &attributes) };
    if ok != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
        return Ok(false);
    }
    if matches!(
        error.raw_os_error(),
        Some(code)
            if code == ERROR_ACCESS_DENIED as i32 || code == ERROR_INVALID_OWNER as i32
    ) {
        return Err(anyhow!(
            "administrator privileges are required to create protected Windows service directory {}: {error}",
            dir.display()
        ));
    }
    Err(error).with_context(|| format!("failed to create protected directory {}", dir.display()))
}

fn audit_and_harden_legacy_children(dir: &Path, depth: usize) -> Result<()> {
    ensure!(
        depth <= MAX_LEGACY_AUDIT_DEPTH,
        "refusing excessively nested directory under {}",
        dir.display()
    );
    for entry in
        fs::read_dir(dir).with_context(|| format!("failed to enumerate {}", dir.display()))?
    {
        let entry = entry.with_context(|| format!("failed to read entry in {}", dir.display()))?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!(
                "refusing reparse point inside service directory: {}",
                path.display()
            );
        }
        let is_dir = metadata.is_dir();
        let handle = open_no_reparse_handle(
            &path,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            is_dir,
        )
        .with_context(|| format!("failed to inspect {}", path.display()))?;
        let already_strict = verify_handle_strict_admin_only(&handle, &path, is_dir).is_ok();
        if !already_strict {
            verify_handle_upgradable_admin_object(&handle, &path, is_dir)?;
            let write_handle = open_no_reparse_handle(
                &path,
                READ_CONTROL | FILE_READ_ATTRIBUTES | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                is_dir,
            )
            .with_context(|| format!("failed to open {} for ACL hardening", path.display()))?;
            apply_protected_admin_dacl(&write_handle, &path, is_dir)?;
            verify_handle_strict_admin_only(&write_handle, &path, is_dir)?;
        }
        if is_dir {
            audit_and_harden_legacy_children(&path, depth + 1)?;
        }
    }
    Ok(())
}

/// Locks every ancestor directory from the drive root down to `dir` (inclusive)
/// without traversing reparse points or allowing rename/delete of any ancestor
/// while the returned guard is alive.
pub fn lock_existing_directories(dir: &Path) -> Result<AncestorGuards> {
    let absolute =
        std::path::absolute(dir).with_context(|| format!("failed to resolve {}", dir.display()))?;
    let mut current = PathBuf::new();
    let mut guards = AncestorGuards {
        paths: Vec::new(),
        handles: Vec::new(),
    };
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => {
                ensure!(
                    matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)),
                    "Windows service storage must reside on a local disk: {}",
                    absolute.display()
                );
                current.push(component);
                continue;
            }
            Component::RootDir | Component::Normal(_) => current.push(component),
            _ => bail!(
                "Windows service path must not contain relative traversal: {}",
                absolute.display()
            ),
        }
        let handle = open_no_reparse_handle(
            &current,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            true,
        )
        .with_context(|| format!("failed to validate directory {}", current.display()))?;
        guards.paths.push(current.clone());
        guards.handles.push(handle);
    }
    ensure!(
        !guards.handles.is_empty(),
        "missing directory components for {}",
        dir.display()
    );
    Ok(guards)
}

fn ensure_single_protected_machine_dir(dir: &Path) -> Result<File> {
    let created = create_protected_directory_atomically(dir)?;
    let handle = open_no_reparse_handle(
        dir,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        true,
    )
    .with_context(|| format!("failed to open protected directory {}", dir.display()))?;
    if created {
        verify_handle_strict_admin_only(&handle, dir, true)?;
        return Ok(handle);
    }
    if verify_handle_strict_admin_only(&handle, dir, true).is_ok() {
        return Ok(handle);
    }
    // Reject any directory created by a standard user before changing anything.
    verify_handle_upgradable_admin_object(&handle, dir, true)?;
    let write_handle = open_no_reparse_handle(
        dir,
        READ_CONTROL | FILE_READ_ATTRIBUTES | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        true,
    )
    .with_context(|| {
        format!(
            "administrator privileges are required to harden Windows service directory {}",
            dir.display()
        )
    })?;
    // Lock the directory DACL first so no unprivileged account can race-create
    // entries while we audit any pre-existing children.
    apply_protected_admin_dacl(&write_handle, dir, true)?;
    verify_handle_strict_admin_only(&write_handle, dir, true)?;
    audit_and_harden_legacy_children(dir, 0)?;
    Ok(handle)
}

/// Ensures a Windows machine-wide directory (such as `C:\ProgramData\Nostr VPN`
/// or `C:\ProgramData\nVPN`) exists with Administrators/SYSTEM ownership, a
/// protected Administrators/SYSTEM-only DACL, and no reparse points anywhere in
/// its path. Refuses adoption if the directory (or any pre-existing child) is
/// owned by or writable by a non-administrator account.
pub fn ensure_protected_machine_dir(dir: &Path) -> Result<AncestorGuards> {
    let absolute =
        std::path::absolute(dir).with_context(|| format!("failed to resolve {}", dir.display()))?;
    let known_pd = known_program_data_dir();
    let env_pd = env_program_data_dir();
    let under_known_pd = known_pd
        .as_deref()
        .is_some_and(|root| path_is_strictly_within_windows_root(&absolute, root));

    let mut current = PathBuf::new();
    let mut guards = AncestorGuards {
        paths: Vec::new(),
        handles: Vec::new(),
    };
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => {
                ensure!(
                    matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)),
                    "Windows service storage must reside on a local disk: {}",
                    absolute.display()
                );
                current.push(component);
                continue;
            }
            Component::RootDir | Component::Normal(_) => current.push(component),
            _ => bail!(
                "Windows service path must not contain relative traversal: {}",
                absolute.display()
            ),
        }

        let is_protected_level = is_protected_windows_machine_dir_for_roots(
            &current,
            known_pd.as_deref(),
            env_pd.as_deref(),
        );
        if is_protected_level {
            let handle = ensure_single_protected_machine_dir(&current)?;
            guards.paths.push(current.clone());
            guards.handles.push(handle);
        } else {
            let handle = open_no_reparse_handle(
                &current,
                READ_CONTROL | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                true,
            )
            .with_context(|| {
                format!("failed to inspect ancestor directory {}", current.display())
            })?;
            if under_known_pd {
                verify_os_ancestor_handle(&handle, &current)?;
            }
            guards.paths.push(current.clone());
            guards.handles.push(handle);
        }
    }
    ensure!(
        !guards.handles.is_empty(),
        "missing directory components for {}",
        dir.display()
    );
    Ok(guards)
}

/// Validates (without mutating ACLs) that a Windows machine-wide directory is
/// already strictly owned and protected by Administrators/SYSTEM with no reparse
/// points in its ancestor chain.
pub fn verify_protected_machine_dir_strict(dir: &Path) -> Result<AncestorGuards> {
    let absolute =
        std::path::absolute(dir).with_context(|| format!("failed to resolve {}", dir.display()))?;
    let known_pd = known_program_data_dir();
    let env_pd = env_program_data_dir();
    let under_known_pd = known_pd
        .as_deref()
        .is_some_and(|root| path_is_strictly_within_windows_root(&absolute, root));
    let guards = lock_existing_directories(&absolute)?;
    for (path, handle) in guards.paths.iter().zip(&guards.handles) {
        if is_protected_windows_machine_dir_for_roots(path, known_pd.as_deref(), env_pd.as_deref())
        {
            verify_handle_strict_admin_only(handle, path, true)?;
        } else if under_known_pd {
            verify_os_ancestor_handle(handle, path)?;
        }
    }
    Ok(guards)
}

fn verify_or_harden_existing_protected_file(path: &Path, allow_upgrade: bool) -> Result<()> {
    let handle = match open_no_reparse_handle(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        false,
    ) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    if verify_handle_strict_admin_only(&handle, path, false).is_ok() {
        return Ok(());
    }
    if !allow_upgrade {
        return verify_handle_strict_admin_only(&handle, path, false);
    }
    verify_handle_upgradable_admin_object(&handle, path, false)?;
    let write_handle = open_no_reparse_handle(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        false,
    )
    .with_context(|| format!("failed to open {} for ACL hardening", path.display()))?;
    apply_protected_admin_dacl(&write_handle, path, false)?;
    verify_handle_strict_admin_only(&write_handle, path, false)
}

/// Prepares a Windows service config path before service installation or service
/// startup. Machine-wide `ProgramData` paths get strict Administrators/SYSTEM
/// directory + file creation/hardening and reject any pre-existing untrusted
/// directory or file. Non-`ProgramData` paths (such as per-user GUI configs) still
/// reject reparse points and hard links.
pub fn ensure_windows_service_config_path_safe(config_path: &Path) -> Result<()> {
    let absolute = std::path::absolute(config_path)
        .with_context(|| format!("failed to resolve {}", config_path.display()))?;
    let parent = absolute.parent().ok_or_else(|| {
        anyhow!(
            "config path has no parent directory: {}",
            absolute.display()
        )
    })?;
    if is_protected_windows_machine_dir(parent) {
        let _guards = ensure_protected_machine_dir(parent)?;
        verify_or_harden_existing_protected_file(&absolute, true)?;
        return Ok(());
    }

    // For non-ProgramData paths (e.g. GUI per-user `%APPDATA%\Nostr VPN`), reject
    // reparse points across existing ancestors and ensure the leaf (if present) is
    // a regular single-link non-reparse file.
    if parent.exists() {
        let _guards = lock_existing_directories(parent)?;
    }
    match open_no_reparse_handle(
        &absolute,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        false,
    ) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("failed to validate {}", absolute.display()))
        }
    }
}

/// Strictly re-verifies a Windows service config path during live config reload.
pub fn verify_windows_service_config_for_reload(config_path: &Path) -> Result<()> {
    let absolute = std::path::absolute(config_path)
        .with_context(|| format!("failed to resolve {}", config_path.display()))?;
    let parent = absolute.parent().ok_or_else(|| {
        anyhow!(
            "config path has no parent directory: {}",
            absolute.display()
        )
    })?;
    if is_protected_windows_machine_dir(parent) {
        let _guards = verify_protected_machine_dir_strict(parent)?;
        verify_or_harden_existing_protected_file(&absolute, false)?;
        return Ok(());
    }
    let _guards = lock_existing_directories(parent)?;
    let _file = open_no_reparse_handle(
        &absolute,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        false,
    )
    .with_context(|| format!("failed to validate {}", absolute.display()))?;
    Ok(())
}

fn io_error_from_anyhow(error: anyhow::Error, fallback_kind: io::ErrorKind) -> io::Error {
    if error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|io_err| io_err.kind() == io::ErrorKind::NotFound)
    {
        return io::Error::new(io::ErrorKind::NotFound, error);
    }
    io::Error::new(fallback_kind, error)
}

pub fn read_verified_file_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let absolute = std::path::absolute(path)?;
    let parent = absolute.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", absolute.display()),
        )
    })?;
    let protected = is_protected_windows_machine_dir(parent);
    let _guards = if protected {
        verify_protected_machine_dir_strict(parent)
            .map_err(|error| io_error_from_anyhow(error, io::ErrorKind::PermissionDenied))?
    } else {
        lock_existing_directories(parent)
            .map_err(|error| io_error_from_anyhow(error, io::ErrorKind::InvalidInput))?
    };
    let mut file = open_no_reparse_handle(
        &absolute,
        FILE_READ_DATA | READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        false,
    )?;
    if protected {
        verify_handle_strict_admin_only(&file, &absolute, false)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Reads an optional file (such as `daemon.control`) with a single fast-path
/// syscall when the file does not exist, and full ancestor/ACL verification
/// when it does exist.
pub fn read_optional_verified_file_to_string(path: &Path) -> io::Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_verified_file_to_string(path).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn read_verified_file_to_string(path: &Path) -> io::Result<String> {
    let bytes = read_verified_file_bytes(path)?;
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn prepare_private_write_target(path: &Path) -> io::Result<(AncestorGuards, bool)> {
    let absolute = std::path::absolute(path)?;
    let parent = absolute.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", absolute.display()),
        )
    })?;
    let protected = is_protected_windows_machine_dir(parent);
    let guards = if protected {
        ensure_protected_machine_dir(parent)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?
    } else {
        lock_existing_directories(parent)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
    };
    match open_no_reparse_handle(
        &absolute,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        false,
    ) {
        Ok(existing) => {
            if protected {
                verify_handle_strict_admin_only(&existing, &absolute, false)
                    .or_else(|_| verify_handle_upgradable_admin_object(&existing, &absolute, false))
                    .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok((guards, protected))
}

pub fn finalize_protected_temp_file(file: &File, path: &Path) -> io::Result<()> {
    verify_handle_regular_single_link(file, path)?;
    if verify_handle_strict_admin_only(file, path, false).is_ok() {
        return Ok(());
    }
    apply_protected_admin_owner_and_dacl(file, path, false)
        .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
    verify_handle_strict_admin_only(file, path, false)
        .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))
}

pub fn harden_windows_cleanup_file(path: &Path) -> Result<()> {
    let absolute = std::path::absolute(path)
        .with_context(|| format!("failed to resolve {}", path.display()))?;
    let parent = absolute.parent().ok_or_else(|| {
        anyhow!(
            "cleanup file has no parent directory: {}",
            absolute.display()
        )
    })?;
    let protected = is_protected_windows_machine_dir(parent);
    let _guards = if protected {
        ensure_protected_machine_dir(parent)?
    } else {
        lock_existing_directories(parent)?
    };
    let handle = open_no_reparse_handle(
        &absolute,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        false,
    )
    .with_context(|| format!("failed to validate cleanup file {}", absolute.display()))?;
    if protected || is_local_system_process().unwrap_or(false) {
        if verify_handle_strict_admin_only(&handle, &absolute, true).is_ok() {
            return Ok(());
        }
        verify_handle_upgradable_admin_object(&handle, &absolute, false)?;
        let write_handle = open_no_reparse_handle(
            &absolute,
            READ_CONTROL | FILE_READ_ATTRIBUTES | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            false,
        )
        .with_context(|| {
            format!(
                "failed to open cleanup file {} for ACL hardening",
                absolute.display()
            )
        })?;
        apply_protected_admin_dacl(&write_handle, &absolute, false)?;
        verify_handle_strict_admin_only(&write_handle, &absolute, true)?;
    }
    Ok(())
}

pub fn open_exclusive_windows_instance_lock(lock_path: &Path) -> Result<File> {
    let absolute = std::path::absolute(lock_path)
        .with_context(|| format!("failed to resolve {}", lock_path.display()))?;
    let parent = absolute.parent().ok_or_else(|| {
        anyhow!(
            "instance lock has no parent directory: {}",
            absolute.display()
        )
    })?;
    let protected = is_protected_windows_machine_dir(parent);
    let _guards = if protected {
        ensure_protected_machine_dir(parent)?
    } else {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        lock_existing_directories(parent)?
    };
    let mut options = open_options_no_reparse();
    options.create(true).read(true).write(true).share_mode(0);
    if protected {
        options.access_mode(0xC000_0000 | READ_CONTROL | WRITE_DAC | WRITE_OWNER);
    }
    let file = options.open(&absolute).map_err(|error| {
        anyhow!(
            "daemon already running or instance lock {} is unavailable: {}",
            absolute.display(),
            error
        )
    })?;
    verify_handle_regular_single_link(&file, &absolute)
        .with_context(|| format!("failed to validate lock file {}", absolute.display()))?;
    if protected {
        if verify_handle_strict_admin_only(&file, &absolute, false).is_err() {
            verify_handle_upgradable_admin_object(&file, &absolute, false)?;
            apply_protected_admin_owner_and_dacl(&file, &absolute, false)?;
            verify_handle_strict_admin_only(&file, &absolute, false)?;
        }
    }
    Ok(file)
}
