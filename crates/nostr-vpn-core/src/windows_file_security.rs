//! Windows machine-directory and service-file security checks.
//!
//! `C:\ProgramData` allows any local user to create subdirectories and own
//! everything inside them. Service configuration and runtime files placed under
//! `ProgramData` must therefore be created with an explicit Administrators +
//! SYSTEM protected DACL, reject reparse points and hard links, refuse adoption
//! of non-administrator directories or files, and re-verify integrity on load
//! and reload.

use std::path::Path;

const WINDOWS_MACHINE_CONFIG_DIR_NAME: &str = "Nostr VPN";
const WINDOWS_INSTANCE_LOCK_DIR_NAME: &str = "nVPN";

pub fn normalize_windows_comparable_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(ToOwned::to_owned))
        .unwrap_or_else(|| raw.into_owned());
    let mut normalized = stripped.replace('/', r"\");
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized.to_ascii_lowercase()
}

pub fn path_is_strictly_within_windows_root(path: &Path, root: &Path) -> bool {
    let candidate = normalize_windows_comparable_path(path);
    let root = normalize_windows_comparable_path(root);
    if root.is_empty() || candidate.len() <= root.len() || !candidate.starts_with(&root) {
        return false;
    }
    if root.ends_with('\\') {
        true
    } else {
        candidate.as_bytes().get(root.len()) == Some(&b'\\')
    }
}

pub fn path_is_at_or_within_windows_root(path: &Path, root: &Path) -> bool {
    let candidate = normalize_windows_comparable_path(path);
    let root = normalize_windows_comparable_path(root);
    if root.is_empty() {
        return false;
    }
    candidate == root || path_is_strictly_within_windows_root(path, Path::new(&root))
}

pub fn is_protected_windows_machine_dir_for_roots(
    dir: &Path,
    known_program_data: Option<&Path>,
    env_program_data: Option<&Path>,
) -> bool {
    if known_program_data.is_some_and(|root| path_is_strictly_within_windows_root(dir, root)) {
        return true;
    }
    if let Some(env_root) = env_program_data {
        let machine_config_dir = env_root.join(WINDOWS_MACHINE_CONFIG_DIR_NAME);
        let instance_lock_dir = env_root.join(WINDOWS_INSTANCE_LOCK_DIR_NAME);
        if path_is_at_or_within_windows_root(dir, &machine_config_dir)
            || path_is_at_or_within_windows_root(dir, &instance_lock_dir)
        {
            return true;
        }
    }
    false
}

#[cfg(target_os = "windows")]
pub use platform::*;

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use anyhow::{Context, Result, anyhow, bail, ensure};
    use std::ffi::{OsString, c_void};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read as _};
    use std::mem::size_of_val;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Component, PathBuf, Prefix};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_INVALID_OWNER, HANDLE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, IsWellKnownSid,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, DELETE, FILE_APPEND_DATA,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
        GetFileInformationByHandle, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

    const SID_SYSTEM: &str = "S-1-5-18";
    const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
    const SID_TRUSTED_INSTALLER: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const SID_CREATOR_OWNER: &str = "S-1-3-0";

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE_FLAG: u8 = 0x08;
    const INHERITED_ACE_FLAG: u8 = 0x10;

    const GENERIC_ALL_MASK: u32 = 0x1000_0000;
    const GENERIC_WRITE_MASK: u32 = 0x4000_0000;

    // Rights that let another account modify, replace, delete, or re-ACL an object.
    const WRITE_OR_MUTATE_RIGHTS: u32 = DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | FILE_WRITE_EA
        | GENERIC_ALL_MASK
        | GENERIC_WRITE_MASK;

    // On OS-shared roots like `C:\` and `C:\ProgramData`, `Users` legitimately holds
    // Create Folders / Create Files / Write EA & Attributes (0x116), but must never
    // hold delete, delete-child, ACL-write, owner-write, or generic-all rights.
    const OS_ANCESTOR_MUTATE_RIGHTS: u32 =
        DELETE | WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD | GENERIC_ALL_MASK;

    const MAX_LEGACY_AUDIT_DEPTH: usize = 8;

    struct LocalAlloc(*mut c_void);

    impl Drop for LocalAlloc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    pub struct AncestorGuards {
        paths: Vec<PathBuf>,
        handles: Vec<File>,
    }

    impl AncestorGuards {
        pub fn last_handle(&self) -> Option<&File> {
            self.handles.last()
        }
    }

    fn checked_win32(ok: i32) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn is_admin_or_system_sid(sid: &str) -> bool {
        matches!(sid, SID_SYSTEM | SID_ADMINISTRATORS)
    }

    fn is_os_trusted_sid(sid: &str) -> bool {
        is_admin_or_system_sid(sid) || sid == SID_TRUSTED_INSTALLER
    }

    fn raw_handle(file: &File) -> HANDLE {
        file.as_raw_handle()
    }

    fn known_program_data_dir() -> Option<PathBuf> {
        let mut pointer = null_mut();
        unsafe {
            let result = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, null_mut(), &mut pointer);
            if result < 0 || pointer.is_null() {
                return None;
            }
            let mut length = 0;
            while *pointer.add(length) != 0 {
                length += 1;
            }
            let path = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(
                pointer, length,
            )));
            CoTaskMemFree(pointer.cast());
            Some(path)
        }
    }

    fn env_program_data_dir() -> Option<PathBuf> {
        std::env::var_os("PROGRAMDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }

    pub fn is_protected_windows_machine_dir(dir: &Path) -> bool {
        let absolute = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
        is_protected_windows_machine_dir_for_roots(
            &absolute,
            known_program_data_dir().as_deref(),
            env_program_data_dir().as_deref(),
        )
    }

    pub fn is_protected_windows_machine_path(path: &Path) -> bool {
        let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        absolute
            .parent()
            .is_some_and(is_protected_windows_machine_dir)
    }

    pub fn open_options_no_reparse() -> OpenOptions {
        let mut options = OpenOptions::new();
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        options
    }

    pub fn is_local_system_process() -> Result<bool> {
        let mut token_raw = null_mut();
        unsafe {
            checked_win32(OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY,
                &mut token_raw,
            ))
            .context("open current process token")?;
        }
        let token = unsafe { OwnedHandle::from_raw_handle(token_raw) };
        let mut storage = [0usize; 128];
        let mut needed = 0;
        unsafe {
            checked_win32(GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                storage.as_mut_ptr().cast(),
                size_of_val(&storage) as u32,
                &mut needed,
            ))
            .context("query current process token user")?;
            let user = &*(storage.as_ptr().cast::<TOKEN_USER>());
            Ok(IsWellKnownSid(user.User.Sid, WinLocalSystemSid) != 0)
        }
    }

    fn desired_owner_sddl() -> Result<&'static str> {
        if is_local_system_process()? {
            Ok("SY")
        } else {
            Ok("BA")
        }
    }

    fn sddl_to_security_descriptor(sddl: &str) -> Result<LocalAlloc> {
        let encoded: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut value = null_mut();
        unsafe {
            checked_win32(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                encoded.as_ptr(),
                1,
                &mut value,
                null_mut(),
            ))
            .with_context(|| format!("parse Windows security descriptor {sddl}"))?;
        }
        Ok(LocalAlloc(value))
    }

    fn sid_to_string(sid: PSID) -> Result<String> {
        let mut value = null_mut();
        unsafe {
            checked_win32(ConvertSidToStringSidW(sid, &mut value)).context("format Windows SID")?;
            let _allocation = LocalAlloc(value.cast());
            let mut length = 0;
            while *value.add(length) != 0 {
                length += 1;
            }
            String::from_utf16(std::slice::from_raw_parts(value, length))
                .context("decode Windows SID string")
        }
    }

    fn query_security(file: &File, path: &Path) -> Result<(LocalAlloc, PSID, *mut ACL)> {
        let mut descriptor = null_mut();
        let mut owner = null_mut();
        let mut acl = null_mut();
        let error = unsafe {
            GetSecurityInfo(
                raw_handle(file),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor,
            )
        };
        ensure!(
            error == 0,
            "failed to inspect Windows permissions on {}: win32 error {error}",
            path.display()
        );
        let descriptor = LocalAlloc(descriptor);
        ensure!(
            !owner.is_null(),
            "Windows owner SID is missing on {}",
            path.display()
        );
        ensure!(
            !acl.is_null(),
            "refusing {} with NULL DACL (grants full access to everyone)",
            path.display()
        );
        Ok((descriptor, owner, acl))
    }

    pub fn verify_handle_regular_single_link(file: &File, path: &Path) -> io::Result<fs::Metadata> {
        let metadata = file.metadata()?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing reparse point {}", path.display()),
            ));
        }
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("expected a regular file at {}", path.display()),
            ));
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe {
            checked_win32(GetFileInformationByHandle(raw_handle(file), &mut info))?;
        }
        if info.nNumberOfLinks != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing hard-linked file {} (link count {})",
                    path.display(),
                    info.nNumberOfLinks
                ),
            ));
        }
        Ok(metadata)
    }

    fn open_no_reparse_handle(
        path: &Path,
        access: u32,
        share: u32,
        directory: bool,
    ) -> io::Result<File> {
        let file = OpenOptions::new()
            .access_mode(access)
            .share_mode(share)
            .custom_flags(
                FILE_FLAG_OPEN_REPARSE_POINT
                    | if directory {
                        FILE_FLAG_BACKUP_SEMANTICS
                    } else {
                        0
                    },
            )
            .open(path)?;
        let metadata = file.metadata()?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing reparse point {}", path.display()),
            ));
        }
        if directory {
            if !metadata.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("expected directory at {}", path.display()),
                ));
            }
        } else {
            verify_handle_regular_single_link(&file, path)?;
        }
        Ok(file)
    }

    fn verify_os_ancestor_handle(file: &File, path: &Path) -> Result<()> {
        let (_descriptor, owner_sid, acl) = query_security(file, path)?;
        let owner = sid_to_string(owner_sid)?;
        ensure!(
            is_os_trusted_sid(&owner),
            "refusing Windows ancestor directory {} with untrusted owner {owner}",
            path.display()
        );
        let mut info = ACL_SIZE_INFORMATION::default();
        unsafe {
            checked_win32(GetAclInformation(
                acl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of_val(&info) as u32,
                AclSizeInformation,
            ))
            .with_context(|| format!("read DACL size on {}", path.display()))?;
            for index in 0..info.AceCount {
                let mut pointer = null_mut();
                checked_win32(GetAce(acl, index, &mut pointer))
                    .with_context(|| format!("read ACE {index} on {}", path.display()))?;
                let header = &*pointer.cast::<ACE_HEADER>();
                if header.AceFlags & INHERIT_ONLY_ACE_FLAG != 0
                    || header.AceType == ACCESS_DENIED_ACE_TYPE
                {
                    continue;
                }
                ensure!(
                    header.AceType == ACCESS_ALLOWED_ACE_TYPE,
                    "refusing Windows ancestor {} with unsupported ACE type {}",
                    path.display(),
                    header.AceType
                );
                let ace = &*pointer.cast::<ACCESS_ALLOWED_ACE>();
                let sid = sid_to_string((&ace.SidStart as *const u32).cast_mut().cast())?;
                ensure!(
                    is_os_trusted_sid(&sid) || (ace.Mask & OS_ANCESTOR_MUTATE_RIGHTS) == 0,
                    "refusing Windows ancestor {} granting destructive permissions ({:#x}) to {sid}",
                    path.display(),
                    ace.Mask
                );
            }
        }
        Ok(())
    }

    fn verify_handle_strict_admin_only(
        file: &File,
        path: &Path,
        require_dacl_protected: bool,
    ) -> Result<()> {
        let (descriptor, owner_sid, acl) = query_security(file, path)?;
        let owner = sid_to_string(owner_sid)?;
        ensure!(
            is_admin_or_system_sid(&owner),
            "refusing untrusted Windows service path {}: owner {owner} is not Administrators or SYSTEM",
            path.display()
        );
        let mut info = ACL_SIZE_INFORMATION::default();
        unsafe {
            if require_dacl_protected {
                let mut control = 0;
                let mut revision = 0;
                checked_win32(GetSecurityDescriptorControl(
                    descriptor.0,
                    &mut control,
                    &mut revision,
                ))
                .with_context(|| {
                    format!("read security descriptor control on {}", path.display())
                })?;
                ensure!(
                    control & SE_DACL_PROTECTED != 0,
                    "Windows service path {} still inherits parent permissions",
                    path.display()
                );
            }
            checked_win32(GetAclInformation(
                acl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of_val(&info) as u32,
                AclSizeInformation,
            ))
            .with_context(|| format!("read DACL size on {}", path.display()))?;
            let mut saw_admin_or_system_ace = false;
            for index in 0..info.AceCount {
                let mut pointer = null_mut();
                checked_win32(GetAce(acl, index, &mut pointer))
                    .with_context(|| format!("read ACE {index} on {}", path.display()))?;
                let header = &*pointer.cast::<ACE_HEADER>();
                ensure!(
                    header.AceType == ACCESS_ALLOWED_ACE_TYPE,
                    "Windows service path {} has unsupported ACE type {}",
                    path.display(),
                    header.AceType
                );
                let ace = &*pointer.cast::<ACCESS_ALLOWED_ACE>();
                let sid = sid_to_string((&ace.SidStart as *const u32).cast_mut().cast())?;
                ensure!(
                    is_admin_or_system_sid(&sid),
                    "Windows service path {} grants access ({:#x}) to non-administrator SID {sid}",
                    path.display(),
                    ace.Mask
                );
                saw_admin_or_system_ace = true;
            }
            ensure!(
                saw_admin_or_system_ace,
                "Windows service path {} has an empty DACL",
                path.display()
            );
        }
        Ok(())
    }

    fn verify_handle_upgradable_admin_object(
        file: &File,
        path: &Path,
        is_directory: bool,
    ) -> Result<()> {
        let (_descriptor, owner_sid, acl) = query_security(file, path)?;
        let owner = sid_to_string(owner_sid)?;
        ensure!(
            is_admin_or_system_sid(&owner),
            "refusing untrusted Windows service path {}: owner {owner} is not Administrators or SYSTEM (remove or repair the directory before continuing)",
            path.display()
        );
        let mut info = ACL_SIZE_INFORMATION::default();
        unsafe {
            checked_win32(GetAclInformation(
                acl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of_val(&info) as u32,
                AclSizeInformation,
            ))
            .with_context(|| format!("read DACL size on {}", path.display()))?;
            for index in 0..info.AceCount {
                let mut pointer = null_mut();
                checked_win32(GetAce(acl, index, &mut pointer))
                    .with_context(|| format!("read ACE {index} on {}", path.display()))?;
                let header = &*pointer.cast::<ACE_HEADER>();
                if header.AceType == ACCESS_DENIED_ACE_TYPE {
                    continue;
                }
                ensure!(
                    header.AceType == ACCESS_ALLOWED_ACE_TYPE,
                    "refusing Windows service path {} with unsupported ACE type {}",
                    path.display(),
                    header.AceType
                );
                let ace = &*pointer.cast::<ACCESS_ALLOWED_ACE>();
                let sid = sid_to_string((&ace.SidStart as *const u32).cast_mut().cast())?;
                if is_admin_or_system_sid(&sid) {
                    continue;
                }
                let inherited = header.AceFlags & INHERITED_ACE_FLAG != 0;
                let inherit_only = header.AceFlags & INHERIT_ONLY_ACE_FLAG != 0;
                if is_directory {
                    // A legacy Admin-created subfolder under `C:\ProgramData` only has
                    // inherited ACEs from `C:\ProgramData` (including `CREATOR OWNER`
                    // inherit-only and `Users` read / container-inherit create) and
                    // zero explicit non-admin ACEs or destructive rights.
                    if inherit_only && inherited && sid == SID_CREATOR_OWNER {
                        continue;
                    }
                    ensure!(
                        inherited && (ace.Mask & OS_ANCESTOR_MUTATE_RIGHTS) == 0,
                        "refusing untrusted Windows service directory {}: grants unsafe permissions ({:#x}, inherited={inherited}) to {sid}",
                        path.display(),
                        ace.Mask
                    );
                } else {
                    if inherit_only {
                        continue;
                    }
                    ensure!(
                        (ace.Mask & WRITE_OR_MUTATE_RIGHTS) == 0,
                        "refusing untrusted Windows service file {}: writable or deletable ({:#x}) by {sid}",
                        path.display(),
                        ace.Mask
                    );
                }
            }
        }
        Ok(())
    }

    fn apply_protected_admin_dacl(file: &File, path: &Path, is_directory: bool) -> Result<()> {
        let sddl = if is_directory {
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        } else {
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
        };
        let descriptor = sddl_to_security_descriptor(sddl)?;
        let mut acl = null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        unsafe {
            checked_win32(GetSecurityDescriptorDacl(
                descriptor.0,
                &mut present,
                &mut acl,
                &mut defaulted,
            ))
            .with_context(|| format!("extract protected DACL for {}", path.display()))?;
            ensure!(
                present != 0 && !acl.is_null(),
                "protected DACL is missing for {}",
                path.display()
            );
            let error = SetSecurityInfo(
                raw_handle(file),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl,
                null(),
            );
            ensure!(
                error == 0,
                "failed to restrict Windows permissions on {}: win32 error {error}",
                path.display()
            );
        }
        Ok(())
    }

    fn apply_protected_admin_owner_and_dacl(
        file: &File,
        path: &Path,
        is_directory: bool,
    ) -> Result<()> {
        let owner_sddl = desired_owner_sddl()?;
        let sddl = if is_directory {
            format!("O:{owner_sddl}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
        } else {
            format!("O:{owner_sddl}D:P(A;;FA;;;SY)(A;;FA;;;BA)")
        };
        let descriptor = sddl_to_security_descriptor(&sddl)?;
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        unsafe {
            checked_win32(GetSecurityDescriptorOwner(
                descriptor.0,
                &mut owner,
                &mut defaulted,
            ))
            .with_context(|| format!("extract owner SID for {}", path.display()))?;
            checked_win32(GetSecurityDescriptorDacl(
                descriptor.0,
                &mut present,
                &mut acl,
                &mut defaulted,
            ))
            .with_context(|| format!("extract protected DACL for {}", path.display()))?;
            ensure!(
                !owner.is_null() && present != 0 && !acl.is_null(),
                "protected security descriptor is incomplete for {}",
                path.display()
            );
            let error = SetSecurityInfo(
                raw_handle(file),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                null_mut(),
                acl,
                null(),
            );
            ensure!(
                error == 0,
                "failed to assign Administrators/SYSTEM ownership and permissions on {}: win32 error {error}",
                path.display()
            );
        }
        Ok(())
    }

    include!("windows_file_security/platform_ops.rs");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn windows_path_normalization_strips_verbatim_prefix_and_normalizes_separators() {
        assert_eq!(
            normalize_windows_comparable_path(Path::new(r"\\?\C:\ProgramData\Nostr VPN\")),
            r"c:\programdata\nostr vpn"
        );
        assert_eq!(
            normalize_windows_comparable_path(Path::new("C:/ProgramData/Nostr VPN/config.toml")),
            r"c:\programdata\nostr vpn\config.toml"
        );
    }

    #[test]
    fn protected_machine_dir_matches_program_data_and_env_service_dirs_only() {
        let known = Path::new(r"C:\ProgramData");
        let redirected = Path::new(r"C:\Users\dev\AppData\Local\Temp\nvpn-fixture");

        assert!(is_protected_windows_machine_dir_for_roots(
            Path::new(r"C:\ProgramData\Nostr VPN"),
            Some(known),
            Some(known),
        ));
        assert!(is_protected_windows_machine_dir_for_roots(
            Path::new(r"\\?\C:\ProgramData\nVPN"),
            Some(known),
            Some(known),
        ));
        assert!(!is_protected_windows_machine_dir_for_roots(
            Path::new(r"C:\ProgramData"),
            Some(known),
            Some(known),
        ));
        assert!(!is_protected_windows_machine_dir_for_roots(
            Path::new(r"C:\Users\alice\AppData\Roaming\Nostr VPN"),
            Some(known),
            Some(known),
        ));
        // Redirected `%PROGRAMDATA%` protects `<PROGRAMDATA>\Nostr VPN` and `<PROGRAMDATA>\nVPN`
        // without treating the test fixture root itself as a protected system directory.
        assert!(is_protected_windows_machine_dir_for_roots(
            Path::new(r"C:\Users\dev\AppData\Local\Temp\nvpn-fixture\Nostr VPN"),
            Some(known),
            Some(redirected),
        ));
        assert!(is_protected_windows_machine_dir_for_roots(
            Path::new(r"C:\Users\dev\AppData\Local\Temp\nvpn-fixture\nVPN"),
            Some(known),
            Some(redirected),
        ));
        assert!(!is_protected_windows_machine_dir_for_roots(
            redirected,
            Some(known),
            Some(redirected),
        ));
    }
}
