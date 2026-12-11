//! The elevated history folder, `<ProgramData>\Decruft\history`. Standard users can create
//! folders in ProgramData, so the folder is trusted only after checking who owns it and who may
//! change it.

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use decruft_core::machine;
use decruft_helper::security::{self, ADMINISTRATORS, ALLOWED, Ace, Acl, SYSTEM};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    CONTAINER_INHERIT_ACE, OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ALL_ACCESS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW, READ_CONTROL,
};
use windows::core::{HSTRING, Owned};

/// Owned by Administrators; full control for SYSTEM and Administrators only; nothing inherited
/// from ProgramData, where standard users may create and change their own folders.
pub const SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The verified folder. Both it and `Decruft` above it stay open, not shared for deletion, so
/// neither can be renamed or replaced while this is held.
pub struct MachineHistory {
    path: PathBuf,
    _held: [File; 2],
}

impl MachineHistory {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Creates `Decruft` and `Decruft\history` in ProgramData with [`SDDL`] where missing, then
/// refuses to use them unless each is exactly that: a real folder at its path, owned by
/// Administrators, with only those two entries and no inheritance. ProgramData is read from
/// HKLM, not from the environment or a known folder, which the user can redirect.
pub fn open() -> io::Result<MachineHistory> {
    let program_data = machine::variable("ProgramData")
        .ok_or_else(|| io::Error::other("ProgramData is not set in HKLM"))?;
    open_in(Path::new(program_data))
}

fn open_in(base: &Path) -> io::Result<MachineHistory> {
    let app = base.join("Decruft");
    let held_app = secure_dir(&app)?;
    let path = app.join("history");
    let held_history = secure_dir(&path)?;
    Ok(MachineHistory {
        path,
        _held: [held_app, held_history],
    })
}

/// Opens a folder so that it cannot be renamed, moved or deleted while the handle is open: a
/// handle takes part in share-mode checks only with data access such as listing.
fn hold(path: &Path) -> io::Result<File> {
    security::open(
        path,
        (FILE_LIST_DIRECTORY | READ_CONTROL | FILE_READ_ATTRIBUTES).0,
        (FILE_SHARE_READ | FILE_SHARE_WRITE).0,
    )
}

fn secure_dir(path: &Path) -> io::Result<File> {
    create(path)?;
    let dir = hold(path)?;
    let refuse = |why: String| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} {why}; an administrator must delete it so Decruft can create it securely",
                path.display()
            ),
        )
    };
    if !security::is_real(&dir, true)? || !same_path(&final_path(&dir)?, path) {
        return Err(refuse("is not a real folder at that path".into()));
    }
    let acl = Acl::read(&dir)?;
    if !is_exact(&acl) {
        return Err(refuse(format!(
            "is not secured for Decruft, which needs a folder only administrators and the \
             system may be able to change: {}",
            flaw(&acl)
        )));
    }
    Ok(dir)
}

/// What makes `acl` differ from [`SDDL`], naming who else may change the folder.
fn flaw(acl: &Acl) -> String {
    if acl.owner != ADMINISTRATORS {
        return format!(
            "it can be changed by its owner {}",
            security::describe(&acl.owner)
        );
    }
    let Some(aces) = &acl.aces else {
        return "it has no access list, so anyone can change it".into();
    };
    let trusted = [SYSTEM, ADMINISTRATORS];
    let other = |ace: &&Ace| ace.kind == ALLOWED && !trusted.contains(&ace.sid.as_str());
    if let Some(ace) = aces.iter().find(other) {
        return format!("it grants access to {}", security::describe(&ace.sid));
    }
    if !acl.protected {
        return "it inherits access from the folder above it".into();
    }
    "its access entries are not the ones Decruft sets".into()
}

fn create(path: &Path) -> io::Result<()> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(SDDL),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }?;
    let _free = unsafe { Owned::new(HLOCAL(descriptor.0)) };
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    match unsafe { CreateDirectoryW(&HSTRING::from(path), Some(&attributes)) } {
        Err(error) if error.code() != ERROR_ALREADY_EXISTS.to_hresult() => Err(error.into()),
        _ => Ok(()),
    }
}

fn final_path(file: &File) -> io::Result<String> {
    let mut buffer = vec![0u16; 32 * 1024];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            HANDLE(file.as_raw_handle()),
            &mut buffer,
            GETFINALPATHNAMEBYHANDLE_FLAGS(0),
        )
    } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&buffer[..len]))
}

fn same_path(final_path: &str, path: &Path) -> bool {
    let plain = |path: &str| path.strip_prefix(r"\\?\").unwrap_or(path).to_lowercase();
    plain(final_path) == plain(&path.to_string_lossy())
}

/// Exactly what [`SDDL`] describes, in either order of the two entries.
fn is_exact(acl: &Acl) -> bool {
    let inherit = (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE).0 as u8;
    let Some(aces) = &acl.aces else {
        return false;
    };
    let mut sids: Vec<&str> = (aces.iter())
        .filter(|ace| ace.kind == ALLOWED && ace.flags == inherit && ace.mask == FILE_ALL_ACCESS.0)
        .map(|ace| ace.sid.as_str())
        .collect();
    sids.sort_unstable();
    acl.owner == ADMINISTRATORS
        && acl.protected
        && aces.len() == 2
        && sids == [SYSTEM, ADMINISTRATORS]
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;

    use decruft_core::remediate::is_elevated;
    use decruft_helper::client::current_user_sid;
    use decruft_helper::security::DENIED;
    use windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("decruft-helper-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            TempDir(fs::canonicalize(path).unwrap())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const INHERIT: u8 = 3;

    fn ace(sid: &str) -> Ace {
        Ace {
            kind: ALLOWED,
            flags: INHERIT,
            mask: FILE_ALL_ACCESS.0,
            sid: sid.into(),
        }
    }

    fn exact() -> Acl {
        Acl {
            owner: ADMINISTRATORS.into(),
            protected: true,
            aces: Some(vec![ace(SYSTEM), ace(ADMINISTRATORS)]),
        }
    }

    #[test]
    fn only_the_exact_owner_and_entries_are_accepted() {
        assert!(is_exact(&exact()));
        let mut reversed = exact();
        reversed.aces.as_mut().unwrap().reverse();
        assert!(is_exact(&reversed));
        const USERS: &str = "S-1-5-32-545";
        const INHERITED: u8 = 0x10;
        const READ_AND_EXECUTE: u32 = 0x1200a9;
        let me = current_user_sid().unwrap();
        let changes: [fn(&mut Acl, &str); 11] = [
            |acl, me| acl.owner = me.into(),
            |acl, _| acl.owner = SYSTEM.into(),
            |acl, _| acl.protected = false,
            |acl, _| acl.aces = None,
            |acl, _| acl.aces.as_mut().unwrap().push(ace(USERS)),
            |acl, _| acl.aces.as_mut().unwrap()[1] = ace(USERS),
            |acl, _| acl.aces.as_mut().unwrap()[1] = ace(SYSTEM),
            |acl, _| drop(acl.aces.as_mut().unwrap().pop()),
            |acl, _| acl.aces.as_mut().unwrap()[0].flags |= INHERITED,
            |acl, _| acl.aces.as_mut().unwrap()[0].mask = READ_AND_EXECUTE,
            |acl, _| acl.aces.as_mut().unwrap()[0].kind = DENIED,
        ];
        for change in changes {
            let mut acl = exact();
            change(&mut acl, &me);
            assert!(!is_exact(&acl), "{acl:?}");
        }
    }

    fn create_with(path: &Path, sddl: &str) {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
            .unwrap();
            let _free = Owned::new(HLOCAL(descriptor.0));
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: false.into(),
            };
            CreateDirectoryW(&HSTRING::from(path), Some(&attributes)).unwrap();
        }
    }

    #[test]
    fn owner_and_entries_are_read_through_the_handle() {
        let fx = TempDir::new("acl");
        let me = current_user_sid().unwrap();
        // A standard user cannot make Administrators the owner, and needs an entry to open it.
        // The owner is named: an elevated token may default it to Administrators.
        let dir = fx.0.join("nearly");
        create_with(
            &dir,
            &format!("O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;{me})"),
        );
        let file = fs::OpenOptions::new()
            .access_mode(READ_CONTROL.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&dir)
            .unwrap();
        let acl = Acl::read(&file).unwrap();
        let mut expected = Acl {
            owner: me.clone(),
            ..exact()
        };
        expected.aces.as_mut().unwrap().push(Ace {
            flags: 0,
            ..ace(&me)
        });
        assert_eq!(acl, expected);
        assert!(!is_exact(&acl));
    }

    #[test]
    fn held_folders_cannot_be_renamed() {
        let fx = TempDir::new("held");
        let app = fx.0.join("Decruft");
        let history = app.join("history");
        fs::create_dir_all(&history).unwrap();
        let held = (hold(&app).unwrap(), hold(&history).unwrap());
        assert!(fs::rename(&history, app.join("moved")).is_err());
        assert!(fs::rename(&app, fx.0.join("moved")).is_err());
        drop(held);
        fs::rename(&history, app.join("moved")).unwrap();
    }

    #[test]
    fn folders_a_user_created_beforehand_are_refused() {
        let fx = TempDir::new("squatted");
        let app = fx.0.join("Decruft");
        fs::create_dir(&app).unwrap();
        let error = open_in(&fx.0).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        // The user owns it, or, created elevated, has inherited full control of it.
        let me = security::describe(&current_user_sid().unwrap());
        let message = error.to_string();
        assert!(
            message.contains("not secured") && message.contains(&me),
            "{message}"
        );
        assert!(!app.join("history").exists());
    }

    #[test]
    fn a_link_in_place_of_the_folder_is_refused() {
        use std::os::windows::process::CommandExt;
        let fx = TempDir::new("linked");
        let target = fx.0.join("elsewhere");
        fs::create_dir(&target).unwrap();
        let status = std::process::Command::new("cmd")
            .raw_arg(format!(
                r#"/C mklink /J "{}" "{}" >NUL"#,
                fx.0.join("Decruft").display(),
                target.display()
            ))
            .status()
            .unwrap();
        assert!(status.success());
        let error = open_in(&fx.0).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert!(error.to_string().contains("not a real folder"), "{error}");
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    }

    #[test]
    fn a_standard_user_cannot_create_the_folder() {
        if is_elevated().unwrap() {
            eprintln!("skipped: an elevated process may make Administrators the owner");
            return;
        }
        let fx = TempDir::new("unelevated");
        let error = open_in(&fx.0).err().unwrap();
        // ERROR_INVALID_OWNER: Administrators cannot be the owner without elevation.
        assert_eq!(error.raw_os_error(), Some(1307), "{error}");
        assert!(!fx.0.join("Decruft").exists());
    }
}
