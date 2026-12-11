//! Where the elevated helper may run from. Whoever can change the helper's file, or a folder on
//! its path, can replace it or plant a DLL beside it and have that run elevated on the user's
//! next approval.

use std::io;
use std::path::Path;

use windows::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};

use crate::security::{
    self, ADMINISTRATORS, ALLOWED, Acl, DENIED, INHERIT_ONLY, SYSTEM, TRUSTED_INSTALLER,
};

const TRUSTED: [&str; 3] = [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER];

const WRITE_DATA: u32 = 0x2;
const APPEND_DATA: u32 = 0x4;
const WRITE_EA: u32 = 0x10;
const DELETE_CHILD: u32 = 0x40;
const WRITE_ATTRIBUTES: u32 = 0x100;
const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CHANGE: u32 = DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE;
/// On a folder `WRITE_DATA` adds files and `DELETE_CHILD` removes or renames any entry. Adding
/// subfolders (`APPEND_DATA`) is allowed: it changes nothing that exists, and Windows grants it
/// to every authenticated user on the root of the system drive.
const CHANGES_FOLDER: u32 = CHANGE | WRITE_DATA | DELETE_CHILD;
const CHANGES_FILE: u32 = CHANGE | WRITE_DATA | APPEND_DATA | WRITE_EA | WRITE_ATTRIBUTES;

/// Fails unless the file `path` and every folder above it, up to the root, are owned by SYSTEM,
/// Administrators or TrustedInstaller, can be changed by no one else, and none is a link.
pub fn check(path: &Path) -> io::Result<()> {
    let share = (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0;
    for (depth, item) in path.ancestors().enumerate() {
        let dir = depth > 0;
        let refuse = |why: String| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} {why}, so Decruft will not run its elevated helper from {}; install \
                     Decruft in a folder only administrators can change, such as Program Files",
                    item.display(),
                    path.display()
                ),
            )
        };
        let file = security::open(item, (READ_CONTROL | FILE_READ_ATTRIBUTES).0, share)
            .map_err(|e| refuse(format!("cannot be checked ({e})")))?;
        if !security::is_real(&file, dir)? {
            let what = if dir { "folder" } else { "file" };
            return Err(refuse(format!("is a link or not a {what}")));
        }
        judge(&Acl::read(&file)?, dir).map_err(refuse)?;
    }
    Ok(())
}

const REQUIRED: &str = "only administrators and the system may be able to change it";

/// Why `acl` lets someone other than SYSTEM, Administrators or TrustedInstaller change the
/// object. Deny entries are ignored: they can only take rights away.
fn judge(acl: &Acl, dir: bool) -> Result<(), String> {
    if !TRUSTED.contains(&acl.owner.as_str()) {
        let owner = security::describe(&acl.owner);
        return Err(format!(
            "can be changed by its owner {owner}, but {REQUIRED}"
        ));
    }
    let Some(aces) = &acl.aces else {
        return Err(format!(
            "has no access list, so anyone can change it, but {REQUIRED}"
        ));
    };
    let changes = if dir { CHANGES_FOLDER } else { CHANGES_FILE };
    for ace in aces.iter().filter(|ace| ace.flags & INHERIT_ONLY == 0) {
        match ace.kind {
            DENIED => {}
            ALLOWED if TRUSTED.contains(&ace.sid.as_str()) || ace.mask & changes == 0 => {}
            ALLOWED => {
                let who = security::describe(&ace.sid);
                return Err(format!("can be changed by {who}, but {REQUIRED}"));
            }
            kind => {
                return Err(format!(
                    "has an access entry of a type Decruft does not check ({kind}), so it cannot \
                     confirm that only administrators and the system can change it"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::client::current_user_sid;
    use crate::security::Ace;

    const USERS: &str = "S-1-5-32-545";
    const AUTHENTICATED_USERS: &str = "S-1-5-11";
    const CREATOR_OWNER: &str = "S-1-3-0";
    const READ_AND_EXECUTE: u32 = 0x1200a9;
    const FULL_CONTROL: u32 = 0x1f01ff;

    fn ace(kind: u8, flags: u8, mask: u32, sid: &str) -> Ace {
        Ace {
            kind,
            flags,
            mask,
            sid: sid.into(),
        }
    }

    /// As `C:\` is on a default installation.
    fn system_drive_root() -> Acl {
        Acl {
            owner: TRUSTED_INSTALLER.into(),
            protected: true,
            aces: Some(vec![
                ace(ALLOWED, 0, APPEND_DATA, AUTHENTICATED_USERS),
                ace(
                    ALLOWED,
                    0xb,
                    0x1301_0000 | GENERIC_WRITE,
                    AUTHENTICATED_USERS,
                ),
                ace(ALLOWED, 0x3, FULL_CONTROL, SYSTEM),
                ace(ALLOWED, 0x3, FULL_CONTROL, ADMINISTRATORS),
                ace(ALLOWED, 0x3, READ_AND_EXECUTE, USERS),
                ace(ALLOWED, 0xb, GENERIC_ALL, CREATOR_OWNER),
            ]),
        }
    }

    #[test]
    fn only_trusted_owners_and_writers_pass() {
        assert_eq!(judge(&system_drive_root(), true), Ok(()));
        let file = Acl {
            aces: Some(vec![
                ace(ALLOWED, 0x10, FULL_CONTROL, TRUSTED_INSTALLER),
                ace(ALLOWED, 0x10, READ_AND_EXECUTE, USERS),
                ace(DENIED, 0, FULL_CONTROL, USERS),
            ]),
            ..system_drive_root()
        };
        assert_eq!(judge(&file, false), Ok(()));
        for owner in [SYSTEM, ADMINISTRATORS] {
            let acl = Acl {
                owner: owner.into(),
                ..file.clone()
            };
            assert_eq!(judge(&acl, false), Ok(()));
        }

        let with = |ace: Ace| {
            let mut acl = file.clone();
            acl.aces.as_mut().unwrap().push(ace);
            acl
        };
        // Folders may let others add subfolders; files may not be appended to.
        assert_eq!(
            judge(&with(ace(ALLOWED, 0, APPEND_DATA, USERS)), true),
            Ok(())
        );
        let mut refused = vec![
            (
                Acl {
                    owner: current_user_sid().unwrap(),
                    ..file.clone()
                },
                false,
            ),
            (
                Acl {
                    aces: None,
                    ..file.clone()
                },
                true,
            ),
            (with(ace(ALLOWED, 0, APPEND_DATA, USERS)), false),
            (with(ace(ALLOWED, 0, WRITE_ATTRIBUTES, USERS)), false),
            (with(ace(5, 0, READ_AND_EXECUTE, USERS)), true),
            (with(ace(ALLOWED, 0x10, FULL_CONTROL, CREATOR_OWNER)), true),
        ];
        for right in [
            WRITE_DATA,
            DELETE_CHILD,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            GENERIC_ALL,
            GENERIC_WRITE,
        ] {
            refused.push((with(ace(ALLOWED, 0, right | READ_AND_EXECUTE, USERS)), true));
            // Deleting children means nothing on a file; the folder above is checked for it.
            if right != DELETE_CHILD {
                refused.push((with(ace(ALLOWED, 0x3, right, AUTHENTICATED_USERS)), false));
            }
        }
        for (acl, dir) in refused {
            assert!(judge(&acl, dir).is_err(), "{acl:?} dir={dir}");
        }
    }

    /// Reads the security of real system files; changes nothing.
    #[test]
    fn the_windows_system_folder_passes() {
        let system = std::env::var("SystemRoot").unwrap();
        check(&PathBuf::from(system).join(r"System32\cmd.exe")).unwrap();
    }

    #[test]
    fn a_folder_the_user_owns_is_refused() {
        let dir = std::env::temp_dir().join(format!("decruft-install-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("decruft-helper.exe");
        fs::write(&exe, b"").unwrap();
        let error = check(&exe).unwrap_err();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        // Elevated, the file may be owned by Administrators but still let the user change it.
        let me = security::describe(&current_user_sid().unwrap());
        let message = error.to_string();
        assert!(
            message.contains(&me) && message.contains(REQUIRED),
            "{message}"
        );
    }

    #[test]
    fn links_are_never_taken_for_folders() {
        use std::os::windows::process::CommandExt;
        let dir = std::env::temp_dir().join(format!("decruft-install-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("real")).unwrap();
        let link = dir.join("link");
        let status = std::process::Command::new("cmd")
            .raw_arg(format!(
                r#"/C mklink /J "{}" "{}" >NUL"#,
                link.display(),
                dir.join("real").display()
            ))
            .status()
            .unwrap();
        assert!(status.success());
        let share = (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0;
        let opened = |path: &Path| {
            security::open(path, (READ_CONTROL | FILE_READ_ATTRIBUTES).0, share).unwrap()
        };
        let real = security::is_real(&opened(&dir.join("real")), true).unwrap();
        let linked = security::is_real(&opened(&link), true).unwrap();
        fs::remove_dir(&link).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(real && !linked);
    }
}
