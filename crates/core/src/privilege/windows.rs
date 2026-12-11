use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::path::Path;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{GetTokenInformation, TOKEN_GROUPS, TOKEN_QUERY, TokenGroups};
use windows::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::Owned;

use super::{Inspect, Inventory};
use crate::Scope;
use crate::leftovers::Host;
use crate::leftovers::windows::{self as leftovers, Com, MACHINE_VIEWS};
use crate::security::{self, ADMINISTRATORS, Acl};

pub(super) fn inventory() -> io::Result<Inventory> {
    let _com = Com::init()?;
    Ok(Inventory {
        services: leftovers::services(),
        tasks: leftovers::tasks()?,
        autoruns: leftovers::run_values(&MACHINE_VIEWS),
        system_path: leftovers::path_variables(Scope::Machine).pop(),
        administrator: administrator(),
    })
}

/// The machine as the scanning process sees it. Remembers what it read: many services share a
/// folder.
#[derive(Default)]
pub(crate) struct System {
    acls: RefCell<HashMap<(String, bool), Option<Acl>>>,
    accounts: RefCell<HashMap<String, Option<String>>>,
}

impl Host for System {
    fn exists(&self, path: &str) -> bool {
        leftovers::System.exists(path)
    }

    fn is_file(&self, path: &str) -> bool {
        leftovers::System.is_file(path)
    }

    fn var(&self, name: &str) -> Option<String> {
        leftovers::System.var(name)
    }

    fn machine_var(&self, name: &str) -> Option<String> {
        leftovers::System.machine_var(name)
    }
}

impl Inspect for System {
    fn acl(&self, path: &str, dir: bool) -> Option<Acl> {
        (self.acls.borrow_mut())
            .entry((path.to_lowercase(), dir))
            .or_insert_with(|| read_acl(path, dir))
            .clone()
    }

    fn account(&self, sid: &str) -> Option<String> {
        (self.accounts.borrow_mut())
            .entry(sid.to_owned())
            .or_insert_with(|| security::account_name(sid))
            .clone()
    }
}

fn read_acl(path: &str, dir: bool) -> Option<Acl> {
    let share = (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0;
    let access = (READ_CONTROL | FILE_READ_ATTRIBUTES).0;
    let file = security::open(Path::new(path), access, share).ok()?;
    security::is_real(&file, dir).ok()?.then_some(())?;
    Acl::read(&file).ok()
}

/// The current user's SID when the user belongs to Administrators, even through a filtered token
/// in which the group only denies.
fn administrator() -> Option<String> {
    unsafe {
        let mut token = Owned::<HANDLE>::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *token).ok()?;
        let mut len = 0;
        let _ = GetTokenInformation(*token, TokenGroups, None, 0, &mut len);
        // u64 elements keep the buffer aligned for the pointers inside TOKEN_GROUPS.
        let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
        GetTokenInformation(
            *token,
            TokenGroups,
            Some(buffer.as_mut_ptr().cast()),
            len,
            &mut len,
        )
        .ok()?;
        let groups = &*buffer.as_ptr().cast::<TOKEN_GROUPS>();
        let groups = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        let admin = (groups.iter())
            .any(|group| security::sid_string(group.Sid).is_ok_and(|sid| sid == ADMINISTRATORS));
        admin.then(|| security::current_user_sid().ok()).flatten()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    use super::*;
    use crate::privilege::access::{self, Change};

    fn icacls(path: &Path, args: &str) -> bool {
        Command::new("icacls")
            .raw_arg(format!(r#""{}" {args}"#, path.display()))
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    /// A temp folder holding `open`, which Users can change, and `locked`, which only SYSTEM and
    /// Administrators can, each with an `app.exe`.
    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("decruft-acl-{}", std::process::id()));
            let fixture = Fixture(root);
            for dir in ["open", "locked"] {
                fs::create_dir_all(fixture.0.join(dir)).unwrap();
                fs::write(fixture.0.join(dir).join("app.exe"), b"").unwrap();
            }
            assert!(icacls(
                &fixture.0.join("open"),
                "/grant *S-1-5-32-545:(OI)(CI)M"
            ));
            let locked = "/inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *S-1-5-32-545:RX";
            assert!(icacls(&fixture.0.join(r"locked\app.exe"), locked));
            assert!(icacls(&fixture.0.join("locked"), locked));
            fixture
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // As their owner, the user may restore inherited permissions, then delete.
            icacls(&self.0.join("locked"), "/reset");
            icacls(&self.0.join(r"locked\app.exe"), "/reset");
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reads_who_can_change_real_files() {
        if crate::remediate::is_elevated().unwrap() {
            eprintln!("skipped: an elevated process makes Administrators the owner of the fixture");
            return;
        }
        let fixture = Fixture::new();
        let system = System::default();
        let me = security::current_user_sid().unwrap();
        let path = |name: &str| fixture.0.join(name).to_str().unwrap().to_string();
        let sids = |name: &str, dir, change| -> Vec<String> {
            let acl = system.acl(&path(name), dir).unwrap();
            access::untrusted(&acl, change)
                .into_iter()
                .map(|grant| grant.sid)
                .collect()
        };
        let users = "S-1-5-32-545".to_string();
        assert!(sids("open", true, Change::AddFile).contains(&users));
        assert!(sids(r"open\app.exe", false, Change::File).contains(&users));
        // Only what ownership implies is left to the user who created them.
        let me = std::slice::from_ref(&me);
        assert_eq!(sids("locked", true, Change::AddFile), me);
        assert_eq!(sids("locked", true, Change::Entries), me);
        assert_eq!(sids(r"locked\app.exe", false, Change::File), me);
        assert_eq!(system.acl(&path("open"), false), None);
        assert_eq!(system.acl(&path("missing"), true), None);
        assert_eq!(
            system.account(&users).as_deref(),
            security::account_name(&users).as_deref()
        );
    }

    /// Reads this machine's real configuration; it only reads.
    #[test]
    fn the_machine_scope_reports_nothing() {
        assert!(
            super::super::scan(crate::Scope::Machine)
                .unwrap()
                .is_empty()
        );
    }
}
