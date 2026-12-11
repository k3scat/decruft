//! Who other than an administrator can change a file or folder, decided from its owner and access
//! list alone. Only rights that certainly exist count: anything this cannot evaluate removes
//! rights, never adds them.

use crate::security::{
    ADMINISTRATORS, ALLOWED, Acl, DENIED, INHERIT_ONLY, SYSTEM, TRUSTED_INSTALLER,
};

/// On a folder: create a file in it.
pub const WRITE_DATA: u32 = 0x2;
/// On a folder: create a subfolder in it.
pub const APPEND_DATA: u32 = 0x4;
pub const DELETE_CHILD: u32 = 0x40;
pub const DELETE: u32 = 0x1_0000;
pub const WRITE_DAC: u32 = 0x4_0000;
pub const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_ALL_ACCESS: u32 = 0x1f_01ff;
const FILE_GENERIC_WRITE: u32 = 0x12_0116;

pub const EVERYONE: &str = "S-1-1-0";
pub const LOCAL_SERVICE: &str = "S-1-5-19";
pub const NETWORK_SERVICE: &str = "S-1-5-20";
/// Stands for the object's owner in an entry, limiting the rights ownership implies.
const OWNER_RIGHTS: &str = "S-1-3-4";
/// CREATOR OWNER and CREATOR GROUP: placeholders replaced on inheritance, in no one's token.
const CREATORS: [&str; 2] = ["S-1-3-0", "S-1-3-1"];
/// Deny entries with conditions or object types, which this does not evaluate.
const CONDITIONAL_DENIES: [u8; 3] = [6, 10, 12];

/// What someone must be able to do to an object for it to count as changeable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Write to or delete a file, or change its permissions.
    File,
    /// Delete any entry of a folder, whatever the entry's own permissions say, or create a file.
    Entries,
    /// Create a file in a folder.
    AddFile,
    /// Create a subfolder in a folder.
    AddFolder,
}

impl Change {
    /// The rights that do it. Changing the permissions or the owner grants any of the others.
    fn rights(self) -> u32 {
        WRITE_DAC
            | WRITE_OWNER
            | match self {
                Change::File => WRITE_DATA | APPEND_DATA | DELETE,
                Change::Entries => DELETE_CHILD | WRITE_DATA,
                Change::AddFile => WRITE_DATA,
                Change::AddFolder => APPEND_DATA,
            }
    }
}

/// A principal other than an administrator or the system, and the rights of a [`Change`] it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub sid: String,
    pub rights: u32,
    /// The principal owns the object, which lets it rewrite the permissions.
    pub owner: bool,
}

/// Principals that hold rights only administrators can give: SYSTEM, Administrators, and the
/// service accounts, per-service SIDs (`NT SERVICE\...`, TrustedInstaller among them) and
/// restricted service SIDs (`RESTRICTED SERVICES\...`) that only Windows hands to service
/// processes and that ordinary programs never run as.
pub fn trusted(sid: &str) -> bool {
    [
        SYSTEM,
        ADMINISTRATORS,
        TRUSTED_INSTALLER,
        LOCAL_SERVICE,
        NETWORK_SERVICE,
    ]
    .contains(&sid)
        || sid.starts_with("S-1-5-80-")
        || sid.starts_with("S-1-5-99-")
}

/// Everyone outside [`trusted`] who can make `change` to the object `acl` protects.
///
/// - An owner outside [`trusted`] can rewrite the permissions, unless an OWNER RIGHTS entry
///   limits what ownership implies.
/// - A null DACL lets everyone do anything; entries that only pass on to children, and
///   CREATOR OWNER and CREATOR GROUP entries, grant nothing on the object.
/// - Deny entries only ever take rights away: a right some deny entry names is not counted for
///   anyone, since group memberships are unknown here, and a conditional deny entry makes the
///   whole list undecidable, so nothing is counted.
/// - Generic rights count as the file rights they map to.
pub fn untrusted(acl: &Acl, change: Change) -> Vec<Grant> {
    let wanted = change.rights();
    let Some(aces) = &acl.aces else {
        return vec![Grant {
            sid: EVERYONE.into(),
            rights: wanted,
            owner: false,
        }];
    };
    let effective: Vec<_> = (aces.iter())
        .filter(|ace| ace.flags & INHERIT_ONLY == 0)
        .collect();
    if effective
        .iter()
        .any(|ace| CONDITIONAL_DENIES.contains(&ace.kind))
    {
        return Vec::new();
    }
    let denied = (effective.iter())
        .filter(|ace| ace.kind == DENIED)
        .fold(0, |denied, ace| denied | specific(ace.mask));
    let owner_rights = (effective.iter()).any(|ace| ace.kind == ALLOWED && ace.sid == OWNER_RIGHTS);
    let mut grants: Vec<Grant> = Vec::new();
    let mut grant = |sid: &str, rights: u32| {
        if rights == 0 || trusted(sid) || CREATORS.contains(&sid) {
            return;
        }
        match grants.iter_mut().find(|grant| grant.sid == sid) {
            Some(existing) => existing.rights |= rights,
            None => grants.push(Grant {
                sid: sid.into(),
                rights,
                owner: sid == acl.owner,
            }),
        }
    };
    if !owner_rights {
        // Ownership implies changing the permissions; no deny entry takes that away.
        grant(&acl.owner, WRITE_DAC);
    }
    for ace in effective.iter().filter(|ace| ace.kind == ALLOWED) {
        let sid = if ace.sid == OWNER_RIGHTS {
            &acl.owner
        } else {
            &ace.sid
        };
        grant(sid, specific(ace.mask) & wanted & !denied);
    }
    grants
}

/// Who outside [`trusted`] can put their own code in a file, as `(on the file, on its folder)`
/// with only the rights that let them; both empty when no one can. `None` stands for an access
/// list that could not be read, which grants nothing.
///
/// Writing to the file or changing its or its folder's permissions or owner is enough. Removing
/// it, by deleting it or any entry of its folder, counts only together with creating a file in
/// the folder, which replaces it: removing alone denies service but runs no code.
///
/// Approximate: rights held by different principals are combined, since group memberships are
/// unknown here, so a delete right of one group and the create right of another count as a
/// replacement even when no single account is in both.
pub fn file_exposure(file: Option<&Acl>, folder: Option<&Acl>) -> (Vec<Grant>, Vec<Grant>) {
    let on_file = file.map_or_else(Vec::new, |acl| untrusted(acl, Change::File));
    let on_folder = folder.map_or_else(Vec::new, |acl| untrusted(acl, Change::Entries));
    let held = |grants: &[Grant]| grants.iter().fold(0, |rights, grant| rights | grant.rights);
    let (file_rights, folder_rights) = (held(&on_file), held(&on_folder));
    let replace = (file_rights & DELETE != 0 || folder_rights & DELETE_CHILD != 0)
        && folder_rights & WRITE_DATA != 0;
    let (file_mask, folder_mask) = if replace {
        (!0, !0)
    } else {
        (!DELETE, !(DELETE_CHILD | WRITE_DATA))
    };
    (only(on_file, file_mask), only(on_folder, folder_mask))
}

/// `grants` limited to `rights`, without those left with none.
fn only(grants: Vec<Grant>, rights: u32) -> Vec<Grant> {
    grants
        .into_iter()
        .filter_map(|grant| {
            let rights = grant.rights & rights;
            (rights != 0).then_some(Grant { rights, ..grant })
        })
        .collect()
}

/// `mask` with generic rights replaced by the file rights they stand for.
fn specific(mask: u32) -> u32 {
    let mut rights = mask & !(GENERIC_ALL | GENERIC_WRITE);
    if mask & GENERIC_ALL != 0 {
        rights |= FILE_ALL_ACCESS;
    }
    if mask & GENERIC_WRITE != 0 {
        rights |= FILE_GENERIC_WRITE;
    }
    rights
}

/// Plain names of the rights in `rights`, as they apply to a folder or a file.
pub fn names(rights: u32, dir: bool) -> Vec<&'static str> {
    [
        (WRITE_DATA, if dir { "create files" } else { "write" }),
        (APPEND_DATA, if dir { "create folders" } else { "append" }),
        (DELETE, "delete"),
        (DELETE_CHILD, "delete anything inside"),
        (WRITE_DAC, "change permissions"),
        (WRITE_OWNER, "take ownership"),
    ]
    .into_iter()
    .filter(|(right, _)| rights & right != 0)
    .map(|(_, name)| name)
    .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::security::Ace;

    pub const USERS: &str = "S-1-5-32-545";
    pub const AUTHENTICATED_USERS: &str = "S-1-5-11";
    pub const ME: &str = "S-1-5-21-1-2-3-1001";
    const CREATOR_OWNER: &str = "S-1-3-0";
    const READ_AND_EXECUTE: u32 = 0x1200a9;
    pub const MODIFY: u32 = 0x1301bf;
    const FULL_CONTROL: u32 = 0x1f01ff;
    const OBJECT_AND_CONTAINER_INHERIT: u8 = 0x3;

    pub fn ace(kind: u8, flags: u8, mask: u32, sid: &str) -> Ace {
        Ace {
            kind,
            flags,
            mask,
            sid: sid.into(),
        }
    }

    pub fn allow(mask: u32, sid: &str) -> Ace {
        ace(ALLOWED, 0, mask, sid)
    }

    /// As `C:\` is on a default installation.
    pub fn system_drive_root() -> Acl {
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

    /// As a folder or file under Program Files is: only administrators and the system change it.
    pub fn locked() -> Acl {
        Acl {
            owner: ADMINISTRATORS.into(),
            protected: false,
            aces: Some(vec![
                ace(ALLOWED, 0x10, FULL_CONTROL, TRUSTED_INSTALLER),
                ace(ALLOWED, 0x10, FULL_CONTROL, SYSTEM),
                ace(ALLOWED, 0x10, FULL_CONTROL, ADMINISTRATORS),
                ace(ALLOWED, 0x10, READ_AND_EXECUTE, USERS),
                ace(ALLOWED, 0x10, READ_AND_EXECUTE, "S-1-15-2-1"),
            ]),
        }
    }

    pub fn with(acl: &Acl, extra: Ace) -> Acl {
        let mut acl = acl.clone();
        acl.aces.as_mut().unwrap().push(extra);
        acl
    }

    fn sids(acl: &Acl, change: Change) -> Vec<(String, u32)> {
        untrusted(acl, change)
            .into_iter()
            .map(|grant| (grant.sid, grant.rights))
            .collect()
    }

    #[test]
    fn administrators_the_system_and_services_are_trusted() {
        for change in [
            Change::File,
            Change::Entries,
            Change::AddFile,
            Change::AddFolder,
        ] {
            assert_eq!(sids(&locked(), change), [], "{change:?}");
        }
        for sid in [
            SYSTEM,
            ADMINISTRATORS,
            TRUSTED_INSTALLER,
            LOCAL_SERVICE,
            NETWORK_SERVICE,
            "S-1-5-80-1-2",
            "S-1-5-99-1-2",
        ] {
            let acl = Acl {
                owner: sid.into(),
                ..with(&locked(), allow(FULL_CONTROL, sid))
            };
            assert_eq!(sids(&acl, Change::File), [], "{sid}");
        }
    }

    #[test]
    fn the_default_system_drive_root_lets_users_add_folders_only() {
        let root = system_drive_root();
        assert_eq!(sids(&root, Change::Entries), []);
        assert_eq!(sids(&root, Change::AddFile), []);
        assert_eq!(
            sids(&root, Change::AddFolder),
            [(AUTHENTICATED_USERS.into(), APPEND_DATA)]
        );
    }

    #[test]
    fn every_change_right_counts_and_read_rights_do_not() {
        let file = |mask| sids(&with(&locked(), allow(mask, USERS)), Change::File);
        assert_eq!(file(READ_AND_EXECUTE | 0x80 | 0x100 | 0x10), []);
        for right in [WRITE_DATA, APPEND_DATA, DELETE, WRITE_DAC, WRITE_OWNER] {
            assert_eq!(file(right | READ_AND_EXECUTE), [(USERS.into(), right)]);
        }
        assert_eq!(
            file(GENERIC_WRITE),
            [(USERS.into(), WRITE_DATA | APPEND_DATA)]
        );
        assert_eq!(
            file(MODIFY),
            [(USERS.into(), WRITE_DATA | APPEND_DATA | DELETE)]
        );
        assert_eq!(file(GENERIC_ALL), [(USERS.into(), Change::File.rights())]);
        // Deleting children means nothing on a file, and generic write does not include it.
        assert_eq!(file(DELETE_CHILD), []);
        let folder = |mask, change| sids(&with(&locked(), allow(mask, USERS)), change);
        assert_eq!(
            folder(GENERIC_WRITE, Change::Entries),
            [(USERS.into(), WRITE_DATA)]
        );
        assert_eq!(
            folder(DELETE_CHILD, Change::Entries),
            [(USERS.into(), DELETE_CHILD)]
        );
        assert_eq!(folder(APPEND_DATA, Change::AddFile), []);
        assert_eq!(
            folder(WRITE_DATA, Change::AddFile),
            [(USERS.into(), WRITE_DATA)]
        );
    }

    #[test]
    fn an_untrusted_owner_can_rewrite_the_permissions() {
        let acl = Acl {
            owner: ME.into(),
            ..locked()
        };
        let grants = untrusted(&acl, Change::AddFile);
        assert_eq!(
            grants,
            [Grant {
                sid: ME.into(),
                rights: WRITE_DAC,
                owner: true
            }]
        );
        // A deny entry does not take away what ownership implies.
        let denied = with(&acl, ace(DENIED, 0, FULL_CONTROL, ME));
        assert_eq!(sids(&denied, Change::File), [(ME.into(), WRITE_DAC)]);
        // OWNER RIGHTS replaces it with what the entry grants.
        let limited = with(&acl, allow(READ_AND_EXECUTE, OWNER_RIGHTS));
        assert_eq!(sids(&limited, Change::File), []);
        let granted = with(&acl, allow(MODIFY, OWNER_RIGHTS));
        assert_eq!(
            sids(&granted, Change::File),
            [(ME.into(), WRITE_DATA | APPEND_DATA | DELETE)]
        );
    }

    #[test]
    fn null_dacl_lets_everyone_change() {
        let acl = Acl {
            aces: None,
            ..locked()
        };
        assert_eq!(
            sids(&acl, Change::AddFile),
            [(EVERYONE.into(), Change::AddFile.rights())]
        );
    }

    #[test]
    fn inherit_only_and_creator_entries_grant_nothing_on_the_object() {
        let acl = with(
            &with(&locked(), ace(ALLOWED, 0xb, FULL_CONTROL, USERS)),
            ace(
                ALLOWED,
                OBJECT_AND_CONTAINER_INHERIT,
                FULL_CONTROL,
                CREATOR_OWNER,
            ),
        );
        assert_eq!(sids(&acl, Change::File), []);
    }

    #[test]
    fn deny_entries_only_remove_rights() {
        let writable = with(&locked(), allow(MODIFY, AUTHENTICATED_USERS));
        assert_eq!(
            sids(
                &with(&writable, ace(DENIED, 0, WRITE_DATA, ME)),
                Change::File
            ),
            [(AUTHENTICATED_USERS.into(), APPEND_DATA | DELETE)]
        );
        assert_eq!(
            sids(
                &with(&writable, ace(DENIED, 0, GENERIC_ALL, EVERYONE)),
                Change::File
            ),
            []
        );
        assert_eq!(sids(&with(&writable, ace(10, 0, 0, "")), Change::File), []);
        // A deny entry on its own never makes anything changeable.
        assert_eq!(
            sids(
                &with(&locked(), ace(DENIED, 0, FULL_CONTROL, USERS)),
                Change::File
            ),
            []
        );
    }

    #[test]
    fn a_file_is_exposed_when_it_can_be_written_or_replaced_not_only_deleted() {
        // Different principals on the file and the folder: their rights are combined.
        let exposed = |file, folder| {
            let (on_file, on_folder) = file_exposure(
                Some(&with(&locked(), allow(file, USERS))),
                Some(&with(&locked(), allow(folder, AUTHENTICATED_USERS))),
            );
            let rights =
                |grants: Vec<Grant>| -> Vec<u32> { grants.iter().map(|g| g.rights).collect() };
            (rights(on_file), rights(on_folder))
        };
        let none = (vec![], vec![]);
        assert_eq!(exposed(DELETE, 0), none);
        assert_eq!(exposed(0, DELETE_CHILD), none);
        assert_eq!(exposed(0, WRITE_DATA | APPEND_DATA), none);
        assert_eq!(
            exposed(DELETE, WRITE_DATA),
            (vec![DELETE], vec![WRITE_DATA])
        );
        assert_eq!(
            exposed(0, DELETE_CHILD | WRITE_DATA),
            (vec![], vec![DELETE_CHILD | WRITE_DATA])
        );
        // Rights that only remove are left out when the file is exposed otherwise.
        assert_eq!(exposed(WRITE_DATA | DELETE, 0), (vec![WRITE_DATA], vec![]));
        assert_eq!(
            exposed(APPEND_DATA, DELETE_CHILD),
            (vec![APPEND_DATA], vec![])
        );
        assert_eq!(
            exposed(0, WRITE_DAC | DELETE_CHILD),
            (vec![], vec![WRITE_DAC])
        );
        assert_eq!(exposed(DELETE, WRITE_OWNER), (vec![], vec![WRITE_OWNER]));
        // What could not be read grants nothing.
        assert_eq!(file_exposure(None, None), (vec![], vec![]));
        let owned = Acl {
            owner: ME.into(),
            ..locked()
        };
        assert_eq!(
            file_exposure(None, Some(&owned)).1,
            [Grant {
                sid: ME.into(),
                rights: WRITE_DAC,
                owner: true
            }]
        );
    }

    #[test]
    fn rights_are_named_for_what_they_are_on() {
        assert_eq!(names(WRITE_DATA | DELETE, false), ["write", "delete"]);
        assert_eq!(
            names(WRITE_DATA | APPEND_DATA | WRITE_DAC, true),
            ["create files", "create folders", "change permissions"]
        );
    }
}
