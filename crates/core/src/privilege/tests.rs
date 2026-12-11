use std::collections::HashMap;

use super::access::tests::{
    AUTHENTICATED_USERS, ME, MODIFY, USERS, allow, locked, system_drive_root, with,
};
use super::access::{DELETE, DELETE_CHILD, WRITE_DATA};
use super::*;
use crate::leftovers::command::tests::FakeHost;
use crate::leftovers::{Launch, Start};
use crate::security::TRUSTED_INSTALLER;

/// A machine whose files are locked down unless given another access list.
struct Fake {
    host: FakeHost,
    acls: HashMap<String, Acl>,
}

impl Fake {
    fn new(files: &[&str]) -> Self {
        Fake {
            host: FakeHost::new(files),
            acls: HashMap::new(),
        }
    }

    fn set(&mut self, path: &str, acl: Acl) {
        self.acls.insert(path.to_lowercase(), acl);
    }
}

impl Host for Fake {
    fn exists(&self, path: &str) -> bool {
        self.host.exists(path)
    }

    fn is_file(&self, path: &str) -> bool {
        self.host.is_file(path)
    }

    fn var(&self, name: &str) -> Option<String> {
        self.host.var(name)
    }

    fn machine_var(&self, name: &str) -> Option<String> {
        self.host.machine_var(name)
    }
}

impl Inspect for Fake {
    fn acl(&self, path: &str, dir: bool) -> Option<Acl> {
        let path = path.to_lowercase();
        if !self.host.exists(&path) || self.host.is_file(&path) == dir {
            return None;
        }
        let root = path.len() == 3 && dir;
        Some(match self.acls.get(&path) {
            Some(acl) => acl.clone(),
            None if root => system_drive_root(),
            None => locked(),
        })
    }

    fn account(&self, sid: &str) -> Option<String> {
        (sid == USERS).then(|| r"BUILTIN\Users".into())
    }
}

fn users_modify() -> Acl {
    with(&locked(), allow(MODIFY, USERS))
}

fn service(name: &str, image: &str, account: Option<&str>) -> Service {
    Service {
        name: name.into(),
        display_name: name.into(),
        image_path: image.into(),
        driver: false,
        start: Start::Auto,
        service_dll: None,
        account: account.map(Into::into),
        per_user: false,
    }
}

fn rules(inventory: &Inventory, host: &Fake) -> Vec<(&'static str, Severity, String)> {
    audit(inventory, host)
        .into_iter()
        .map(|f| (f.rule, f.severity, f.subject_id))
        .collect()
}

#[test]
fn services_running_with_system_rights_are_reported_when_their_file_is_changeable() {
    let mut host = Fake::new(&[
        r"C:\Program Files\Open\svc.exe",
        r"C:\Program Files\Locked\svc.exe",
        r"C:\Tools\Folder\svc.exe",
        r"C:\Tools\Emptied\svc.exe",
        r"C:\Tools\Deletable\svc.exe",
        r"C:\Windows\System32\drivers\open.sys",
        r"C:\Windows\System32\hosted.dll",
    ]);
    host.set(r"C:\Program Files\Open\svc.exe", users_modify());
    // Replaceable: entries of the folder can be deleted and files created in it.
    host.set(
        r"C:\Tools\Folder",
        with(&locked(), allow(DELETE_CHILD | WRITE_DATA, USERS)),
    );
    // Removing without creating only denies service.
    host.set(
        r"C:\Tools\Emptied",
        with(&locked(), allow(DELETE_CHILD, USERS)),
    );
    host.set(
        r"C:\Tools\Deletable\svc.exe",
        with(&locked(), allow(DELETE, USERS)),
    );
    host.set(r"C:\Windows\System32\drivers\open.sys", users_modify());
    host.set(r"C:\Windows\System32\hosted.dll", users_modify());
    let open = r#""C:\Program Files\Open\svc.exe" -run"#;
    let inventory = Inventory {
        services: vec![
            service("System", open, None),
            service("Local", open, Some(r"NT AUTHORITY\LocalService")),
            service("Virtual", open, Some(r"NT SERVICE\Virtual")),
            service("User", open, Some(r".\backup")),
            Service {
                per_user: true,
                ..service("PerUser", open, None)
            },
            service("Locked", r"C:\Program Files\Locked\svc.exe", None),
            service("Folder", r"C:\Tools\Folder\svc.exe", Some("LocalSystem")),
            service("Emptied", r"C:\Tools\Emptied\svc.exe", None),
            service("Deletable", r"C:\Tools\Deletable\svc.exe", None),
            Service {
                driver: true,
                start: Start::Boot,
                ..service("Driver", r"System32\drivers\open.sys", None)
            },
            Service {
                service_dll: Some(r"%SystemRoot%\System32\hosted.dll".into()),
                ..service("Hosted", r"%SystemRoot%\System32\svchost.exe -k x", None)
            },
            service("Gone", r"C:\Gone\svc.exe", None),
        ],
        ..Inventory::default()
    };
    let high = |id: &str| {
        (
            "privilege.service.binary-changeable",
            Severity::High,
            id.to_string(),
        )
    };
    assert_eq!(
        rules(&inventory, &host),
        ["System", "Local", "Virtual", "Folder", "Driver", "Hosted"].map(high)
    );
    let findings = audit(&inventory, &host);
    let folder = &findings[3].evidence["exposed"][0];
    assert_eq!(folder["on"], "folder");
    assert_eq!(folder["path"], r"C:\Tools\Folder");
    assert_eq!(folder["principals"][0]["account"], r"BUILTIN\Users");
    assert_eq!(
        folder["principals"][0]["rights"],
        json!(["create files", "delete anything inside"])
    );
    assert!(
        findings[0]
            .detail
            .contains(r"BUILTIN\Users (write, append).")
    );
    assert!(findings.iter().all(|f| f.remediation.is_none()));
}

#[test]
fn unquoted_path_is_reported_only_with_a_plantable_candidate() {
    let mut host = Fake::new(&[
        r"C:\Program Files\My App\svc.exe",
        r"C:\Apps\Open Dir\svc.exe",
    ]);
    // The default `C:\` lets users create folders, not files.
    host.set(
        r"C:\Apps",
        with(&locked(), allow(WRITE_DATA, AUTHENTICATED_USERS)),
    );
    let inventory = Inventory {
        services: vec![
            service("Default", r"C:\Program Files\My App\svc.exe -k", None),
            service("Plantable", r"C:\Apps\Open Dir\svc.exe", None),
            service("Quoted", r#""C:\Apps\Open Dir\svc.exe""#, None),
            service("User", r"C:\Apps\Open Dir\svc.exe", Some(r"DOMAIN\someone")),
        ],
        ..Inventory::default()
    };
    assert_eq!(
        rules(&inventory, &host),
        [(
            "privilege.service.unquoted-path",
            Severity::Medium,
            "Plantable".to_string()
        )]
    );
    let finding = &audit(&inventory, &host)[0];
    assert_eq!(
        finding.evidence["candidates"][0]["path"],
        r"C:\Apps\Open.exe"
    );
}

fn task(path: &str, principal: Principal) -> Task {
    Task {
        path: path.into(),
        enabled: true,
        actions: vec![Launch::Program {
            path: r"C:\Tools\run.exe".into(),
            args: String::new(),
        }],
        principal,
    }
}

#[test]
fn tasks_are_reported_when_they_run_with_system_or_elevated_rights() {
    let mut host = Fake::new(&[r"C:\Tools\run.exe"]);
    host.set(r"C:\Tools\run.exe", users_modify());
    let user = |user: &str, highest| Principal {
        user: Some(user.into()),
        highest,
        ..Principal::default()
    };
    let group = |group: &str, highest| Principal {
        group: Some(group.into()),
        highest,
        ..Principal::default()
    };
    let inventory = Inventory {
        tasks: vec![
            task(
                r"\System",
                Principal {
                    service_account: true,
                    ..user(SYSTEM, false)
                },
            ),
            task(r"\Admin elevated", user(ME, true)),
            task(r"\Interactive elevated", group("S-1-5-4", true)),
            task(r"\Admin limited", user(ME, false)),
            task(r"\Interactive limited", group("S-1-5-4", false)),
            task(r"\Other user elevated", user("S-1-5-21-1-2-3-1002", true)),
            task(
                r"\Custom group elevated",
                group("S-1-5-21-1-2-3-1100", true),
            ),
        ],
        administrator: Some(ME.into()),
        ..Inventory::default()
    };
    let ids: Vec<_> = rules(&inventory, &host)
        .into_iter()
        .map(|(rule, severity, id)| {
            assert_eq!(
                (rule, severity),
                ("privilege.task.binary-changeable", Severity::High)
            );
            id
        })
        .collect();
    assert_eq!(
        ids,
        [r"\System", r"\Admin elevated", r"\Interactive elevated"]
    );
    let not_admin = Inventory {
        administrator: None,
        ..inventory
    };
    assert_eq!(rules(&not_admin, &host).len(), 2);
}

#[test]
fn machine_autoruns_with_a_changeable_program_are_reported() {
    let mut host = Fake::new(&[r"C:\Tools\run.exe", r"C:\Program Files\Fine\fine.exe"]);
    host.set(r"C:\Tools", with(&locked(), allow(MODIFY, USERS)));
    host.set(
        r"C:\Tools\run.exe",
        Acl {
            owner: ME.into(),
            ..locked()
        },
    );
    let entry = |name: &str, line: &str| StartupEntry {
        location: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
        name: name.into(),
        id: format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\{name}"),
        launch: Launch::CommandLine(line.into()),
        all_users: true,
    };
    let inventory = Inventory {
        autoruns: vec![
            entry("Tool", r"C:\Tools\run.exe /background"),
            entry("Fine", r#""C:\Program Files\Fine\fine.exe""#),
            entry("Profile", r"%LOCALAPPDATA%\run.exe"),
        ],
        ..Inventory::default()
    };
    let findings = audit(&inventory, &host);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "privilege.autorun.binary-changeable");
    // Ownership of the file; Modify on the folder does not include deleting its entries.
    let exposed = &findings[0].evidence["exposed"];
    assert_eq!(exposed.as_array().unwrap().len(), 1);
    assert_eq!(exposed[0]["principals"][0]["owner"], true);
    assert_eq!(
        exposed[0]["principals"][0]["rights"],
        json!(["change permissions"])
    );
}

#[test]
fn system_path_folders_that_users_can_add_to_or_create_are_reported() {
    let mut host = Fake::new(&[
        r"C:\Windows\System32\cmd.exe",
        r"C:\Users\me\AppData\Local\Tools\tool.exe",
        r"C:\ProgramData\Locked\x.exe",
        r"D:\Data\x.txt",
    ]);
    host.set(
        r"C:\Users\me\AppData\Local\Tools",
        Acl {
            owner: ME.into(),
            ..with(&locked(), allow(0x1f01ff, ME))
        },
    );
    host.set(
        r"C:\Users\me",
        Acl {
            owner: ME.into(),
            ..locked()
        },
    );
    host.set(
        r"D:\",
        Acl {
            owner: TRUSTED_INSTALLER.into(),
            ..locked()
        },
    );
    let inventory = Inventory {
        system_path: Some(PathVariable {
            location: r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path"
                .into(),
            machine: true,
            value: concat!(
                r"%SystemRoot%\system32;C:\Users\me\AppData\Local\Tools\;C:\ProgramData\Locked;",
                r"C:\Python27\Scripts;C:\Users\me\Gone\bin;D:\Gone;E:\Absent;%USERPROFILE%\bin;",
                r"C:\Windows\System32\cmd.exe"
            )
            .into(),
        }),
        ..Inventory::default()
    };
    let findings: Vec<_> = audit(&inventory, &host)
        .into_iter()
        .map(|f| (f.rule, f.severity, f.subject))
        .collect();
    assert_eq!(
        findings,
        [
            (
                "privilege.path.folder-changeable",
                Severity::High,
                r"C:\Users\me\AppData\Local\Tools".to_string()
            ),
            (
                "privilege.path.folder-creatable",
                Severity::Medium,
                r"C:\Python27\Scripts".to_string()
            ),
            (
                "privilege.path.folder-creatable",
                Severity::Medium,
                r"C:\Users\me\Gone\bin".to_string()
            ),
        ]
    );
}

/// One finding of every rule, for the removability table.
pub(crate) fn findings_of_every_rule() -> Vec<Finding> {
    let mut host = Fake::new(&[r"C:\Tools\run.exe", r"C:\Apps\Open Dir\svc.exe"]);
    host.set(r"C:\Tools\run.exe", users_modify());
    host.set(r"C:\Apps", with(&locked(), allow(WRITE_DATA, USERS)));
    let inventory = Inventory {
        services: vec![
            service("Changeable", r"C:\Tools\run.exe", None),
            service("Unquoted", r"C:\Apps\Open Dir\svc.exe", None),
        ],
        tasks: vec![task(
            r"\Task",
            Principal {
                service_account: true,
                ..Principal::default()
            },
        )],
        autoruns: vec![StartupEntry {
            location: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            name: "Tool".into(),
            id: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Tool".into(),
            launch: Launch::CommandLine(r"C:\Tools\run.exe".into()),
            all_users: true,
        }],
        system_path: Some(PathVariable {
            location: r"HKLM\Path".into(),
            machine: true,
            value: r"C:\Apps;C:\Gone".into(),
        }),
        ..Inventory::default()
    };
    audit(&inventory, &host)
}
