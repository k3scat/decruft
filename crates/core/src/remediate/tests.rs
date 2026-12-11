use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::time::SystemTime;

use time::macros::datetime;

use super::*;
use crate::Severity;
use crate::certs::{self, Origin, RootCert, TrustList};
use crate::drivers::{self, Package};
use crate::junk::{self, rules};
use crate::leftovers::command::tests::FakeHost;
use crate::leftovers::{
    self, FirewallRule, InprocServer, InstalledApp, Inventory, Launch, MsiRegistration,
    PathVariable, Service, ShellExtension, Start, StartupEntry, Task,
};
use crate::{privilege, startup};

const NEVER: &str = "never";
const UNDOABLE: &str = "now, undoable";
const ADMIN_UNDOABLE: &str = "with admin rights, undoable";
const ADMIN_PERMANENT: &str = "with admin rights, permanent";
const NOT_YET: &str = "needs admin rights, not available yet";

fn class(finding: &Finding) -> &'static str {
    match &finding.remediation {
        None => NEVER,
        Some(r) if !r.available => NOT_YET,
        Some(r) if r.requires_elevation && r.reversible => ADMIN_UNDOABLE,
        Some(r) if r.requires_elevation => ADMIN_PERMANENT,
        Some(r) if r.reversible => UNDOABLE,
        Some(_) => "now, permanent",
    }
}

fn classes(findings: &[Finding]) -> Vec<(&'static str, &'static str)> {
    findings.iter().map(|f| (f.rule, class(f))).collect()
}

const USER_APP: &str = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X";
const USER_PATH: &str = r"HKCU\Environment\Path";
const SYSTEM_PATH: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path";
const MACHINE_APP: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X";

fn app(key: &str, location: &str, uninstall: &str) -> InstalledApp {
    InstalledApp {
        key: key.into(),
        name: "X".into(),
        install_location: Some(location.into()),
        uninstall_string: Some(uninstall.into()),
        ..InstalledApp::default()
    }
}

fn startup(location: &str, name: &str, all_users: bool) -> StartupEntry {
    StartupEntry {
        location: location.into(),
        name: name.into(),
        id: format!(r"{location}\{name}"),
        launch: Launch::CommandLine(r"D:\Gone\old.exe".into()),
        all_users,
    }
}

fn leftover_findings(inventory: Inventory) -> Vec<Finding> {
    let host = FakeHost::new(&[
        r"G:\Steam\steam.exe",
        r"C:\Program Files\Kept\uninstall.exe",
    ]);
    leftovers::audit(&inventory, &host)
}

fn package(published: &str, version: &str, date: &str) -> Package {
    Package {
        published_name: published.into(),
        original_name: "x.inf".into(),
        provider: "P".into(),
        class: "System".into(),
        class_guid: "{4d36e97d-e325-11ce-bfc1-08002be10318}".into(),
        date: date.into(),
        version: version.into(),
        signer: None,
        store_folder: format!(
            r"C:\Windows\System32\DriverStore\FileRepository\x.inf_amd64_{published}"
        ),
        device_installable: true,
        size_bytes: Some(1),
    }
}

/// `oem1.inf` is superseded, `oem3.inf` unused.
fn driver_findings() -> Vec<Finding> {
    let in_use = HashMap::from([("oem2.inf".to_string(), vec![r"PCI\X".to_string()])]);
    drivers::audit(
        &[
            package("oem1.inf", "1.0", "01/01/2020"),
            package("oem2.inf", "2.0", "01/01/2021"),
            package("oem3.inf", "3.0", "01/01/2022"),
        ],
        &in_use,
    )
}

const ROOT_SHA256: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

fn root(location: certs::Location) -> RootCert {
    RootCert {
        subject: "Root".into(),
        sha1: "AA".into(),
        sha256: ROOT_SHA256.into(),
        location,
        origin: Origin::Registry,
        not_before: datetime!(2020-01-01 0:00 UTC),
        not_after: datetime!(2030-01-01 0:00 UTC),
        key_algorithm: "RSA".into(),
        key_bits: 4096,
        has_private_key: false,
        disabled_since: None,
    }
}

fn trusting(thumbprints: &[&str]) -> TrustList {
    TrustList {
        thumbprints: thumbprints.iter().map(|t| t.to_string()).collect(),
        disabled: HashMap::new(),
        issued: datetime!(2026-01-01 0:00 UTC),
    }
}

fn rule_ids(source: &str, prefix: &str) -> BTreeSet<String> {
    source
        .match_indices(&format!("\"{prefix}"))
        .filter_map(|(i, _)| {
            let rest = &source[i + 1..];
            let id = &rest[..rest.find('"')?];
            id.chars()
                .all(|c| c.is_ascii_lowercase() || c == '.' || c == '-')
                .then(|| id.to_string())
        })
        .collect()
}

type Case = (
    &'static str,
    Vec<Finding>,
    Vec<(&'static str, &'static str)>,
);

/// Every rule the leftovers, drivers, certs and privilege scanners can emit, in every context that
/// changes its removability, with the class each finding must have.
fn removability_cases() -> Vec<Case> {
    use certs::Location::{CurrentUser, LocalMachine};
    let now = datetime!(2026-01-01 0:00 UTC);
    let gone = |key| {
        app(
            key,
            r"C:\Program Files\Gone",
            r"C:\Program Files\Gone\unins000.exe",
        )
    };
    let steam = |key| {
        app(
            key,
            r"G:\Steam\steamapps\common\Gone",
            r#""G:\Steam\steam.exe" steam://uninstall/1"#,
        )
    };
    let msi = |key| InstalledApp {
        msi: Some(MsiRegistration::Unregistered),
        ..gone(key)
    };
    let apps = |apps| {
        leftover_findings(Inventory {
            apps,
            ..Inventory::default()
        })
    };
    let run = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    let run_once = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
    let machine_run = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    let task = |path: &str| Task {
        path: path.into(),
        enabled: true,
        actions: vec![Launch::Program {
            path: r"D:\Gone\task.exe".into(),
            args: String::new(),
        }],
        ..Task::default()
    };
    let service = |image: &str| Service {
        name: "Svc".into(),
        display_name: "Svc".into(),
        image_path: image.into(),
        driver: false,
        start: Start::Auto,
        service_dll: None,
        account: None,
        per_user: false,
    };
    let bad = |location| RootCert {
        has_private_key: true,
        key_bits: 1024,
        not_after: datetime!(2004-01-01 0:00 UTC),
        ..root(location)
    };
    let mut distrusting = trusting(&["AA"]);
    distrusting
        .disabled
        .insert("AA".into(), datetime!(2023-01-01 0:00 UTC));
    let built_in = RootCert {
        sha1: "A43489159A520F0D93D032CCAF37E7FE20A8B419".into(),
        ..bad(LocalMachine)
    };

    vec![
        (
            "user app entries",
            apps(vec![steam(USER_APP), gone(USER_APP), msi(USER_APP)]),
            vec![
                ("leftover.app.steam-gone", UNDOABLE),
                ("leftover.app.gone", UNDOABLE),
                ("leftover.app.msi-unregistered", UNDOABLE),
            ],
        ),
        (
            "machine app entries",
            apps(vec![
                steam(MACHINE_APP),
                gone(MACHINE_APP),
                msi(MACHINE_APP),
            ]),
            vec![
                ("leftover.app.steam-gone", ADMIN_UNDOABLE),
                ("leftover.app.gone", ADMIN_UNDOABLE),
                ("leftover.app.msi-unregistered", ADMIN_UNDOABLE),
            ],
        ),
        (
            "app entries that may still be in use",
            apps(vec![
                app(
                    USER_APP,
                    r"C:\Program Files\Moved",
                    r"C:\Program Files\Kept\uninstall.exe",
                ),
                app(USER_APP, r"E:\Games\Thing", r#""E:\Steam\steam.exe" x"#),
            ]),
            vec![
                ("leftover.app.folder-missing", NEVER),
                ("leftover.drive-unavailable", NEVER),
            ],
        ),
        (
            "startup entries",
            leftover_findings(Inventory {
                startup: vec![
                    startup(run, "Old", false),
                    startup(run_once, "Old", false),
                    startup(run, "(Default)", false),
                    startup(machine_run, "Old", true),
                    startup(r"C:\Users\me\Startup", "Old.lnk", false),
                    startup(r"C:\ProgramData\Startup", "Old.lnk", true),
                ],
                ..Inventory::default()
            }),
            vec![
                ("leftover.startup.target-missing", UNDOABLE),
                ("leftover.startup.target-missing", UNDOABLE),
                ("leftover.startup.target-missing", NEVER),
                ("leftover.startup.target-missing", ADMIN_UNDOABLE),
                ("leftover.startup.target-missing", NEVER),
                ("leftover.startup.target-missing", NOT_YET),
            ],
        ),
        (
            "tasks and services",
            leftover_findings(Inventory {
                tasks: vec![task(r"\Vendor"), task(r"\Microsoft\Windows\Thing")],
                services: vec![service(r"D:\Gone\svc.exe"), service(r"E:\Svc\svc.exe")],
                ..Inventory::default()
            }),
            vec![
                ("leftover.service.binary-missing", NOT_YET),
                ("leftover.task.target-missing", NOT_YET),
                ("leftover.task.windows-target-missing", NEVER),
                ("leftover.drive-unavailable", NEVER),
            ],
        ),
        (
            "firewall rules are only reported",
            leftover_findings(Inventory {
                firewall: vec![FirewallRule {
                    name: "Gone".into(),
                    application: r"D:\Gone\app.exe".into(),
                    ..FirewallRule::default()
                }],
                ..Inventory::default()
            }),
            vec![("leftover.firewall.program-missing", NEVER)],
        ),
        (
            "PATH entries, unless written twice",
            leftover_findings(Inventory {
                path: vec![
                    PathVariable {
                        location: SYSTEM_PATH.into(),
                        machine: true,
                        value: r"D:\Gone\bin;D:\Twice;D:\Twice".into(),
                    },
                    PathVariable {
                        location: USER_PATH.into(),
                        machine: false,
                        value: r"D:\Gone\bin".into(),
                    },
                ],
                ..Inventory::default()
            }),
            vec![
                ("leftover.path.folder-missing", ADMIN_UNDOABLE),
                ("leftover.path.folder-missing", NEVER),
                ("leftover.path.folder-missing", UNDOABLE),
            ],
        ),
        (
            "shell extensions, of all users and of this user",
            leftover_findings(Inventory {
                shell_extensions: [
                    (r"HKLM\SOFTWARE\Classes", true),
                    (r"HKCU\SOFTWARE\Classes", false),
                ]
                .map(|(classes, machine)| ShellExtension {
                    key: format!(r"{classes}\*\shellex\ContextMenuHandlers\Gone"),
                    clsid: "{X}".into(),
                    servers: vec![InprocServer {
                        key: format!(r"{classes}\CLSID\{{X}}\InprocServer32"),
                        machine,
                        path: Some(r"D:\Gone\ext.dll".into()),
                    }],
                })
                .into(),
                ..Inventory::default()
            }),
            vec![
                ("leftover.shell-extension.dll-missing", ADMIN_UNDOABLE),
                ("leftover.shell-extension.dll-missing", UNDOABLE),
            ],
        ),
        (
            "firewall rules that could not be listed",
            leftover_findings(Inventory {
                firewall_unavailable: Some("the service is stopped".into()),
                ..Inventory::default()
            }),
            vec![("leftover.firewall.unavailable", NEVER)],
        ),
        (
            "application data is only reported",
            leftovers::app_data::tests::findings_of_every_rule(),
            vec![("leftover.app-data.orphaned", NEVER)],
        ),
        (
            "privilege exposure is only reported",
            privilege::tests::findings_of_every_rule(),
            vec![
                ("privilege.service.binary-changeable", NEVER),
                ("privilege.task.binary-changeable", NEVER),
                ("privilege.autorun.binary-changeable", NEVER),
                ("privilege.path.folder-changeable", NEVER),
                ("privilege.service.unquoted-path", NEVER),
                ("privilege.path.folder-creatable", NEVER),
            ],
        ),
        (
            "startup entries and persistence are only reported",
            startup::tests::findings_of_every_rule(),
            vec![
                ("startup.hijack.ifeo-debugger", NEVER),
                ("startup.hijack.silent-process-exit", NEVER),
                ("startup.hijack.appinit-dlls", NEVER),
                ("startup.hijack.winlogon", NEVER),
                ("startup.hijack.boot-execute", NEVER),
                ("startup.hijack.lsa-package", NEVER),
                ("startup.hijack.wmi-consumer", NEVER),
                ("startup.entry.unsigned", NEVER),
                ("startup.entry.user-writable-location", NEVER),
                ("startup.entry.script-or-inline-command", NEVER),
                ("startup.task.hidden", NEVER),
                ("startup.entry.present", NEVER),
            ],
        ),
        (
            "drivers",
            driver_findings(),
            vec![
                ("driver.package.superseded", ADMIN_PERMANENT),
                ("driver.package.unused", NEVER),
            ],
        ),
        (
            "known vulnerable drivers are only reported",
            drivers::vulnerable::tests::findings_of_every_rule(),
            vec![
                ("driver.vulnerable.known", NEVER),
                ("driver.vulnerable.list-checked", NEVER),
                ("driver.vulnerable.list-outdated", NEVER),
            ],
        ),
        (
            "machine root outside the program",
            certs::audit(&[bad(LocalMachine)], Some(&trusting(&[])), now),
            vec![
                ("cert.root.private-key", ADMIN_UNDOABLE),
                ("cert.root.weak-key", ADMIN_UNDOABLE),
                ("cert.root.expired", ADMIN_UNDOABLE),
            ],
        ),
        (
            "machine root outside the program, without a private key",
            certs::audit(&[root(LocalMachine)], Some(&trusting(&[])), now),
            vec![("cert.root.not-in-program", ADMIN_UNDOABLE)],
        ),
        (
            "user roots are not offered yet",
            certs::audit(
                &[bad(CurrentUser), root(CurrentUser)],
                Some(&trusting(&[])),
                now,
            ),
            vec![
                ("cert.root.private-key", NEVER),
                ("cert.root.not-in-program", NEVER),
                ("cert.root.weak-key", NEVER),
                ("cert.root.expired", NEVER),
            ],
        ),
        (
            "roots Microsoft vouches for",
            certs::audit(
                &[bad(LocalMachine), built_in],
                Some(&trusting(&["AA"])),
                now,
            ),
            [
                ("cert.root.private-key", NEVER),
                ("cert.root.weak-key", NEVER),
                ("cert.root.expired", NEVER),
            ]
            .repeat(2),
        ),
        (
            "machine roots put back by Windows or policy",
            certs::audit(
                &[Origin::Flight, Origin::GroupPolicy, Origin::Enterprise].map(|origin| RootCert {
                    origin,
                    ..root(LocalMachine)
                }),
                Some(&trusting(&[])),
                now,
            ),
            vec![
                ("cert.root.not-in-program", NEVER),
                ("cert.root.not-in-program", NEVER),
                ("cert.root.not-in-program", NEVER),
            ],
        ),
        (
            "root Microsoft distrusts but this copy does not",
            certs::audit(&[root(LocalMachine)], Some(&distrusting), now),
            vec![("cert.root.distrusted-by-microsoft", NEVER)],
        ),
        (
            "missing root list",
            certs::audit(&[bad(LocalMachine)], None, now),
            vec![
                ("cert.root.private-key", NEVER),
                ("cert.root.weak-key", NEVER),
                ("cert.trust-list.missing", NEVER),
                ("cert.root.expired", NEVER),
            ],
        ),
    ]
}

/// A rule added to a scanner fails this test until it is listed in [`removability_cases`].
/// Junk rules all share one class, checked in the junk module.
#[test]
fn every_rule_has_the_decided_removability() {
    let mut covered = BTreeSet::new();
    for (case, findings, expected) in &removability_cases() {
        assert_eq!(classes(findings), *expected, "{case}");
        covered.extend(findings.iter().map(|f| f.rule.to_string()));
    }
    let emitted: BTreeSet<String> = [
        rule_ids(include_str!("../leftovers/mod.rs"), "leftover."),
        rule_ids(include_str!("../leftovers/firewall.rs"), "leftover."),
        rule_ids(include_str!("../leftovers/search_path.rs"), "leftover."),
        rule_ids(include_str!("../leftovers/shell.rs"), "leftover."),
        rule_ids(include_str!("../leftovers/app_data/mod.rs"), "leftover."),
        rule_ids(include_str!("../privilege/mod.rs"), "privilege."),
        rule_ids(include_str!("../drivers/mod.rs"), "driver."),
        rule_ids(include_str!("../drivers/vulnerable/mod.rs"), "driver."),
        rule_ids(include_str!("../certs/mod.rs"), "cert."),
        rule_ids(include_str!("../startup/mod.rs"), "startup."),
    ]
    .into_iter()
    .flatten()
    .collect();
    assert_eq!(covered, emitted);
}

/// What a scan says about availability is what planning the subject says, and applying it then
/// has a removal to carry out exactly when it is available.
#[test]
fn a_findings_availability_is_its_plans() {
    let fixture = TempDir::new("available");
    let dirs = [
        "Users/test/AppData/Local/CrashDumps",
        "ProgramData/Microsoft/Windows/WER/ReportQueue",
    ];
    for dir in dirs {
        fs::create_dir_all(fixture.0.join(dir)).unwrap();
        fs::write(fixture.0.join(dir).join("old.bin"), [0; 10]).unwrap();
    }
    let root = fs::canonicalize(&fixture.0).unwrap();
    let mut classes = BTreeSet::new();
    let mut check = |finding: &Finding, location: Option<Location<'static>>| {
        let plan = new_plan(finding, steps(finding));
        assert_eq!(
            finding.remediation.as_ref().map(|r| r.available),
            Some(plan.available),
            "{}",
            finding.rule
        );
        assert_eq!(classify(finding, location).is_some(), plan.available);
        classes.insert(class(finding));
    };
    for dir in dirs {
        let id = rules::key(&root.join(dir)).join("\\");
        let (finding, location) = junk::find(
            rules::embedded().unwrap(),
            rules::layout(&root),
            &id,
            SystemTime::now(),
        )
        .unwrap();
        check(&finding, Some(location));
    }
    for (_, findings, _) in removability_cases() {
        for finding in findings.iter().filter(|f| f.remediation.is_some()) {
            check(finding, None);
        }
    }
    assert_eq!(
        classes,
        BTreeSet::from([
            UNDOABLE,
            ADMIN_UNDOABLE,
            ADMIN_PERMANENT,
            NOT_YET,
            "now, permanent"
        ])
    );
}

#[test]
fn only_a_removable_finding_that_is_still_reported_is_selected() {
    let findings = driver_findings();
    let error = |id| select(&findings, Module::Drivers, id).unwrap_err().kind();
    assert_eq!(error("oem9.inf"), io::ErrorKind::NotFound);
    assert_eq!(error(""), io::ErrorKind::NotFound);
    assert_eq!(error("oem3.inf"), io::ErrorKind::InvalidInput);
    let selected = select(&findings, Module::Drivers, "oem1.inf").unwrap();
    assert_eq!(selected.rule, "driver.package.superseded");

    // Several findings can be about one root.
    let certs = certs::audit(
        &[RootCert {
            not_after: datetime!(2004-01-01 0:00 UTC),
            ..root(certs::Location::LocalMachine)
        }],
        Some(&trusting(&[])),
        datetime!(2026-01-01 0:00 UTC),
    );
    assert_eq!(certs.len(), 2);
    let id = format!("{ROOT_SHA256}@local_machine/registry");
    let selected = select(&certs, Module::Certs, &id).unwrap();
    assert!(selected.remediation.is_some());
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("decruft-remediate-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_plan(module: Module, reversible: bool) -> Plan {
    Plan {
        module,
        subject: "Test subject".into(),
        subject_id: "test".into(),
        summary: "Test removal".into(),
        steps: Vec::new(),
        reclaimable_bytes: None,
        requires_elevation: false,
        available: true,
        reversible,
    }
}

fn elevated_plan(module: Module, reversible: bool) -> Plan {
    Plan {
        requires_elevation: true,
        ..test_plan(module, reversible)
    }
}

#[cfg(windows)]
fn junk_rule() -> rules::Rule {
    let toml = "[[rule]]\nid = 't'\ntitle = 't'\ndescription = 'd'\ncategory = 'user'\n\
                paths = ['{temp}']\n";
    rules::load(toml).unwrap().remove(0)
}

/// A canonical folder holding one 10-byte file.
#[cfg(windows)]
fn junk_location(dir: &TempDir) -> (PathBuf, PathBuf) {
    let root = dir.0.join("location");
    fs::create_dir_all(&root).unwrap();
    let root = fs::canonicalize(root).unwrap();
    let file = root.join("old.bin");
    fs::write(&file, [0; 10]).unwrap();
    (root, file)
}

#[cfg(windows)]
#[test]
fn each_side_refuses_the_other_sides_removals_before_writing_anything() {
    let finding = select(&driver_findings(), Module::Drivers, "oem1.inf").unwrap();
    let plan = new_plan(&finding, steps(&finding));
    assert!(plan.requires_elevation && plan.available && !plan.reversible);
    assert_eq!(plan.reclaimable_bytes, Some(1));
    assert!(
        plan.steps
            .iter()
            .any(|step| step.contains("pnputil /delete-driver oem1.inf"))
    );

    let fixture = TempDir::new("elevated");
    let history = fixture.0.join("history");
    let roots = Roots::system();
    let refused = |plan: &Plan, removal, scope| {
        let error = execute(&history, plan, removal, scope, &roots)
            .unwrap_err()
            .error;
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    };
    // Rejected before the driver store is touched.
    refused(&plan, classify(&finding, None).unwrap(), Scope::User);

    let rule = junk_rule();
    let (root, file) = junk_location(&fixture);
    let junk = |machine| {
        Removal::Junk(Location {
            rule: &rule,
            path: root.clone(),
            machine,
            folders: rules::layout(&fixture.0),
        })
    };
    let user_plan = test_plan(Module::Junk, false);
    let machine_plan = elevated_plan(Module::Junk, false);
    // The unelevated side refuses machine-wide junk however it is asked ...
    refused(&machine_plan, junk(true), Scope::User);
    refused(&user_plan, junk(true), Scope::User);
    refused(&machine_plan, junk(false), Scope::User);
    // ... and the elevated side refuses everything the user can remove alone.
    refused(&user_plan, junk(false), Scope::Machine);
    refused(&machine_plan, junk(false), Scope::Machine);
    refused(&user_plan, junk(true), Scope::Machine);
    assert!(file.exists());
    assert!(!history.exists());
}

#[test]
fn junk_plans_say_the_removal_is_permanent() {
    let finding = Finding {
        module: Module::Junk,
        rule: "junk.thumbnail-cache",
        severity: Severity::Info,
        title: String::new(),
        subject: r"C:\Cache".into(),
        subject_id: r"c:\cache".into(),
        detail: String::new(),
        reclaimable_bytes: Some(2048),
        remediation: Some(Remediation {
            summary: "Permanently delete".into(),
            requires_elevation: false,
            available: true,
            reversible: false,
        }),
        evidence: serde_json::json!({
            "path": r"C:\Cache", "files": 3, "bytes": 2048,
            "file_names": ["thumbcache_*.db"], "min_age_hours": 24,
        }),
    };
    let plan = new_plan(&finding, steps(&finding));
    assert!(!plan.reversible && !plan.requires_elevation);
    assert_eq!(
        plan.steps[0],
        r"Permanently delete 3 file(s) (2.0 KB) in C:\Cache, only files directly in it named thumbcache_*.db, skipping files created or changed in the last 24 hours."
    );
    assert!(
        plan.steps
            .iter()
            .any(|step| step.contains("cannot be undone"))
    );
}

#[cfg(windows)]
#[test]
fn junk_removal_is_recorded_as_permanent_with_what_it_freed() {
    let fixture = TempDir::new("junk");
    let history = fixture.0.join("history");
    let rule = junk_rule();
    let (root, file) = junk_location(&fixture);
    let removal = Removal::Junk(Location {
        rule: &rule,
        path: root.clone(),
        machine: false,
        folders: rules::layout(&fixture.0),
    });
    let roots = Roots::system();
    let plan = test_plan(Module::Junk, false);
    let outcome = execute(&history, &plan, removal, Scope::User, &roots).unwrap();
    assert_eq!(outcome.freed_bytes, Some(10));
    assert!(outcome.errors.is_empty() && !outcome.reversible);
    assert_eq!(
        outcome.summary,
        "Permanently deleted 1 file(s) from this folder."
    );
    assert!(!file.exists() && root.exists());

    let records = history::list(&history).unwrap();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.id, outcome.id);
    assert_eq!((record.freed_bytes, record.reversible), (Some(10), false));
    assert_eq!(record.summary, outcome.summary);
    assert!(record.errors.is_empty());
    let entry = history::load(&history, &outcome.id).unwrap();
    assert_eq!(
        restore(&history, entry, &roots).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

/// The purge deletes the history folder itself, kept inside the junk location, so the record
/// cannot be updated afterwards.
#[cfg(windows)]
#[test]
fn a_removal_that_happened_is_reported_even_when_its_record_cannot_be_updated() {
    for (scope, machine, plan) in [
        (Scope::User, false, test_plan(Module::Junk, false)),
        (Scope::Machine, true, elevated_plan(Module::Junk, false)),
    ] {
        let fixture = TempDir::new(&format!("record-update-{machine}"));
        let rule = junk_rule();
        let (root, file) = junk_location(&fixture);
        let history = root.join("history");
        let removal = Removal::Junk(Location {
            rule: &rule,
            path: root.clone(),
            machine,
            folders: rules::layout(&fixture.0),
        });
        let outcome = execute(&history, &plan, removal, scope, &Roots::system()).unwrap();
        assert!(!file.exists());
        assert!(!history.exists());
        assert_eq!(outcome.errors.len(), 1, "{:?}", outcome.errors);
        assert!(outcome.errors[0].contains("history record could not be updated"));
    }
}

fn entry(time: OffsetDateTime, undo: Option<Undo>) -> Entry {
    Entry {
        record: Record {
            id: history::new_id(time),
            time,
            module: Module::Leftovers,
            subject: "Subject".into(),
            subject_id: r"HKCU\X".into(),
            summary: "Summary".into(),
            freed_bytes: None,
            reversible: undo.is_some(),
            undone: false,
            errors: Vec::new(),
        },
        undo,
    }
}

#[test]
fn history_round_trips_records_and_lists_them_newest_first() {
    let fixture = TempDir::new("history");
    let dir = &fixture.0;
    assert!(history::list(dir).unwrap().is_empty());

    let now = OffsetDateTime::now_utc();
    let older = entry(
        now - time::Duration::minutes(1),
        Some(Undo::Value {
            hive: Hive::CurrentUser,
            path: RUN_KEYS[0].into(),
            value: ValueData {
                name: "Old".into(),
                kind: 2,
                data: vec![0, 1, 255],
            },
        }),
    );
    let newer = entry(now, None);
    history::create(dir, &newer).unwrap();
    history::create(dir, &older).unwrap();
    assert_eq!(
        history::list(dir).unwrap(),
        [newer.record.clone(), older.record.clone()]
    );
    let loaded = history::load(dir, &older.record.id).unwrap();
    assert_eq!((&loaded.record, &loaded.undo), (&older.record, &older.undo));
    let text = fs::read_to_string(dir.join(format!("{}.json", newer.record.id))).unwrap();
    assert!(!text.contains("\"undo\""));
    assert!(text.contains(&format!("\"time\": \"{}-", now.year())));

    assert!(history::create(dir, &older).is_err());
    let mut undone = loaded;
    undone.record.undone = true;
    history::replace(dir, &undone).unwrap();
    assert!(history::list(dir).unwrap()[1].undone);

    for id in ["", "..", r"..\x", "../x", "a/b", ".hidden"] {
        let error = history::load(dir, id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{id}");
    }
    fs::write(dir.join("broken.json"), "{").unwrap();
    assert!(history::list(dir).is_err());
}

#[test]
fn only_ids_of_the_exact_generated_form_are_accepted() {
    let id = history::new_id(OffsetDateTime::now_utc());
    assert!(is_history_id(&id), "{id}");
    let upper = id.to_uppercase();
    let short = &id[..id.len() - 1];
    let longer = format!("{id}0");
    let json = format!("{id}.json");
    let dotted = id.replacen('T', ".", 1);
    for bad in [
        "",
        "CON",
        "con",
        "NUL",
        "COM1",
        "LPT1",
        "AUX",
        "PRN",
        "CONIN$",
        "con.json",
        ".",
        "..",
        r"..\x",
        "../x",
        "a/b",
        ".hidden",
        r"C:\x",
        r"\\?\C:\x",
        "x\0y",
        upper.as_str(),
        short,
        longer.as_str(),
        json.as_str(),
        dotted.as_str(),
    ] {
        assert!(!is_history_id(bad), "{bad:?}");
        let error = history::load(std::path::Path::new("."), bad).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
    }
}

#[test]
fn ids_sort_by_time_and_do_not_collide() {
    let now = OffsetDateTime::now_utc();
    let ids: HashSet<String> = (0..1000).map(|_| history::new_id(now)).collect();
    assert_eq!(ids.len(), 1000);
    let later = now + time::Duration::microseconds(1);
    assert!(ids.iter().all(|id| *id < history::new_id(later)));
}

#[cfg(windows)]
mod registry_tests {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, REG_SZ, RegDeleteKeyW, RegSetKeySecurity, RegSetValueExW,
    };
    use windows::core::{HSTRING, w};
    use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, Type};

    use super::*;

    fn user(path: &str) -> Removal<'static> {
        Removal::Key {
            hive: Hive::CurrentUser,
            path: path.into(),
        }
    }

    fn user_value(key: &str, name: &str) -> Removal<'static> {
        Removal::Value {
            hive: Hive::CurrentUser,
            key: key.into(),
            name: name.into(),
        }
    }

    fn run(dir: &Path, plan: &Plan, removal: Removal) -> io::Result<Outcome> {
        execute(dir, plan, removal, Scope::User, &Roots::system()).map_err(|failure| failure.error)
    }

    fn undo_from(dir: &Path, id: &str) -> io::Result<()> {
        restore(dir, history::load(dir, id).unwrap(), &Roots::system())
    }

    /// `HKCU\Software\DecruftTest\<pid>-<name>`, deleted on drop with the parent once empty.
    struct TestKey(String);

    impl TestKey {
        fn new(name: &str) -> Self {
            let path = format!(r"Software\DecruftTest\{}-{name}", std::process::id());
            let _ = CURRENT_USER.remove_tree(&path);
            CURRENT_USER.create(&path).unwrap();
            TestKey(path)
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = CURRENT_USER.remove_tree(&self.0);
            // Fails while other tests still have keys in it.
            let _ = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, w!(r"Software\DecruftTest")) };
        }
    }

    /// Denies deleting the key until dropped.
    struct DenyDelete(String);

    impl DenyDelete {
        fn new(path: &str) -> Self {
            set_dacl(path, "D:(D;;SD;;;WD)(A;;KA;;;WD)");
            DenyDelete(path.into())
        }
    }

    impl Drop for DenyDelete {
        fn drop(&mut self) {
            set_dacl(&self.0, "D:(A;;KA;;;WD)");
        }
    }

    fn set_dacl(path: &str, sddl: &str) {
        const WRITE_DAC: u32 = 0x0004_0000;
        let key = CURRENT_USER.options().access(WRITE_DAC).open(path).unwrap();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
            .unwrap();
            let result =
                RegSetKeySecurity(HKEY(key.as_raw()), DACL_SECURITY_INFORMATION, descriptor);
            LocalFree(Some(HLOCAL(descriptor.0)));
            result.ok().unwrap();
        }
    }

    /// Values of every common type, including ones no API would write, and nested subkeys.
    fn fill(path: &str) {
        let key = CURRENT_USER.create(path).unwrap();
        key.set_string("", "default").unwrap();
        key.set_string("DisplayName", "Gone App ☃").unwrap();
        key.set_expand_string("InstallLocation", r"%ProgramFiles%\Gone")
            .unwrap();
        key.set_u32("EstimatedSize", 0xDEAD_BEEF).unwrap();
        key.set_u64("Big", u64::MAX - 1).unwrap();
        key.set_bytes("Blob", Type::Bytes, &[0, 1, 2, 255]).unwrap();
        key.set_multi_string("List", &["a", "b c"]).unwrap();
        // String data without its terminating NUL, which `set_bytes` refuses to write.
        unsafe {
            RegSetValueExW(
                HKEY(key.as_raw()),
                w!("Unterminated"),
                None,
                REG_SZ,
                Some(&[0x41]),
            )
        }
        .ok()
        .unwrap();
        key.set_bytes("Nothing", Type::Other(0), &[]).unwrap();
        key.create("Nested")
            .unwrap()
            .set_string("Level", "1")
            .unwrap();
        key.create(r"Nested\Deeper")
            .unwrap()
            .set_u32("Level", 2)
            .unwrap();
    }

    #[test]
    fn deleted_key_is_restored_byte_for_byte_and_only_once() {
        let base = TestKey::new("key");
        let path = format!(r"{}\Entry", base.0);
        fill(&path);
        let before = registry::read_key(CURRENT_USER, &path).unwrap();
        assert_eq!(before.values.len(), 9);
        assert_eq!(before.subkeys[0].subkeys[0].name, "Deeper");

        let fixture = TempDir::new("undo-key");
        let dir = &fixture.0;
        let outcome = run(dir, &test_plan(Module::Leftovers, true), user(&path)).unwrap();
        assert!(outcome.reversible && outcome.errors.is_empty());
        let gone = registry::read_key(CURRENT_USER, &path).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound);
        let entry = history::load(dir, &outcome.id).unwrap();
        assert_eq!(
            entry.undo,
            Some(Undo::Key {
                hive: Hive::CurrentUser,
                path: path.clone(),
                key: before.clone()
            })
        );

        restore(dir, entry, &Roots::system()).unwrap();
        assert_eq!(registry::read_key(CURRENT_USER, &path).unwrap(), before);
        assert!(history::list(dir).unwrap()[0].undone);
        let again = undo_from(dir, &outcome.id).unwrap_err();
        assert!(again.to_string().contains("already been undone"), "{again}");
    }

    #[test]
    fn deleted_value_is_restored_exactly_and_its_neighbours_are_untouched() {
        let base = TestKey::new("value");
        let key = CURRENT_USER.create(&base.0).unwrap();
        key.set_expand_string("Old App", r#""%LOCALAPPDATA%\Old\old.exe" /background"#)
            .unwrap();
        key.set_string("Other", "kept").unwrap();
        let before = registry::read_key(CURRENT_USER, &base.0).unwrap();

        let fixture = TempDir::new("undo-value");
        let dir = &fixture.0;
        let removal = user_value(&base.0, "Old App");
        let outcome = run(dir, &test_plan(Module::Leftovers, true), removal).unwrap();
        assert!(key.get_value("Old App").is_err());
        assert_eq!(key.get_string("Other").unwrap(), "kept");

        undo_from(dir, &outcome.id).unwrap();
        // A restored value is listed last; its name, type and bytes are what they were.
        let by_name = |mut key: KeyData| {
            key.values.sort_by(|a, b| a.name.cmp(&b.name));
            key
        };
        assert_eq!(
            by_name(registry::read_key(CURRENT_USER, &base.0).unwrap()),
            by_name(before)
        );
        assert!(undo_from(dir, &outcome.id).is_err());
    }

    #[test]
    fn undo_refuses_to_overwrite_what_was_created_since() {
        let base = TestKey::new("recreated");
        let path = format!(r"{}\Entry", base.0);
        fill(&path);
        CURRENT_USER
            .create(&base.0)
            .unwrap()
            .set_string("Old App", "old")
            .unwrap();
        let fixture = TempDir::new("recreated");
        let dir = &fixture.0;
        let plan = test_plan(Module::Leftovers, true);
        let key = run(dir, &plan, user(&path)).unwrap();
        let value = run(dir, &plan, user_value(&base.0, "Old App")).unwrap();

        CURRENT_USER
            .create(&path)
            .unwrap()
            .set_string("New", "x")
            .unwrap();
        CURRENT_USER
            .create(&base.0)
            .unwrap()
            .set_string("Old App", "new")
            .unwrap();
        for outcome in [&key, &value] {
            let error = undo_from(dir, &outcome.id).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        }
        let recreated = registry::read_key(CURRENT_USER, &path).unwrap();
        assert_eq!(recreated.values.len(), 1);
        assert!(recreated.subkeys.is_empty());
        let base_key = CURRENT_USER.open(&base.0).unwrap();
        assert_eq!(base_key.get_string("Old App").unwrap(), "new");
        assert!(history::list(dir).unwrap().iter().all(|r| !r.undone));
    }

    #[test]
    fn the_record_is_on_disk_before_anything_is_deleted() {
        let base = TestKey::new("locked");
        let path = format!(r"{}\Entry", base.0);
        fill(&path);
        let before = registry::read_key(CURRENT_USER, &path).unwrap();
        let _deny = DenyDelete::new(&path);

        let fixture = TempDir::new("record-first");
        let dir = &fixture.0;
        let error = run(dir, &test_plan(Module::Leftovers, true), user(&path)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(registry::read_key(CURRENT_USER, &path).unwrap(), before);

        let records = history::list(dir).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].errors, [error.to_string()]);
        let entry = history::load(dir, &records[0].id).unwrap();
        assert_eq!(
            entry.undo,
            Some(Undo::Key {
                hive: Hive::CurrentUser,
                path: path.clone(),
                key: before
            })
        );
        // Undoing a removal that did not happen finds the key still there.
        let undo = restore(dir, entry, &Roots::system()).unwrap_err();
        assert_eq!(undo.kind(), io::ErrorKind::AlreadyExists);
    }

    /// A volatile registry link `<parent>\<name>` to the HKCU path `target`, deleted on drop.
    struct Link(Key);

    impl Link {
        fn new(parent: &str, name: &str, target: &str) -> Self {
            use windows::Win32::System::Registry::{
                KEY_ALL_ACCESS, KEY_CREATE_LINK, REG_LINK, REG_OPTION_CREATE_LINK,
                REG_OPTION_VOLATILE, RegCreateKeyExW,
            };
            let output = std::process::Command::new("whoami")
                .args(["/user", "/fo", "csv", "/nh"])
                .output()
                .unwrap();
            let output = String::from_utf8(output.stdout).unwrap();
            let sid = output.trim().rsplit(',').next().unwrap().trim_matches('"');
            assert!(sid.starts_with("S-1-"), "{output}");
            let target = format!(r"\REGISTRY\USER\{sid}\{target}");
            let parent = CURRENT_USER.create(parent).unwrap();
            let mut handle = HKEY::default();
            unsafe {
                RegCreateKeyExW(
                    HKEY(parent.as_raw()),
                    &HSTRING::from(name),
                    None,
                    None,
                    REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE,
                    KEY_ALL_ACCESS | KEY_CREATE_LINK,
                    None,
                    &mut handle,
                    None,
                )
                .ok()
                .unwrap();
                let link = Link(Key::from_raw(handle.0));
                let bytes: Vec<u8> = target.encode_utf16().flat_map(u16::to_le_bytes).collect();
                RegSetValueExW(
                    handle,
                    w!("SymbolicLinkValue"),
                    None,
                    REG_LINK,
                    Some(&bytes),
                )
                .ok()
                .unwrap();
                link
            }
        }
    }

    impl Drop for Link {
        fn drop(&mut self) {
            // Deleting by name would follow the link; only this handle deletes the link itself.
            let status = unsafe {
                windows::Wdk::System::Registry::NtDeleteKey(windows::Win32::Foundation::HANDLE(
                    self.0.as_raw(),
                ))
            };
            assert!(status.is_ok(), "{status:?}");
        }
    }

    #[test]
    fn registry_links_are_refused_before_anything_is_recorded_or_deleted() {
        let base = TestKey::new("link");
        let target = format!(r"{}\Target", base.0);
        CURRENT_USER
            .create(&target)
            .unwrap()
            .set_u32("Precious", 1)
            .unwrap();
        let entry = format!(r"{}\Entry", base.0);
        CURRENT_USER.create(&entry).unwrap();
        let _inside = Link::new(&entry, "Sub", &target);
        let _on_the_way = Link::new(&base.0, "Via", &target);
        assert_eq!(
            CURRENT_USER
                .open(format!(r"{}\Via", base.0))
                .unwrap()
                .get_u32("Precious")
                .unwrap(),
            1,
            "the links resolve"
        );

        let fixture = TempDir::new("links");
        let plan = test_plan(Module::Leftovers, true);
        let via = format!(r"{}\Via", base.0);
        let removals = [user(&entry), user(&via), user_value(&via, "Precious")];
        for removal in removals {
            let error = run(&fixture.0, &plan, removal).unwrap_err();
            assert!(error.to_string().contains("registry link"), "{error}");
        }
        assert!(!fixture.0.exists());
        let kept = CURRENT_USER.open(&target).unwrap();
        assert_eq!(kept.get_u32("Precious").unwrap(), 1);
        assert!(CURRENT_USER.open(&entry).is_ok());
    }

    /// Runs the real scanners, which only read.
    #[test]
    fn planning_a_subject_that_no_longer_applies_fails() {
        let long = "x".repeat(300);
        for (module, id) in [
            (Module::Leftovers, format!("{USER_APP}-DecruftTest-none")),
            (Module::Junk, r"c:\decruft-test-none".into()),
            // Hostile ids: never reported, so refused before anything is derived from them.
            (Module::Leftovers, format!(r"{MACHINE_APP}\..\..\Run")),
            (Module::Leftovers, format!(r"{MACHINE_APP}\")),
            (Module::Leftovers, format!("{MACHINE_APP}\0Run")),
            (Module::Leftovers, MACHINE_APP.to_lowercase()),
            (
                Module::Leftovers,
                format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{long}"),
            ),
            (
                Module::Leftovers,
                r"HKLM\SYSTEM\CurrentControlSet\Services\DecruftTest".into(),
            ),
            (
                Module::Leftovers,
                r"HKU\.DEFAULT\Software\DecruftTest".into(),
            ),
            (Module::Junk, r"c:\windows\temp\..\system32".into()),
            (Module::Junk, r"c:\windows\temp\".into()),
            (
                Module::Certs,
                format!("{ROOT_SHA256}@local_machine/group_policy"),
            ),
            (Module::Certs, r"..\..\Root".into()),
            (Module::Drivers, "oem999999.inf".into()),
            (Module::Drivers, r"C:\Windows\INF\oem1.inf".into()),
        ] {
            let error = plan(module, &id).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
            assert!(error.to_string().contains("no longer applies"));
        }
    }

    /// `HKCU\Software\DecruftTest\<pid>-<name>` opened as a stand-in hive.
    fn hive(name: &str) -> (TestKey, Key) {
        let base = TestKey::new(name);
        let key = CURRENT_USER.create(&base.0).unwrap();
        (base, key)
    }

    fn no_certs(_: Origin) -> io::Result<certs::windows::Store> {
        Err(io::Error::other("no certificate store in this test"))
    }

    fn no_classes() -> io::Result<Key> {
        Err(io::Error::other("no classes hive in this test"))
    }

    fn unannounced() {}

    /// Stand-in hives, with no certificate store and no user classes, telling nobody about
    /// environment changes.
    fn roots<'a>(user: &'a Key, machine: &'a Key) -> Roots<'a> {
        Roots {
            user,
            machine,
            user_classes: &no_classes,
            cert_store: &no_certs,
            environment_changed: &unannounced,
        }
    }

    #[test]
    fn machine_registry_removals_act_on_the_machine_hive_and_undo_only_from_the_elevated_side() {
        let (_user_base, user) = hive("machine-user");
        let (machine_base, machine) = hive("machine");
        let entry = format!(r"{}\Gone", UNINSTALL_KEYS[1]);
        fill(&format!(r"{}\{entry}", machine_base.0));
        machine
            .create(RUN_KEYS[2])
            .unwrap()
            .set_string("Old", "old.exe")
            .unwrap();
        let roots = roots(&user, &machine);
        let before = registry::read_key(&machine, &entry).unwrap();
        let fixture = TempDir::new("machine-registry");
        let dir = &fixture.0;
        let plan = elevated_plan(Module::Leftovers, true);
        let removals = [
            Removal::Key {
                hive: Hive::LocalMachine,
                path: entry.clone(),
            },
            Removal::Value {
                hive: Hive::LocalMachine,
                key: RUN_KEYS[2].into(),
                name: "Old".into(),
            },
        ];
        let outcomes: Vec<Outcome> = removals
            .into_iter()
            .map(|removal| execute(dir, &plan, removal, Scope::Machine, &roots).unwrap())
            .collect();
        assert_eq!(
            registry::read_key(&machine, &entry).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(machine.open(RUN_KEYS[2]).unwrap().get_value("Old").is_err());
        assert_eq!(
            outcomes[0].summary,
            format!(r"Deleted the registry key HKLM\{entry} and everything in it.")
        );
        let text = fs::read_to_string(dir.join(format!("{}.json", outcomes[0].id))).unwrap();
        assert!(text.contains(r#""hive": "local_machine""#), "{text}");

        for outcome in &outcomes {
            let error = undo_in(dir, Scope::User, &roots, &outcome.id).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        }
        for outcome in &outcomes {
            undo_in(dir, Scope::Machine, &roots, &outcome.id).unwrap();
        }
        assert_eq!(registry::read_key(&machine, &entry).unwrap(), before);
        let run = machine.open(RUN_KEYS[2]).unwrap();
        assert_eq!(run.get_string("Old").unwrap(), "old.exe");
        assert_eq!(user.keys().unwrap().count(), 0);
    }

    /// A batch on the elevated side, against a stand-in machine hive and findings standing in for
    /// its one scan.
    #[test]
    fn a_batch_removes_only_the_named_subjects_and_records_and_undoes_each_on_its_own() {
        let (_user_base, user) = hive("batch-user");
        let (machine_base, machine) = hive("batch");
        let path = |name: &str| format!(r"{}\{name}", UNINSTALL_KEYS[0]);
        let id = |name: &str| format!(r"HKLM\{}", path(name));
        let names = ["Kept", "A", "Gone", "Locked", "B", "C"];
        for name in names {
            fill(&format!(r"{}\{}", machine_base.0, path(name)));
        }
        let before = registry::read_key(&machine, &path("A")).unwrap();
        let mut findings: Vec<Finding> = (names.iter())
            .map(|name| finding("leftover.app.gone", &id(name), true))
            .collect();
        let mut plain = finding("leftover.app.folder-missing", &id("Plain"), true);
        plain.remediation = None;
        findings.push(plain);
        findings.push(finding(
            "leftover.task.target-missing",
            r"\DecruftTask",
            true,
        ));
        let _deny = DenyDelete::new(&format!(r"{}\{}", machine_base.0, path("Locked")));
        let roots = roots(&user, &machine);
        let fixture = TempDir::new("batch");
        let dir = &fixture.0;
        let ids: Vec<String> = vec![
            id("A"),
            id("Gone"),
            id("Plain"),
            r"\DecruftTask".into(),
            id("Locked"),
            id("NeverReported"),
            id("B"),
            id("C"),
        ];
        let results = apply_each(dir, Scope::Machine, &roots, Module::Leftovers, &ids, || {
            // Gone between the scan and its removal.
            machine.remove_tree(path("Gone")).unwrap();
            Ok(findings)
        })
        .unwrap();

        let failed = |i: usize| results[i].as_ref().unwrap_err();
        let removed = |i: usize| results[i].as_ref().unwrap();
        assert_eq!(results.len(), ids.len());
        for (i, kind) in [
            (1, io::ErrorKind::NotFound),
            (2, io::ErrorKind::InvalidInput),
            (3, io::ErrorKind::InvalidInput),
            (5, io::ErrorKind::NotFound),
        ] {
            assert_eq!(failed(i).error.kind(), kind, "{}", failed(i).error);
            assert_eq!(failed(i).record, None);
        }
        assert_eq!(failed(4).error.kind(), io::ErrorKind::PermissionDenied);
        let locked = failed(4).record.clone().unwrap();
        assert!(registry::read_key(&machine, &path("Locked")).is_ok());
        assert!(registry::read_key(&machine, &path("Kept")).is_ok());
        for name in ["A", "B", "C", "Gone"] {
            let gone = registry::read_key(&machine, &path(name)).unwrap_err();
            assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{name}");
        }
        assert_eq!(user.keys().unwrap().count(), 0);

        let mut recorded: Vec<String> = (history::list(dir).unwrap().into_iter())
            .map(|record| record.id)
            .collect();
        recorded.sort();
        let mut expected = vec![
            removed(0).id.clone(),
            locked,
            removed(6).id.clone(),
            removed(7).id.clone(),
        ];
        expected.sort();
        assert_eq!(recorded, expected);
        assert!([0, 6, 7].iter().all(|&i| removed(i).reversible));

        undo_in(dir, Scope::Machine, &roots, &removed(6).id).unwrap();
        assert!(registry::read_key(&machine, &path("B")).is_ok());
        assert!(registry::read_key(&machine, &path("C")).is_err());
        undo_in(dir, Scope::Machine, &roots, &removed(0).id).unwrap();
        assert_eq!(registry::read_key(&machine, &path("A")).unwrap(), before);
        let undone: Vec<bool> = (history::list(dir).unwrap().iter())
            .filter(|record| [&removed(0).id, &removed(6).id].contains(&&record.id))
            .map(|record| record.undone)
            .collect();
        assert_eq!(undone, [true, true]);
        assert!(registry::read_key(&machine, &path("C")).is_err());
    }

    #[test]
    fn a_batch_naming_a_subject_twice_is_refused_before_the_scan() {
        let (_base, machine) = hive("batch-twice");
        let roots = roots(&machine, &machine);
        let fixture = TempDir::new("batch-twice");
        let ids = [r"HKLM\x".to_string(), r"HKLM\y".into(), r"HKLM\x".into()];
        let error = apply_each(
            &fixture.0,
            Scope::Machine,
            &roots,
            Module::Leftovers,
            &ids,
            || panic!("scanned"),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert!(!fixture.0.exists());
    }

    #[test]
    fn deleting_a_key_never_follows_a_link_planted_inside_it_and_deletes_nothing() {
        let base = TestKey::new("delete-link");
        let target = format!(r"{}\Target", base.0);
        CURRENT_USER
            .create(format!(r"{target}\Child"))
            .unwrap()
            .set_u32("Precious", 1)
            .unwrap();
        let entry = format!(r"{}\Entry", base.0);
        CURRENT_USER.create(format!(r"{entry}\A")).unwrap();
        let _link = Link::new(&entry, "Sub", &target);

        let error = registry::delete_key(CURRENT_USER, &entry).unwrap_err();
        assert!(error.to_string().contains("registry link"), "{error}");
        let child = CURRENT_USER.open(format!(r"{target}\Child")).unwrap();
        assert_eq!(child.get_u32("Precious").unwrap(), 1);
        assert!(CURRENT_USER.open(format!(r"{entry}\A")).is_ok());
    }

    #[test]
    fn a_restore_that_fails_part_way_leaves_nothing_behind() {
        let base = TestKey::new("restore-fails");
        let path = format!(r"{}\Entry", base.0);
        let value = ValueData {
            name: "Kept".into(),
            kind: 1,
            data: Vec::new(),
        };
        let key = |name: &str, subkeys| KeyData {
            name: name.into(),
            values: vec![value.clone()],
            subkeys,
        };
        // A saved key named "" cannot be created; by then the levels above it exist.
        let broken = key("Entry", vec![key("Ok", vec![key("", Vec::new())])]);
        let error = registry::restore_key(CURRENT_USER, &path, &broken).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert!(CURRENT_USER.open(&path).is_err());
        assert!(
            CURRENT_USER
                .open(&base.0)
                .unwrap()
                .keys()
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn a_subkey_that_may_not_be_deleted_fails_the_delete_before_anything_goes() {
        let base = TestKey::new("deep-deny");
        let path = format!(r"{}\Entry", base.0);
        fill(&path);
        let before = registry::read_key(CURRENT_USER, &path).unwrap();
        let _deny = DenyDelete::new(&format!(r"{path}\Nested\Deeper"));
        let error = registry::delete_key(CURRENT_USER, &path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(registry::read_key(CURRENT_USER, &path).unwrap(), before);
    }

    #[test]
    fn undo_reads_only_records_of_its_own_history_and_side() {
        let (_base, machine) = hive("undo-ids");
        let roots = roots(&machine, &machine);
        let fixture = TempDir::new("undo-ids");
        let (machine_dir, user_dir) = (fixture.0.join("machine"), fixture.0.join("user"));
        let crafted = |undo: Undo| entry(OffsetDateTime::now_utc(), Some(undo));
        let value = ValueData {
            name: "X".into(),
            kind: 1,
            data: Vec::new(),
        };
        let records = [
            crafted(Undo::Key {
                hive: Hive::LocalMachine,
                path: r"SYSTEM\CurrentControlSet\Services\DecruftTest".into(),
                key: KeyData {
                    name: "DecruftTest".into(),
                    values: Vec::new(),
                    subkeys: Vec::new(),
                },
            }),
            crafted(Undo::Value {
                hive: Hive::CurrentUser,
                path: RUN_KEYS[0].into(),
                value: value.clone(),
            }),
            crafted(Undo::Value {
                hive: Hive::LocalMachine,
                path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices".into(),
                value,
            }),
            crafted(Undo::Cert {
                origin: Origin::GroupPolicy,
                sha256: ROOT_SHA256.into(),
                element: Vec::new(),
            }),
        ];
        for record in &records {
            history::create(&machine_dir, record).unwrap();
            let error = undo_in(&machine_dir, Scope::Machine, &roots, &record.record.id);
            assert_eq!(
                error.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "{:?}",
                record.undo
            );
        }
        // A record in another folder, such as the user's history, is not in this one.
        let user_record = crafted(Undo::Value {
            hive: Hive::LocalMachine,
            path: RUN_KEYS[2].into(),
            value: ValueData {
                name: "Planted".into(),
                kind: 1,
                data: Vec::new(),
            },
        });
        history::create(&user_dir, &user_record).unwrap();
        let error = undo_in(&machine_dir, Scope::Machine, &roots, &user_record.record.id);
        assert_eq!(error.unwrap_err().kind(), io::ErrorKind::NotFound);
        for id in [
            "",
            "..",
            r"..\user\x",
            "../user/x",
            r"C:\Windows\x",
            r"\\server\share\x",
            "x\0y",
            ".hidden",
        ] {
            let error = undo_in(&machine_dir, Scope::Machine, &roots, id).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{id:?}");
        }
        assert_eq!(machine.keys().unwrap().count(), 0);
        assert!(machine.open(RUN_KEYS[2]).is_err());
    }

    /// The environment key of `hive` below a stand-in root, which for HKLM says that the current
    /// control set is `ControlSet007`.
    fn environment_in(root: &Key, hive: Hive) -> String {
        if hive == Hive::LocalMachine {
            root.create(r"SYSTEM\Select")
                .unwrap()
                .set_u32("Current", 7)
                .unwrap();
        }
        environment(hive)
            .unwrap()
            .replace("CurrentControlSet", "ControlSet007")
    }

    /// Sets `<root>\<environment key of hive>\Path` to `text` with the given type, NUL-terminated.
    fn set_path(root: &Key, hive: Hive, kind: Type, text: &str) {
        let key = root.create(environment_in(root, hive)).unwrap();
        let data: Vec<u8> = (text.encode_utf16().chain([0]))
            .flat_map(u16::to_le_bytes)
            .collect();
        key.set_bytes(PATH_VALUE, kind, &data).unwrap();
    }

    fn path_of(root: &Key, hive: Hive) -> ValueData {
        registry::read_value(root, &environment_in(root, hive), PATH_VALUE).unwrap()
    }

    fn text_of(value: &ValueData) -> String {
        let wide: Vec<u16> = (value.data.chunks_exact(2))
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&wide)
            .unwrap()
            .trim_end_matches('\0')
            .into()
    }

    fn path_entry(hive: Hive, entry: &str) -> Removal<'static> {
        Removal::PathEntry {
            hive,
            entry: entry.into(),
        }
    }

    const PATH: &str = r#"%SystemRoot%\system32;"C:\Program Files\Kept";;D:\DecruftGone;C:\Kept;"#;
    const WITHOUT: &str = r#"%SystemRoot%\system32;"C:\Program Files\Kept";;C:\Kept;"#;

    #[test]
    fn a_path_entry_is_removed_alone_and_put_back_byte_for_byte() {
        let (_user_base, user) = hive("path-user");
        let (_machine_base, machine) = hive("path-machine");
        for kind in [Type::ExpandString, Type::String] {
            set_path(&user, Hive::CurrentUser, kind, PATH);
            let before = path_of(&user, Hive::CurrentUser);
            let announced = std::cell::Cell::new(0);
            let announce = || announced.set(announced.get() + 1);
            let roots = Roots {
                environment_changed: &announce,
                ..roots(&user, &machine)
            };
            let fixture = TempDir::new("path");
            let dir = &fixture.0;
            let plan = test_plan(Module::Leftovers, true);
            let removal = path_entry(Hive::CurrentUser, r"D:\DecruftGone");
            let outcome = execute(dir, &plan, removal, Scope::User, &roots).unwrap();
            assert!(outcome.reversible && outcome.errors.is_empty());
            assert_eq!(
                outcome.summary,
                r"Removed the entry `D:\DecruftGone` from the PATH in HKCU\Environment."
            );
            let after = path_of(&user, Hive::CurrentUser);
            assert_eq!(
                (after.kind, text_of(&after).as_str()),
                (before.kind, WITHOUT)
            );
            assert_eq!(announced.get(), 1);
            let entry = history::load(dir, &outcome.id).unwrap();
            assert_eq!(
                entry.undo,
                Some(Undo::PathEntry {
                    hive: Hive::CurrentUser,
                    entry: r"D:\DecruftGone".into(),
                    index: 3,
                })
            );

            undo_in(dir, Scope::User, &roots, &outcome.id).unwrap();
            assert_eq!(path_of(&user, Hive::CurrentUser), before);
            assert_eq!(announced.get(), 2);
            let again = undo_in(dir, Scope::User, &roots, &outcome.id).unwrap_err();
            assert!(again.to_string().contains("already been undone"), "{again}");
        }
        assert_eq!(machine.keys().unwrap().count(), 0);
    }

    #[test]
    fn undoing_a_path_removal_keeps_what_others_changed_since() {
        let (_base, user) = hive("path-since");
        let roots = roots(&user, &user);
        let fixture = TempDir::new("path-since");
        let dir = &fixture.0;
        let plan = test_plan(Module::Leftovers, true);
        set_path(&user, Hive::CurrentUser, Type::ExpandString, PATH);
        let removal = path_entry(Hive::CurrentUser, r"D:\DecruftGone");
        let outcome = execute(dir, &plan, removal, Scope::User, &roots).unwrap();

        // An installer appends an entry in the meantime.
        set_path(
            &user,
            Hive::CurrentUser,
            Type::ExpandString,
            &format!(r"{WITHOUT}C:\Appended"),
        );
        undo_in(dir, Scope::User, &roots, &outcome.id).unwrap();
        let restored = path_of(&user, Hive::CurrentUser);
        assert_eq!(restored.kind, 2);
        assert_eq!(text_of(&restored), format!(r"{PATH}C:\Appended"));

        // Put back by someone else since: refused, nothing written twice.
        let outcome = execute(
            dir,
            &plan,
            path_entry(Hive::CurrentUser, r"D:\DecruftGone"),
            Scope::User,
            &roots,
        )
        .unwrap();
        set_path(&user, Hive::CurrentUser, Type::ExpandString, PATH);
        let error = undo_in(dir, Scope::User, &roots, &outcome.id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert_eq!(text_of(&path_of(&user, Hive::CurrentUser)), PATH);
    }

    #[test]
    fn an_ambiguous_or_vanished_path_entry_is_refused_before_anything_is_recorded() {
        let (_base, user) = hive("path-refused");
        let roots = roots(&user, &user);
        let fixture = TempDir::new("path-refused");
        let plan = test_plan(Module::Leftovers, true);
        let twice = r"D:\DecruftGone;C:\Kept;D:\DecruftGone";
        for (value, kind) in [
            (twice, io::ErrorKind::InvalidInput),
            (r"C:\Kept;d:\decruftgone", io::ErrorKind::NotFound),
        ] {
            set_path(&user, Hive::CurrentUser, Type::ExpandString, value);
            let removal = path_entry(Hive::CurrentUser, r"D:\DecruftGone");
            let error = execute(&fixture.0, &plan, removal, Scope::User, &roots)
                .unwrap_err()
                .error;
            assert_eq!(error.kind(), kind, "{error}");
            assert_eq!(text_of(&path_of(&user, Hive::CurrentUser)), value);
        }
        let key = user
            .create(environment(Hive::CurrentUser).unwrap())
            .unwrap();
        key.set_u32(PATH_VALUE, 1).unwrap();
        let removal = path_entry(Hive::CurrentUser, r"D:\DecruftGone");
        let error = execute(&fixture.0, &plan, removal, Scope::User, &roots)
            .unwrap_err()
            .error;
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(!fixture.0.exists());
    }

    #[test]
    fn a_value_that_changed_since_it_was_read_is_not_written() {
        let (base, user) = hive("path-changed");
        set_path(&user, Hive::CurrentUser, Type::ExpandString, PATH);
        let read = path_of(&user, Hive::CurrentUser);
        set_path(&user, Hive::CurrentUser, Type::ExpandString, WITHOUT);
        let changed = path_of(&user, Hive::CurrentUser);
        let key = format!(r"{}\{}", base.0, environment(Hive::CurrentUser).unwrap());
        let error = registry::replace_value(CURRENT_USER, &key, &read, Vec::new()).unwrap_err();
        assert!(
            error.to_string().contains("changed since it was read"),
            "{error}"
        );
        assert_eq!(path_of(&user, Hive::CurrentUser), changed);
    }

    #[test]
    fn the_system_path_is_edited_only_by_the_elevated_side() {
        let (_user_base, user) = hive("system-path-user");
        let (_machine_base, machine) = hive("system-path");
        set_path(&machine, Hive::LocalMachine, Type::ExpandString, PATH);
        let before = path_of(&machine, Hive::LocalMachine);
        let roots = roots(&user, &machine);
        let fixture = TempDir::new("system-path");
        let dir = &fixture.0;
        let entry = r"D:\DecruftGone";
        let refused = execute(
            dir,
            &test_plan(Module::Leftovers, true),
            path_entry(Hive::LocalMachine, entry),
            Scope::User,
            &roots,
        );
        assert_eq!(
            refused.unwrap_err().error.kind(),
            io::ErrorKind::PermissionDenied
        );
        let plan = elevated_plan(Module::Leftovers, true);
        let removal = path_entry(Hive::LocalMachine, entry);
        let outcome = execute(dir, &plan, removal, Scope::Machine, &roots).unwrap();
        assert_eq!(text_of(&path_of(&machine, Hive::LocalMachine)), WITHOUT);
        let error = undo_in(dir, Scope::User, &roots, &outcome.id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        undo_in(dir, Scope::Machine, &roots, &outcome.id).unwrap();
        assert_eq!(path_of(&machine, Hive::LocalMachine), before);
        assert_eq!(user.keys().unwrap().count(), 0);
    }

    #[test]
    fn a_shell_handler_key_is_deleted_and_restored_in_the_hive_it_lives_in() {
        let (_user_base, user) = hive("shell-user");
        let (machine_base, machine) = hive("shell-machine");
        let (classes_base, classes) = hive("shell-classes");
        let handler = r"Directory\Background\shellex\ContextMenuHandlers\Gone";
        let fill_handler = |root: &Key, path: &str| {
            let key = root.create(path).unwrap();
            key.set_string("", "{53D2405C-48AB-4C8A-8F59-CE0610F13BBC}")
                .unwrap();
            root.create(path.replace("Gone", "Kept"))
                .unwrap()
                .set_string("", "{00000000-0000-0000-0000-000000000001}")
                .unwrap();
        };
        let machine_handler = format!(r"{MACHINE_CLASSES}{handler}");
        fill_handler(&machine, &machine_handler);
        fill_handler(&classes, handler);
        let open_classes = || Ok(CURRENT_USER.open(&classes_base.0)?);
        let roots = Roots {
            user_classes: &open_classes,
            ..roots(&user, &machine)
        };
        let fixture = TempDir::new("shell");
        let dir = &fixture.0;
        for (hive, root, path, scope, plan) in [
            (
                Hive::UserClasses,
                &classes,
                handler.to_string(),
                Scope::User,
                test_plan(Module::Leftovers, true),
            ),
            (
                Hive::LocalMachine,
                &machine,
                machine_handler.clone(),
                Scope::Machine,
                elevated_plan(Module::Leftovers, true),
            ),
        ] {
            let before = registry::read_key(root, &path).unwrap();
            let removal = Removal::Key {
                hive,
                path: path.clone(),
            };
            let outcome = execute(dir, &plan, removal, scope, &roots).unwrap();
            let gone = registry::read_key(root, &path).unwrap_err();
            assert_eq!(gone.kind(), io::ErrorKind::NotFound);
            let kept = path.replace("Gone", "Kept");
            assert!(registry::read_key(root, &kept).is_ok(), "{kept}");
            let other = if scope == Scope::User {
                Scope::Machine
            } else {
                Scope::User
            };
            let error = undo_in(dir, other, &roots, &outcome.id).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            undo_in(dir, scope, &roots, &outcome.id).unwrap();
            assert_eq!(registry::read_key(root, &path).unwrap(), before);
        }
        assert_eq!(user.keys().unwrap().count(), 0);
        assert!(machine_base.0.contains("shell-machine"));
    }

    /// Reads the real registry; it only reads.
    #[test]
    fn the_system_path_is_read_from_the_control_set_currentcontrolset_links_to() {
        let system = environment(Hive::LocalMachine).unwrap();
        let error = registry::read_value(LOCAL_MACHINE, system, PATH_VALUE).unwrap_err();
        assert!(error.to_string().contains("registry link"), "{error}");
        let read = read_path(&Roots::system(), Hive::LocalMachine).unwrap();
        let linked = LOCAL_MACHINE
            .open(system)
            .unwrap()
            .get_value(PATH_VALUE)
            .unwrap();
        assert_eq!(read.data, &*linked);
    }

    /// Reads the real registry; it only reads.
    #[test]
    fn the_users_classes_are_reached_through_their_own_hive_not_the_link() {
        let error = registry::read_key(CURRENT_USER, r"SOFTWARE\Classes\*\shellex").unwrap_err();
        assert!(error.to_string().contains("registry link"), "{error}");
        let classes = registry::user_classes().unwrap();
        let linked = CURRENT_USER.open(r"SOFTWARE\Classes").unwrap();
        let names = |key: &Key| key.keys().unwrap().collect::<BTreeSet<_>>();
        let (own, through_link) = (names(&classes), names(&linked));
        let differ: Vec<_> = own.symmetric_difference(&through_link).collect();
        assert!(differ.is_empty(), "{differ:?}");
    }

    mod certificates {
        use windows::Win32::Security::Cryptography::{
            CERT_FRIENDLY_NAME_PROP_ID, CERT_KEY_PROV_INFO_PROP_ID, CERT_SHA256_HASH_PROP_ID,
            CRYPT_INTEGER_BLOB, CRYPT_KEY_PROV_INFO,
        };
        use windows::core::PWSTR;

        use super::*;
        use crate::certs::windows::{Store, find};

        const ROOT_A: &[u8] = include_bytes!("../certs/testdata/a.der");
        const ROOT_B: &[u8] = include_bytes!("../certs/testdata/b.der");

        fn utf16(text: &str) -> Vec<u16> {
            text.encode_utf16().chain([0]).collect()
        }

        fn bytes(wide: &[u16]) -> Vec<u8> {
            wide.iter().flat_map(|c| c.to_le_bytes()).collect()
        }

        fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
            CRYPT_INTEGER_BLOB {
                cbData: data.len() as u32,
                pbData: data.as_ptr().cast_mut(),
            }
        }

        fn sha256_of(encoded: &[u8]) -> String {
            Store::memory().add(encoded).sha256()
        }

        #[test]
        fn a_root_is_deleted_from_its_store_by_hash_and_restored_with_its_properties() {
            let store = Store::memory();
            let a = store.add(ROOT_A);
            drop(store.add(ROOT_B));
            let name = bytes(&utf16("Decruft test root"));
            let name_blob = blob(&name);
            a.set_property(CERT_FRIENDLY_NAME_PROP_ID, (&raw const name_blob).cast());
            let mut container = utf16("DecruftTest-no-such-container");
            let key = CRYPT_KEY_PROV_INFO {
                pwszContainerName: PWSTR(container.as_mut_ptr()),
                dwKeySpec: 1,
                ..Default::default()
            };
            a.set_property(CERT_KEY_PROV_INFO_PROP_ID, (&raw const key).cast());
            drop(a);
            let (hash_a, hash_b) = (sha256_of(ROOT_A), sha256_of(ROOT_B));
            let (_base, registry) = hive("certs");
            let open = |_: Origin| Ok(store.duplicate());
            let roots = Roots {
                cert_store: &open,
                ..roots(&registry, &registry)
            };
            let fixture = TempDir::new("certs");
            let dir = &fixture.0;
            let removal = Removal::Cert {
                origin: Origin::Registry,
                sha256: hash_a.clone(),
            };
            let plan = elevated_plan(Module::Certs, true);
            let outcome = execute(dir, &plan, removal, Scope::Machine, &roots).unwrap();
            assert!(outcome.reversible && outcome.errors.is_empty());
            assert_eq!(store.count(), 1);
            assert_eq!(
                find(&store, &hash_a).err().map(|e| e.kind()),
                Some(io::ErrorKind::NotFound)
            );
            assert!(find(&store, &hash_b).is_ok());

            let error = undo_in(dir, Scope::User, &roots, &outcome.id).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            undo_in(dir, Scope::Machine, &roots, &outcome.id).unwrap();
            let restored = find(&store, &hash_a).unwrap();
            assert_eq!(restored.property(CERT_FRIENDLY_NAME_PROP_ID).unwrap(), name);
            let provider = restored.property(CERT_KEY_PROV_INFO_PROP_ID).unwrap();
            let wanted = bytes(&container);
            assert!(provider.windows(wanted.len()).any(|w| w == wanted));
            assert!(undo_in(dir, Scope::Machine, &roots, &outcome.id).is_err());

            let Some(Undo::Cert { element, .. }) = history::load(dir, &outcome.id).unwrap().undo
            else {
                panic!("no certificate saved");
            };
            let again = certs::windows::restore(&store, &element, &hash_a).unwrap_err();
            assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
            let wrong = certs::windows::restore(&store, &element, &hash_b).unwrap_err();
            assert_eq!(wrong.kind(), io::ErrorKind::InvalidData);
            assert_eq!(store.count(), 2);
        }

        #[test]
        fn a_stored_hash_property_cannot_make_another_root_match() {
            let store = Store::memory();
            let b = store.add(ROOT_B);
            let hash_a = sha256_of(ROOT_A);
            let claimed: Vec<u8> = (0..hash_a.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hash_a[i..i + 2], 16).unwrap())
                .collect();
            let claimed_blob = blob(&claimed);
            b.set_property(CERT_SHA256_HASH_PROP_ID, (&raw const claimed_blob).cast());
            assert_eq!(b.property(CERT_SHA256_HASH_PROP_ID).unwrap(), claimed);
            drop(b);
            let (_base, registry) = hive("cert-spoof");
            let open = |_: Origin| Ok(store.duplicate());
            let roots = Roots {
                cert_store: &open,
                ..roots(&registry, &registry)
            };
            let fixture = TempDir::new("cert-spoof");
            let removal = Removal::Cert {
                origin: Origin::Registry,
                sha256: hash_a,
            };
            let plan = elevated_plan(Module::Certs, true);
            let error = execute(&fixture.0, &plan, removal, Scope::Machine, &roots)
                .unwrap_err()
                .error;
            assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
            assert_eq!(store.count(), 1);
            assert!(!fixture.0.exists());
        }
    }
}

#[test]
fn errors_are_capped_with_a_count() {
    let errors = cap((0..25).map(|i| i.to_string()).collect());
    assert_eq!(errors.len(), MAX_ERRORS + 1);
    assert_eq!(errors.last().unwrap(), "… and 5 more");
    let long = cap(vec!["é".repeat(MAX_ERROR_LEN)]);
    assert_eq!(long[0], "é".repeat(MAX_ERROR_LEN / 2) + "…");
    let forged = cap(vec!["a\nDone: b\r\u{1b}[2K\u{85}c".into()]);
    assert_eq!(forged, [r"a\nDone: b\r\u{1b}[2K\u{85}c"]);
}

fn finding(rule: &'static str, id: &str, requires_elevation: bool) -> Finding {
    Finding {
        module: Module::Leftovers,
        rule,
        severity: Severity::Low,
        title: String::new(),
        subject: String::new(),
        subject_id: id.into(),
        detail: String::new(),
        reclaimable_bytes: None,
        remediation: Some(Remediation {
            summary: String::new(),
            requires_elevation,
            available: false,
            reversible: true,
        }),
        evidence: Value::Null,
    }
}

#[test]
fn only_the_supported_kinds_of_subject_are_removed_and_each_on_its_own_side() {
    let app = "leftover.app.gone";
    let startup = "leftover.startup.target-missing";
    let removal = |rule, id: &str, elevated| classify(&finding(rule, id, elevated), None);
    let wow_app = r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\X";
    assert!(matches!(
        removal(app, USER_APP, false),
        Some(Removal::Key { hive: Hive::CurrentUser, path }) if path == r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X"
    ));
    assert!(matches!(
        removal(app, MACHINE_APP, true),
        Some(Removal::Key { hive: Hive::LocalMachine, path }) if path == r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X"
    ));
    assert!(matches!(
        removal(app, wow_app, true),
        Some(Removal::Key { hive: Hive::LocalMachine, path }) if path == UNINSTALL_KEYS[1].to_owned() + r"\X"
    ));
    assert!(matches!(
        removal(startup, r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Old\App", false),
        Some(Removal::Value { hive: Hive::CurrentUser, key, name }) if key == RUN_KEYS[0] && name == r"Old\App"
    ));
    assert!(matches!(
        removal(startup, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce\Old", true),
        Some(Removal::Value { hive: Hive::LocalMachine, key, name }) if key == RUN_KEYS[3] && name == "Old"
    ));
    let nested = format!(r"{MACHINE_APP}\Sub");
    let doubled = format!(r"{MACHINE_APP}\\X");
    for (rule, id, elevated) in [
        // The other side's subjects.
        (app, MACHINE_APP, false),
        (app, USER_APP, true),
        // Not exactly one Uninstall subkey or one Run value.
        (app, nested.as_str(), true),
        (
            app,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            true,
        ),
        (
            app,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\",
            true,
        ),
        (app, doubled.as_str(), true),
        (
            app,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\..\..\Run",
            true,
        ),
        (
            app,
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\X\0Y",
            true,
        ),
        (
            app,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\X",
            true,
        ),
        (app, r"HKLM\SYSTEM\CurrentControlSet\Services\X", true),
        // Other hives, other spellings and the 32-bit view where there is none.
        (
            app,
            r"HKU\.DEFAULT\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X",
            true,
        ),
        (
            app,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X",
            true,
        ),
        (
            app,
            r"hklm\software\microsoft\windows\currentversion\uninstall\X",
            true,
        ),
        (
            app,
            r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\X",
            true,
        ),
        (
            app,
            r"HKCU\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\X",
            false,
        ),
        (
            app,
            r"\\?\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X",
            true,
        ),
        ("leftover.app.folder-missing", MACHINE_APP, true),
        ("leftover.task.target-missing", r"\Vendor\Task", true),
        ("leftover.service.binary-missing", "Svc", true),
        (
            startup,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\(Default)",
            true,
        ),
        (
            startup,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\",
            true,
        ),
        (
            startup,
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\A\0B",
            true,
        ),
        (
            startup,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices\X",
            true,
        ),
        (
            startup,
            r"HKCU\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run\X",
            false,
        ),
        (
            startup,
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\X.lnk",
            true,
        ),
        (startup, MACHINE_APP, true),
        ("driver.package.superseded", r"..\oem1.inf", true),
        (
            "driver.package.superseded",
            r"C:\Windows\INF\oem1.inf",
            true,
        ),
        ("driver.package.superseded", "oem1.inf\0", true),
        ("driver.package.superseded", "oem1.inf", false),
        ("driver.package.unused", "oem1.inf", true),
    ] {
        assert!(
            removal(rule, id, elevated).is_none(),
            "{rule} {id:?} {elevated}"
        );
    }
    let driver = removal("driver.package.superseded", "oem1.inf", true);
    assert!(matches!(driver, Some(Removal::Driver(name)) if name == "oem1.inf"));
}

#[test]
fn only_removable_machine_roots_are_classified_for_removal() {
    use certs::Location::{CurrentUser, LocalMachine};
    let now = datetime!(2026-01-01 0:00 UTC);
    let classified = |cert: RootCert| {
        certs::audit(&[cert], Some(&trusting(&[])), now)
            .iter()
            .map(|finding| classify(finding, None).is_some())
            .collect::<Vec<_>>()
    };
    let removal = classify(
        &certs::audit(&[root(LocalMachine)], Some(&trusting(&[])), now)[0],
        None,
    );
    assert!(matches!(
        removal,
        Some(Removal::Cert { origin: Origin::Registry, sha256 }) if sha256 == ROOT_SHA256
    ));
    for origin in [Origin::ThirdParty, Origin::SmartCard] {
        assert_eq!(
            classified(RootCert {
                origin,
                ..root(LocalMachine)
            }),
            [true]
        );
    }
    assert_eq!(classified(root(CurrentUser)), [false]);
    let short_hash = RootCert {
        sha256: "BB".into(),
        ..root(LocalMachine)
    };
    assert_eq!(classified(short_hash), [false]);
    let mut forged = certs::audit(&[root(LocalMachine)], Some(&trusting(&[])), now).remove(0);
    for (field, value) in [
        ("location", "current_user"),
        ("origin", "group_policy"),
        ("sha256", "../../x"),
    ] {
        let mut finding = forged.clone();
        finding.evidence[field] = Value::from(value);
        assert!(classify(&finding, None).is_none(), "{field}");
    }
    forged.remediation.as_mut().unwrap().requires_elevation = false;
    assert!(classify(&forged, None).is_none());
}

#[test]
fn path_entries_and_shell_handlers_are_classified_only_in_the_form_the_scanner_reports() {
    let path = |id: &str, raw: &str, expanded: &str, elevated| {
        let mut finding = finding("leftover.path.folder-missing", id, elevated);
        finding.evidence = serde_json::json!({ "raw": raw, "expanded": expanded });
        classify(&finding, None)
    };
    let user = format!(r"{USER_PATH}\d:\gone");
    let system = format!(r"{SYSTEM_PATH}\d:\gone");
    assert!(matches!(
        path(&user, r"D:\Gone", r"D:\Gone", false),
        Some(Removal::PathEntry { hive: Hive::CurrentUser, entry }) if entry == r"D:\Gone"
    ));
    assert!(matches!(
        path(&system, r" %Data%\Gone ", r"D:\Gone", true),
        Some(Removal::PathEntry { hive: Hive::LocalMachine, entry }) if entry == r" %Data%\Gone "
    ));
    for (id, raw, expanded, elevated) in [
        // The other side's subjects.
        (user.as_str(), r"D:\Gone", r"D:\Gone", true),
        (system.as_str(), r"D:\Gone", r"D:\Gone", false),
        // The id and the evidence disagree, or the evidence is not one entry.
        (user.as_str(), r"D:\Gone", r"D:\Other", false),
        (user.as_str(), r"D:\Gone;C:\Windows", r"D:\Gone", false),
        (user.as_str(), "", r"D:\Gone", false),
        (user.as_str(), "D:\\Gone\0", r"D:\Gone", false),
        // Other values, keys and hives.
        (
            r"HKCU\Environment\Other\d:\gone",
            r"D:\Gone",
            r"D:\Gone",
            false,
        ),
        (r"HKCU\Environment\d:\gone", r"D:\Gone", r"D:\Gone", false),
        (
            r"HKLM\Environment\Path\d:\gone",
            r"D:\Gone",
            r"D:\Gone",
            true,
        ),
        (
            r"HKCU\Volatile Environment\Path\d:\gone",
            r"D:\Gone",
            r"D:\Gone",
            false,
        ),
        (
            r"HKU\.DEFAULT\Environment\Path\d:\gone",
            r"D:\Gone",
            r"D:\Gone",
            true,
        ),
        (
            r"HKCU\SOFTWARE\Classes\Environment\Path\d:\gone",
            r"D:\Gone",
            r"D:\Gone",
            false,
        ),
    ] {
        assert!(
            path(id, raw, expanded, elevated).is_none(),
            "{id} {raw:?} {elevated}"
        );
    }

    let shell = |id: &str, elevated| {
        classify(
            &finding("leftover.shell-extension.dll-missing", id, elevated),
            None,
        )
    };
    let machine = r"HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\Gone";
    let own = r"HKCU\SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers\Gone";
    assert!(matches!(
        shell(machine, true),
        Some(Removal::Key { hive: Hive::LocalMachine, path }) if path == machine[5..]
    ));
    assert!(matches!(
        shell(own, false),
        Some(Removal::Key { hive: Hive::UserClasses, path })
            if path == r"Directory\Background\shellex\ContextMenuHandlers\Gone"
    ));
    let nested = format!(r"{machine}\Sub");
    let escaping = format!(r"{machine}\..\..\..\CLSID");
    let truncated = format!("{machine}\0B");
    for (id, elevated) in [
        (machine, false),
        (own, true),
        (nested.as_str(), true),
        (escaping.as_str(), true),
        (truncated.as_str(), true),
        (r"HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers", true),
        (
            r"HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\",
            true,
        ),
        (r"HKLM\SOFTWARE\Classes\CLSID\{X}\InprocServer32", true),
        (
            r"HKLM\SOFTWARE\Classes\exefile\shellex\ContextMenuHandlers\Gone",
            true,
        ),
        (r"HKLM\SOFTWARE\Classes\*\shellex\IconHandler\Gone", true),
        (
            r"HKLM\SOFTWARE\WOW6432Node\Classes\*\shellex\ContextMenuHandlers\Gone",
            true,
        ),
        (
            r"HKLM\SYSTEM\Classes\*\shellex\ContextMenuHandlers\Gone",
            true,
        ),
        // Through the link, which is never followed, or spelt another way.
        (
            r"HKCU\Software\Classes\*\shellex\ContextMenuHandlers\Gone",
            false,
        ),
        (
            r"HKCU\SOFTWARE\ClassesX\*\shellex\ContextMenuHandlers\Gone",
            false,
        ),
        (r"HKCU\*\shellex\ContextMenuHandlers\Gone", false),
    ] {
        assert!(shell(id, elevated).is_none(), "{id:?} {elevated}");
    }
}

#[test]
fn each_side_restores_only_what_it_removes() {
    let key = KeyData {
        name: "X".into(),
        values: Vec::new(),
        subkeys: Vec::new(),
    };
    let value = |name: &str| ValueData {
        name: name.into(),
        kind: 1,
        data: Vec::new(),
    };
    let key_in = |hive, path: &str| Undo::Key {
        hive,
        path: path.into(),
        key: key.clone(),
    };
    let value_in = |hive, path: &str, name: &str| Undo::Value {
        hive,
        path: path.into(),
        value: value(name),
    };
    let cert = |origin, sha256: &str| Undo::Cert {
        origin,
        sha256: sha256.into(),
        element: Vec::new(),
    };
    let path_entry = |hive, entry: &str| Undo::PathEntry {
        hive,
        entry: entry.into(),
        index: 3,
    };
    let user_app = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X";
    let wow_app = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\X";
    let machine_handler = r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers\Gone";
    let own_handler = r"*\shellex\ContextMenuHandlers\Gone";
    let user = Scope::User;
    let machine = Scope::Machine;
    let cases = [
        (key_in(Hive::CurrentUser, user_app), user, true),
        (key_in(Hive::CurrentUser, user_app), machine, false),
        (key_in(Hive::LocalMachine, user_app), machine, true),
        (key_in(Hive::LocalMachine, wow_app), machine, true),
        (key_in(Hive::LocalMachine, user_app), user, false),
        (key_in(Hive::CurrentUser, wow_app), user, false),
        (
            key_in(Hive::LocalMachine, r"SYSTEM\CurrentControlSet\Services\X"),
            machine,
            false,
        ),
        (
            key_in(Hive::LocalMachine, &format!(r"{user_app}\Sub")),
            machine,
            false,
        ),
        (value_in(Hive::CurrentUser, RUN_KEYS[0], "Old"), user, true),
        (
            value_in(Hive::LocalMachine, RUN_KEYS[3], "Old"),
            machine,
            true,
        ),
        (
            value_in(Hive::LocalMachine, RUN_KEYS[0], "Old"),
            user,
            false,
        ),
        (
            value_in(Hive::LocalMachine, RUN_KEYS[0], "(Default)"),
            machine,
            false,
        ),
        (
            value_in(Hive::LocalMachine, RUN_KEYS[0], ""),
            machine,
            false,
        ),
        (
            value_in(
                Hive::LocalMachine,
                r"SOFTWARE\Classes\exefile\shell\open",
                "command",
            ),
            machine,
            false,
        ),
        (cert(Origin::Registry, ROOT_SHA256), machine, true),
        (cert(Origin::ThirdParty, ROOT_SHA256), machine, true),
        (cert(Origin::Registry, ROOT_SHA256), user, false),
        (cert(Origin::GroupPolicy, ROOT_SHA256), machine, false),
        (cert(Origin::Enterprise, ROOT_SHA256), machine, false),
        (cert(Origin::Flight, ROOT_SHA256), machine, false),
        (
            cert(Origin::Registry, &ROOT_SHA256.to_lowercase()),
            machine,
            false,
        ),
        (cert(Origin::Registry, "BB"), machine, false),
        (path_entry(Hive::CurrentUser, r"D:\Gone"), user, true),
        (path_entry(Hive::LocalMachine, r"D:\Gone"), machine, true),
        (path_entry(Hive::CurrentUser, r"D:\Gone"), machine, false),
        (path_entry(Hive::LocalMachine, r"D:\Gone"), user, false),
        (path_entry(Hive::UserClasses, r"D:\Gone"), user, false),
        (
            path_entry(Hive::CurrentUser, r"D:\Gone;C:\Planted"),
            user,
            false,
        ),
        (path_entry(Hive::LocalMachine, " "), machine, false),
        (key_in(Hive::LocalMachine, machine_handler), machine, true),
        (key_in(Hive::LocalMachine, machine_handler), user, false),
        (key_in(Hive::UserClasses, own_handler), user, true),
        (key_in(Hive::UserClasses, own_handler), machine, false),
        (key_in(Hive::CurrentUser, machine_handler), user, false),
        (key_in(Hive::LocalMachine, own_handler), machine, false),
        (key_in(Hive::UserClasses, user_app), user, false),
        (
            key_in(Hive::LocalMachine, r"SOFTWARE\Classes\CLSID\{X}"),
            machine,
            false,
        ),
        (value_in(Hive::UserClasses, RUN_KEYS[0], "Old"), user, false),
    ];
    for (undo, scope, expected) in cases {
        assert_eq!(restorable(&undo, scope), expected, "{undo:?} {scope:?}");
    }
    // Records written before machine-wide removals existed are HKCU ones.
    let old: Undo = serde_json::from_str(
        r#"{"kind":"key","path":"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\X","key":{"name":"X","values":[],"subkeys":[]}}"#,
    )
    .unwrap();
    assert!(restorable(&old, Scope::User) && !restorable(&old, Scope::Machine));
}
