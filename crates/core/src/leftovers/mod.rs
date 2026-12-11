//! Registry entries, scheduled tasks, services, firewall rules, `PATH` entries, shell extensions
//! and application data that outlived the software they belonged to.

use std::cmp::Reverse;

use serde::Serialize;
use serde_json::{Value, json};

use crate::{Finding, Module, Remediation, Severity, remediate};

pub(crate) mod app_data;
pub(crate) mod command;
mod firewall;
pub(crate) mod search_path;
mod shell;
#[cfg(windows)]
pub(crate) mod windows;

pub use command::{Host, MACHINE_VARIABLES, MachineScope, Target};
use command::{file_name, parent, strip_prefix_ci};
pub use firewall::FirewallRule;
pub use search_path::{PathEntry, PathVariable};
pub use shell::{InprocServer, ShellExtension};
pub(crate) use shell::{SHELL_CLASSES, SHELL_HANDLERS};

/// Scans this machine and the current user, or with [`crate::Scope::Machine`] only the
/// machine-wide uninstall entries and `Run` values. Findings are sorted most severe first.
#[cfg(windows)]
pub(crate) fn scan(scope: crate::Scope) -> std::io::Result<Vec<Finding>> {
    let inventory = windows::inventory(scope)?;
    let mut findings = audit(&inventory, &windows::System);
    if scope == crate::Scope::User {
        findings.extend(app_data::windows::scan(&inventory)?);
    }
    Ok(findings)
}

#[derive(Debug, Default)]
pub struct Inventory {
    pub apps: Vec<InstalledApp>,
    pub startup: Vec<StartupEntry>,
    pub tasks: Vec<Task>,
    pub services: Vec<Service>,
    pub firewall: Vec<FirewallRule>,
    /// Why the firewall rules could not be listed; `firewall` is then empty.
    pub firewall_unavailable: Option<String>,
    /// The system and the user `PATH`.
    pub path: Vec<PathVariable>,
    pub shell_extensions: Vec<ShellExtension>,
}

/// An entry under an `Uninstall` key that Windows lists as an installed app.
#[derive(Debug, Clone, Default)]
pub struct InstalledApp {
    /// Registry path of the entry.
    pub key: String,
    pub name: String,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    /// Set for Windows Installer entries.
    pub msi: Option<MsiRegistration>,
    /// A Burn bundle: its uninstaller lives in a package cache that cleanup tools empty while
    /// the product stays installed.
    pub bundle: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsiRegistration {
    Registered,
    Unregistered,
    Unknown,
}

/// How an entry starts its program.
#[derive(Debug, Clone)]
pub enum Launch {
    CommandLine(String),
    /// Program and arguments stored apart, as in a shortcut or a task action.
    Program {
        path: String,
        args: String,
    },
}

#[derive(Debug, Clone)]
pub struct StartupEntry {
    /// Registry key or Startup folder holding the entry.
    pub location: String,
    /// Value name or shortcut file name.
    pub name: String,
    /// Registry value path or shortcut path.
    pub id: String,
    pub launch: Launch,
    /// Runs for every user: an HKLM value or a shortcut in the all-users Startup folder.
    pub all_users: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Task {
    /// Task Scheduler path, such as `\Microsoft\Windows\Shell\Foo`.
    pub path: String,
    pub enabled: bool,
    /// The task's `Exec` actions.
    pub actions: Vec<Launch>,
    pub principal: Principal,
}

/// Whom a task runs as.
#[derive(Debug, Clone, Default)]
pub struct Principal {
    /// SID of the account it runs as, when it names one that resolves.
    pub user: Option<String>,
    /// SID of the group in whose members' sessions it runs, when it names one that resolves.
    pub group: Option<String>,
    /// Runs as SYSTEM, LocalService or NetworkService.
    pub service_account: bool,
    /// Runs with the highest rights its account has: elevated, for an administrator.
    pub highest: bool,
}

#[derive(Debug, Clone)]
pub struct Service {
    pub name: String,
    pub display_name: String,
    pub image_path: String,
    pub driver: bool,
    pub start: Start,
    /// `Parameters\ServiceDll`: the code a svchost-hosted service actually runs.
    pub service_dll: Option<String>,
    /// `ObjectName`, the account a service runs as; unset means LocalSystem.
    pub account: Option<String>,
    /// A per-user service template: every user who signs in gets an instance running as them.
    pub per_user: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Start {
    Boot,
    System,
    Auto,
    Demand,
    Disabled,
}

/// Applies the rules to collected entries, checking files through `host`. Results are sorted
/// most severe first.
pub fn audit(inventory: &Inventory, host: &dyn Host) -> Vec<Finding> {
    let machine = MachineScope(host);
    let host_for = |machine_wide: bool| -> &dyn Host { if machine_wide { &machine } else { host } };
    let mut findings: Vec<Finding> = (inventory.apps.iter())
        .filter_map(|app| audit_app(app, host_for(!app.key.starts_with(r"HKCU\"))))
        .chain(
            inventory
                .startup
                .iter()
                .filter_map(|e| audit_startup(e, host_for(e.all_users))),
        )
        .chain(
            inventory
                .tasks
                .iter()
                .filter_map(|t| audit_task(t, &machine)),
        )
        .chain(
            inventory
                .services
                .iter()
                .filter_map(|s| audit_service(s, &machine)),
        )
        .chain(firewall::audit(&inventory.firewall, &machine))
        .chain(
            inventory
                .firewall_unavailable
                .as_deref()
                .map(firewall::unavailable),
        )
        .chain(
            (inventory.path.iter())
                .flat_map(|variable| search_path::audit(variable, host_for(variable.machine))),
        )
        .chain(
            (inventory.shell_extensions.iter())
                .filter_map(|extension| shell::audit(extension, host)),
        )
        .collect();
    findings.sort_by_key(|finding| Reverse(finding.severity));
    findings
        .iter_mut()
        .for_each(|f| remediate::set_available(f, None));
    findings
}

fn audit_app(app: &InstalledApp, host: &dyn Host) -> Option<Finding> {
    let mut evidence = json!({
        "source": "uninstall_entry",
        "key": app.key,
        "install_location": app.install_location,
        "uninstall_string": app.uninstall_string,
    });
    let report = |rule, severity, title, detail, evidence| {
        Some(finding(
            rule, severity, title, &app.name, &app.key, detail, evidence,
        ))
    };
    let removable = |finding: Option<Finding>| {
        finding.map(|finding| Finding {
            remediation: Some(registry_removal(
                &app.key,
                "this entry from the installed-apps list (its registry key)",
            )),
            ..finding
        })
    };
    match app.msi {
        Some(MsiRegistration::Unregistered) => {
            let code = file_name(&app.key);
            evidence["product_code"] = json!(code);
            return removable(report(
                "leftover.app.msi-unregistered",
                Severity::Low,
                "Installed app that Windows Installer no longer knows",
                format!(
                    "Windows Installer has no product {code} registered, so this entry has \
                     nothing left to uninstall."
                ),
                evidence,
            ));
        }
        Some(_) => return None,
        None => {}
    }
    let folder = (app.install_location.as_deref())
        .filter(|location| !location.trim().is_empty())
        .map(|location| command::path(location, host));
    let uninstaller = (app.uninstall_string.as_deref())
        .map_or(Target::Unknown, |line| command::command_line(line, host));
    match (folder, uninstaller) {
        (Some(Target::DriveAbsent(path)), _) | (None, Target::DriveAbsent(path)) => {
            Some(drive_unavailable(
                &app.name,
                &app.key,
                "This installed-app entry",
                &path,
                evidence,
            ))
        }
        (Some(Target::Missing(folder)), uninstaller) => {
            if let Some(manifest) = steam_manifest(app, &folder) {
                if host.exists(&manifest) {
                    return None;
                }
                evidence["missing"] = json!([folder, manifest]);
                return removable(report(
                    "leftover.app.steam-gone",
                    Severity::Low,
                    "Steam game that is no longer installed",
                    format!(
                        "Neither the game folder {folder} nor Steam's library manifest \
                         {manifest} exists, so Steam no longer tracks this game and left its \
                         entry behind."
                    ),
                    evidence,
                ));
            }
            if let Target::Missing(uninstaller) = uninstaller {
                evidence["missing"] = json!([folder, uninstaller]);
                return removable(report(
                    "leftover.app.gone",
                    Severity::Low,
                    "Installed app whose files are gone",
                    format!(
                        "The install folder {folder} and the uninstaller {uninstaller} no longer \
                         exist, so the app is gone and the entry cannot uninstall anything."
                    ),
                    evidence,
                ));
            }
            let uninstaller = match uninstaller {
                Target::Present(_) => "the uninstaller still does",
                _ => "the uninstaller could not be checked",
            };
            evidence["missing"] = json!([folder]);
            report(
                "leftover.app.folder-missing",
                Severity::Info,
                "Installed app whose install folder is missing",
                format!(
                    "The install folder {folder} no longer exists, but {uninstaller}. Some apps \
                     keep their files elsewhere, so confirm the app is gone before removing \
                     the entry."
                ),
                evidence,
            )
        }
        (None, Target::Missing(uninstaller)) if !app.bundle => {
            let folder = parent(&uninstaller)?;
            if host.exists(folder) {
                return None;
            }
            evidence["missing"] = json!([folder, uninstaller]);
            removable(report(
                "leftover.app.gone",
                Severity::Low,
                "Installed app whose files are gone",
                format!(
                    "The uninstaller {uninstaller} and the folder {folder} that held it no \
                     longer exist, so the app is gone and the entry cannot uninstall anything."
                ),
                evidence,
            ))
        }
        _ => None,
    }
}

/// Steam keeps `appmanifest_<id>.acf` in the library's `steamapps` folder for every game it has
/// installed, next to `common\<game folder>`.
fn steam_manifest(app: &InstalledApp, folder: &str) -> Option<String> {
    let (_, id) = app
        .uninstall_string
        .as_deref()?
        .split_once("steam://uninstall/")?;
    let id: String = id.chars().take_while(char::is_ascii_digit).collect();
    let common = parent(folder.trim_end_matches('\\'))?;
    let steamapps = parent(common)?;
    let layout = file_name(common).eq_ignore_ascii_case("common")
        && file_name(steamapps).eq_ignore_ascii_case("steamapps");
    (layout && !id.is_empty()).then(|| format!(r"{steamapps}\appmanifest_{id}.acf"))
}

fn audit_startup(entry: &StartupEntry, host: &dyn Host) -> Option<Finding> {
    let mut evidence = json!({
        "source": "startup",
        "location": entry.location,
        "name": entry.name,
        "launch": launch_evidence(&entry.launch),
    });
    match launch_target(&entry.launch, host) {
        Target::Missing(path) => {
            evidence["missing"] = json!([path]);
            let registry = matches!(entry.id.get(..5), Some(r"HKCU\" | r"HKLM\"));
            let remediation = if registry {
                // The scanner names an unnamed value `(Default)`, which a real value may also be.
                (entry.name != "(Default)")
                    .then(|| registry_removal(&entry.id, "this startup value from the registry"))
            } else {
                entry.all_users.then(|| {
                    Remediation::elevated(
                        "Delete this shortcut from the all-users Startup folder.",
                        false,
                    )
                })
            };
            let finding = finding(
                "leftover.startup.target-missing",
                Severity::Low,
                "Startup entry whose program is missing",
                &entry.name,
                &entry.id,
                format!(
                    "{} starts {path} at every logon, but that file no longer exists.",
                    entry.location
                ),
                evidence,
            );
            Some(Finding {
                remediation,
                ..finding
            })
        }
        Target::DriveAbsent(path) => Some(drive_unavailable(
            &entry.name,
            &entry.id,
            "This startup entry",
            &path,
            evidence,
        )),
        _ => None,
    }
}

fn audit_task(task: &Task, host: &dyn Host) -> Option<Finding> {
    let targets: Vec<_> = task
        .actions
        .iter()
        .map(|a| launch_target(a, host))
        .collect();
    let missing: Vec<_> = (targets.iter())
        .filter_map(|target| match target {
            Target::Missing(path) => Some(path.as_str()),
            _ => None,
        })
        .collect();
    let mut evidence = json!({
        "source": "scheduled_task",
        "task": task.path,
        "enabled": task.enabled,
        "actions": task.actions.iter().map(launch_evidence).collect::<Vec<_>>(),
    });
    let name = file_name(&task.path);
    let Some(first) = missing.first() else {
        let absent = targets.iter().find_map(|target| match target {
            Target::DriveAbsent(path) => Some(path),
            _ => None,
        })?;
        return Some(drive_unavailable(
            name,
            &task.path,
            "This scheduled task",
            absent,
            evidence,
        ));
    };
    evidence["missing"] = json!(missing);
    Some(if strip_prefix_ci(&task.path, r"\Microsoft\").is_some() {
        finding(
            "leftover.task.windows-target-missing",
            Severity::Info,
            "Windows task whose program is not present",
            name,
            &task.path,
            format!(
                "This task belongs to Windows and points to {first}, which is not present. \
                 Windows creates and maintains its own tasks, and some refer to components this \
                 edition or build does not include. Leave it alone: there is nothing to fix."
            ),
            evidence,
        )
    } else {
        let disabled = if task.enabled {
            ""
        } else {
            " The task is disabled."
        };
        Finding {
            remediation: Some(Remediation::elevated("Delete this scheduled task.", false)),
            ..finding(
                "leftover.task.target-missing",
                Severity::Low,
                "Scheduled task whose program is missing",
                name,
                &task.path,
                format!(
                    "The task runs {first}, which no longer exists, so every run fails.{disabled}"
                ),
                evidence,
            )
        }
    })
}

/// The file a service or driver runs: for a svchost-hosted service, its `ServiceDll`.
pub(crate) fn service_target(service: &Service, host: &dyn Host) -> Target {
    let image = if service.driver {
        command::driver_image(&service.image_path, &service.name, host)
    } else {
        command::command_line(&service.image_path, host)
    };
    let svchost = service
        .image_path
        .to_ascii_lowercase()
        .contains("svchost.exe");
    match (image, &service.service_dll) {
        (Target::Present(_), Some(dll)) if svchost => command::path(dll, host),
        (image, _) => image,
    }
}

fn audit_service(service: &Service, host: &dyn Host) -> Option<Finding> {
    let target = service_target(service, host);
    let mut evidence = json!({
        "source": "service",
        "key": format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", service.name),
        "type": if service.driver { "driver" } else { "service" },
        "start": service.start,
        "image_path": service.image_path,
        "service_dll": service.service_dll,
    });
    let path = match target {
        Target::Missing(path) => path,
        Target::DriveAbsent(path) => {
            let what = if service.driver {
                "This driver"
            } else {
                "This service"
            };
            return Some(drive_unavailable(
                &service.display_name,
                &service.name,
                what,
                &path,
                evidence,
            ));
        }
        _ => return None,
    };
    evidence["missing"] = json!([path]);
    let kind = if service.driver { "driver" } else { "service" };
    let (severity, when) = match service.start {
        Start::Boot | Start::System | Start::Auto => (
            Severity::Medium,
            " Windows tries to start it at every boot and logs an error.",
        ),
        Start::Demand => (Severity::Low, " It starts only on demand."),
        Start::Disabled => (Severity::Low, " It is disabled."),
    };
    Some(Finding {
        remediation: Some(Remediation::elevated(
            format!("Delete this {kind}'s registration."),
            false,
        )),
        ..finding(
            "leftover.service.binary-missing",
            severity,
            "Service or driver whose file is missing",
            &service.display_name,
            &service.name,
            format!(
                "The {kind} {} is registered to run {path}, which no longer exists.{when}",
                service.name
            ),
            evidence,
        )
    })
}

/// Deleting a registry entry can be undone; outside the current user's own hive it needs
/// administrator rights.
fn registry_removal(id: &str, what: &str) -> Remediation {
    let elevated = !id.starts_with(r"HKCU\");
    let approval = if elevated {
        ", with administrator approval"
    } else {
        ""
    };
    Remediation {
        summary: format!("Delete {what}{approval}; this can be undone."),
        requires_elevation: elevated,
        available: false,
        reversible: true,
    }
}

pub(crate) fn launch_target(launch: &Launch, host: &dyn Host) -> Target {
    match launch {
        Launch::CommandLine(line) => command::command_line(line, host),
        Launch::Program { path, args } => command::program(path, args, host),
    }
}

pub(crate) fn launch_evidence(launch: &Launch) -> Value {
    match launch {
        Launch::CommandLine(line) => json!({ "command_line": line }),
        Launch::Program { path, args } => json!({ "program": path, "arguments": args }),
    }
}

fn drive_unavailable(
    subject: &str,
    subject_id: &str,
    what: &str,
    path: &str,
    mut evidence: Value,
) -> Finding {
    let drive = &path[..2];
    evidence["unavailable_drive"] = json!(drive);
    evidence["unresolved"] = json!(path);
    finding(
        "leftover.drive-unavailable",
        Severity::Info,
        "Entry on a drive that is not connected",
        subject,
        subject_id,
        format!(
            "{what} points to {path}, but drive {drive} is not connected, so whether the file \
             is gone cannot be told. Reconnect the drive and scan again."
        ),
        evidence,
    )
}

fn finding(
    rule: &'static str,
    severity: Severity,
    title: &str,
    subject: &str,
    subject_id: &str,
    detail: String,
    evidence: Value,
) -> Finding {
    Finding {
        module: Module::Leftovers,
        rule,
        severity,
        title: title.into(),
        subject: subject.into(),
        subject_id: subject_id.into(),
        detail,
        reclaimable_bytes: None,
        remediation: None,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::command::tests::FakeHost;
    use super::*;

    const STEAM: &str = r#""G:\Steam\steam.exe" steam://uninstall/123450"#;

    fn host() -> FakeHost {
        FakeHost::new(&[
            r"G:\Steam\steam.exe",
            r"G:\Steam\steamapps\appmanifest_1.acf",
            r"C:\Program Files\Kept\uninstall.exe",
        ])
    }

    fn app(location: Option<&str>, uninstall: &str) -> InstalledApp {
        InstalledApp {
            key: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X".into(),
            name: "X".into(),
            install_location: location.map(Into::into),
            uninstall_string: Some(uninstall.into()),
            ..InstalledApp::default()
        }
    }

    fn rules(inventory: Inventory) -> Vec<(&'static str, Severity)> {
        audit(&inventory, &host())
            .iter()
            .map(|f| (f.rule, f.severity))
            .collect()
    }

    fn apps(apps: Vec<InstalledApp>) -> Vec<(&'static str, Severity)> {
        rules(Inventory {
            apps,
            ..Inventory::default()
        })
    }

    #[test]
    fn steam_game_is_gone_only_when_its_folder_and_manifest_are() {
        let gone = app(Some(r"G:\Steam\steamapps\common\ExampleGame"), STEAM);
        let tracked = app(
            Some(r"G:\Steam\steamapps\common\Moved"),
            r#""G:\Steam\steam.exe" steam://uninstall/1"#,
        );
        assert_eq!(
            apps(vec![gone.clone(), tracked]),
            [("leftover.app.steam-gone", Severity::Low)]
        );
        let finding = &audit(
            &Inventory {
                apps: vec![gone],
                ..Inventory::default()
            },
            &host(),
        )[0];
        assert_eq!(
            finding.evidence["missing"],
            json!([
                r"G:\Steam\steamapps\common\ExampleGame",
                r"G:\Steam\steamapps\appmanifest_123450.acf"
            ])
        );
    }

    #[test]
    fn missing_uninstaller_alone_is_not_a_leftover() {
        assert!(apps(vec![app(None, r"G:\Steam\uninstall.exe")]).is_empty());
    }

    #[test]
    fn windows_installer_decides_for_msi_entries_whatever_the_paths_say() {
        let entry = |msi| InstalledApp {
            msi: Some(msi),
            ..app(Some(r"C:\Chipset_Software\"), "MsiExec.exe /X{CA1A10B5}")
        };
        assert!(apps(vec![entry(MsiRegistration::Registered)]).is_empty());
        assert!(apps(vec![entry(MsiRegistration::Unknown)]).is_empty());
        assert_eq!(
            apps(vec![entry(MsiRegistration::Unregistered)]),
            [("leftover.app.msi-unregistered", Severity::Low)]
        );
    }

    #[test]
    fn strength_of_evidence_sets_the_rule() {
        assert_eq!(
            apps(vec![
                app(
                    Some(r"C:\Program Files\Kept"),
                    r"C:\Program Files\Kept\uninstall.exe"
                ),
                app(
                    Some(r"C:\Program Files\Gone"),
                    r"C:\Program Files\Gone\unins000.exe"
                ),
                app(
                    Some(r"C:\Program Files\Moved"),
                    r"C:\Program Files\Kept\uninstall.exe"
                ),
                app(None, r#""C:\Program Files\Nsis\uninstall.exe" /S"#),
            ]),
            [
                ("leftover.app.gone", Severity::Low),
                ("leftover.app.gone", Severity::Low),
                ("leftover.app.folder-missing", Severity::Info),
            ]
        );
    }

    #[test]
    fn bundle_with_emptied_package_cache_is_not_flagged() {
        let bundle = InstalledApp {
            bundle: true,
            ..app(
                None,
                r#""C:\ProgramData\Package Cache\{A}\vc_redist.exe" /uninstall"#,
            )
        };
        assert!(apps(vec![bundle]).is_empty());
    }

    #[test]
    fn disconnected_drive_is_reported_as_unknown_with_the_drive_named() {
        let findings = audit(
            &Inventory {
                apps: vec![app(Some(r"E:\Games\Thing"), r#""E:\Steam\steam.exe" x"#)],
                ..Inventory::default()
            },
            &host(),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "leftover.drive-unavailable");
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].detail.contains("drive E: is not connected"));
    }

    fn task(path: &str, programs: &[&str]) -> Task {
        Task {
            path: path.into(),
            enabled: true,
            actions: (programs.iter())
                .map(|program| Launch::Program {
                    path: program.to_string(),
                    args: String::new(),
                })
                .collect(),
            ..Task::default()
        }
    }

    #[test]
    fn windows_tasks_are_info_and_others_low_with_one_finding_per_task() {
        let findings = audit(
            &Inventory {
                tasks: vec![
                    task(
                        r"\Microsoft\Windows\Shell\UndockedFlightingUpdate",
                        &[r"%windir%\system32\UndockedFlightingUpdateTask.exe"],
                    ),
                    task(
                        r"\Vendor Updater",
                        &[r"D:\Vendor\a.exe", r"D:\Vendor\b.exe"],
                    ),
                    task(r"\Fine", &[r"%windir%\system32\cmd.exe"]),
                ],
                ..Inventory::default()
            },
            &host(),
        );
        let rules: Vec<_> = findings.iter().map(|f| (f.rule, f.severity)).collect();
        assert_eq!(
            rules,
            [
                ("leftover.task.target-missing", Severity::Low),
                ("leftover.task.windows-target-missing", Severity::Info),
            ]
        );
        assert_eq!(findings[0].subject_id, r"\Vendor Updater");
        assert_eq!(
            findings[0].evidence["missing"],
            json!([r"D:\Vendor\a.exe", r"D:\Vendor\b.exe"])
        );
        assert!(findings[1].detail.contains("Leave it alone"));
    }

    #[test]
    fn startup_entry_with_missing_program_is_low() {
        let entry = StartupEntry {
            location: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            name: "Old".into(),
            id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Old".into(),
            launch: Launch::CommandLine(r"D:\Old App\old.exe /background".into()),
            all_users: false,
        };
        assert_eq!(
            rules(Inventory {
                startup: vec![entry],
                ..Inventory::default()
            }),
            [("leftover.startup.target-missing", Severity::Low)]
        );
    }

    fn service(name: &str, image: &str, driver: bool, start: Start) -> Service {
        Service {
            name: name.into(),
            display_name: name.into(),
            image_path: image.into(),
            driver,
            start,
            service_dll: None,
            account: None,
            per_user: false,
        }
    }

    #[test]
    fn services_are_medium_when_they_start_automatically() {
        let hosted = Service {
            service_dll: Some(r"%SystemRoot%\System32\gonesvc.dll".into()),
            ..service(
                "Hosted",
                r"%SystemRoot%\system32\svchost.exe -k netsvcs",
                false,
                Start::Demand,
            )
        };
        assert_eq!(
            rules(Inventory {
                services: vec![
                    service("Boot", r"System32\drivers\gone.sys", true, Start::Boot),
                    service("Off", r#""D:\Gone\svc.exe" -run"#, false, Start::Disabled),
                    service(
                        "Fine",
                        r"\SystemRoot\System32\svchost.exe -k x",
                        false,
                        Start::Auto
                    ),
                    service("Profile", r"%LOCALAPPDATA%\gone.exe", false, Start::Auto),
                    hosted,
                ],
                ..Inventory::default()
            }),
            [
                ("leftover.service.binary-missing", Severity::Medium),
                ("leftover.service.binary-missing", Severity::Low),
                ("leftover.service.binary-missing", Severity::Low),
            ]
        );
    }
}
