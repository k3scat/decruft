use std::cell::RefCell;
use std::collections::HashMap;
use std::io;

use serde_json::{Value, json};
use windows::Win32::Foundation::VARIANT_BOOL;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::TaskScheduler::*;
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, IWbemServices, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_GENERIC_FLAG_TYPE, WBEM_INFINITE, WbemLocator,
};
use windows::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Downloads, FOLDERID_Public, FOLDERID_UserProfiles,
};
use windows::core::{BSTR, HSTRING, PCWSTR};
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE};

use super::trust::{self, Verifier};
use super::{
    Entry, Hijack, Inspect, Inventory, Place, Places, Signature, Source, Trigger,
    boot_execute_default, disabled_in_task_manager, winlogon_extras,
};
use crate::leftovers::command::file_name;
use crate::leftovers::windows::{self as leftovers, Com, MACHINE_VIEWS, VIEWS, View};
use crate::leftovers::{Host, Launch, Start, StartupEntry};
use crate::{junk, machine, privilege, security};

/// The machine as the scanning process sees it. Each file's signature is verified once.
#[derive(Default)]
pub(super) struct System {
    verifier: Verifier,
    signatures: RefCell<HashMap<String, Signature>>,
    privilege: privilege::windows::System,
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
    fn signature(&self, path: &str) -> Signature {
        (self.signatures.borrow_mut())
            .entry(path.to_lowercase())
            .or_insert_with(|| self.verifier.verify(path))
            .clone()
    }

    fn file(&self, path: &str) -> Value {
        trust::facts(path)
    }

    fn changeable(&self, path: &str) -> bool {
        privilege::changeable(path, &self.privilege)
    }
}

pub(super) fn inventory() -> io::Result<Inventory> {
    let _com = Com::init()?;
    let mut entries = services();
    entries.extend(tasks()?);
    entries.extend(sign_in());
    entries.extend(active_setup());
    entries.extend(print_monitors());
    entries.extend(winlogon());
    entries.extend(appinit());
    entries.extend(image_file_execution_options());
    entries.extend(boot_execute());
    entries.extend(lsa_packages());
    entries.extend(wmi_consumers().unwrap_or_default());
    Ok(Inventory {
        entries,
        places: places(),
    })
}

fn entry(source: Source, id: String, name: String, launches: Vec<Launch>, when: &str) -> Entry {
    Entry {
        source,
        id,
        name,
        launches,
        service: None,
        machine: true,
        privileged: None,
        hidden: false,
        when: when.into(),
        facts: json!({}),
    }
}

const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

/// Services and drivers that start at boot or with Windows, and services started by a trigger.
fn services() -> Vec<Entry> {
    let root = LOCAL_MACHINE.open(SERVICES).ok();
    let mut entries = Vec::new();
    for service in leftovers::services() {
        let triggered = service.start == Start::Demand
            && (root.as_ref())
                .is_some_and(|root| root.open(format!(r"{}\TriggerInfo", service.name)).is_ok());
        let when = match service.start {
            Start::Boot | Start::System => "at boot",
            Start::Auto => "when Windows starts",
            Start::Demand if triggered => "when an event it is registered for occurs",
            _ => continue,
        };
        let account = match (service.driver, service.per_user) {
            (true, _) => Some("the kernel".to_string()),
            (false, true) => None,
            (false, false) => Some(
                service
                    .account
                    .clone()
                    .unwrap_or_else(|| "LocalSystem".into()),
            ),
        };
        let source = if service.driver {
            Source::Driver
        } else {
            Source::Service
        };
        let launches = match service.driver {
            true => Vec::new(),
            false => vec![Launch::CommandLine(service.image_path.clone())],
        };
        let mut entry = Entry {
            facts: json!({
                "key": format!(r"HKLM\{SERVICES}\{}", service.name),
                "type": if service.driver { "driver" } else { "service" },
                "start": service.start,
                "triggered": triggered,
                "account": account,
                "image_path": service.image_path,
                "service_dll": service.service_dll,
            }),
            privileged: account,
            ..entry(
                source,
                service.name.clone(),
                service.display_name.clone(),
                launches,
                when,
            )
        };
        entry.service = Some(service);
        entries.push(entry);
    }
    entries
}

/// Enabled tasks with a program to run and a trigger that starts them again and again, hidden
/// ones included. Folders and tasks the user may not read are skipped.
fn tasks() -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let local = VARIANT::default();
        service.Connect(&local, &local, &local, &local)?;
        walk(&service.GetFolder(&BSTR::from(r"\"))?, &mut entries);
    }
    Ok(entries)
}

unsafe fn walk(folder: &ITaskFolder, out: &mut Vec<Entry>) {
    unsafe {
        if let Ok(tasks) = folder.GetTasks(TASK_ENUM_HIDDEN.0) {
            for i in 1..=tasks.Count().unwrap_or(0) {
                if let Some(entry) = tasks
                    .get_Item(&VARIANT::from(i))
                    .ok()
                    .and_then(|t| task(&t))
                {
                    out.push(entry);
                }
            }
        }
        if let Ok(folders) = folder.GetFolders(0) {
            for i in 1..=folders.Count().unwrap_or(0) {
                if let Ok(subfolder) = folders.get_Item(&VARIANT::from(i)) {
                    walk(&subfolder, out);
                }
            }
        }
    }
}

unsafe fn task(registered: &IRegisteredTask) -> Option<Entry> {
    unsafe {
        let task = leftovers::read_task(registered)?;
        let definition = registered.Definition().ok()?;
        let mut triggers = triggers(&definition);
        triggers.retain(|trigger| trigger.recurs());
        triggers.dedup();
        if !task.enabled || task.actions.is_empty() || triggers.is_empty() {
            return None;
        }
        let mut flag = VARIANT_BOOL::default();
        let hidden = (definition.Settings())
            .and_then(|settings| settings.Hidden(&mut flag))
            .is_ok()
            && flag.as_bool();
        let principal = &task.principal;
        let privileged = match principal.user.as_deref() {
            Some(security::SYSTEM) => Some("SYSTEM"),
            Some("S-1-5-19") => Some("LocalService"),
            Some("S-1-5-20") => Some("NetworkService"),
            _ if principal.service_account => Some("a service account"),
            _ => None,
        };
        let mut when: Vec<&str> = triggers.iter().map(|trigger| trigger.when()).collect();
        when.dedup();
        Some(Entry {
            hidden: hidden
                && (triggers.iter()).any(|t| matches!(t, Trigger::Boot | Trigger::Logon)),
            privileged: privileged.map(String::from),
            facts: json!({
                "task": task.path,
                "triggers": triggers.iter().map(|trigger| trigger.id()).collect::<Vec<_>>(),
                "hidden": hidden,
                "account": privileged,
            }),
            ..entry(
                Source::Task,
                task.path.clone(),
                file_name(&task.path).to_string(),
                task.actions,
                &when.join(", "),
            )
        })
    }
}

/// The task's enabled triggers.
unsafe fn triggers(definition: &ITaskDefinition) -> Vec<Trigger> {
    unsafe {
        let Ok(collection) = definition.Triggers() else {
            return Vec::new();
        };
        let mut count = 0;
        let _ = collection.Count(&mut count);
        (1..=count)
            .filter_map(|i| {
                let trigger = collection.get_Item(i).ok()?;
                let mut enabled = VARIANT_BOOL::default();
                trigger.Enabled(&mut enabled).ok()?;
                let mut kind = TASK_TRIGGER_TYPE2::default();
                trigger.Type(&mut kind).ok()?;
                enabled.as_bool().then(|| match kind {
                    TASK_TRIGGER_BOOT => Trigger::Boot,
                    TASK_TRIGGER_LOGON => Trigger::Logon,
                    TASK_TRIGGER_IDLE => Trigger::Idle,
                    TASK_TRIGGER_DAILY => Trigger::Daily,
                    TASK_TRIGGER_WEEKLY => Trigger::Weekly,
                    TASK_TRIGGER_MONTHLY | TASK_TRIGGER_MONTHLYDOW => Trigger::Monthly,
                    TASK_TRIGGER_EVENT => Trigger::Event,
                    TASK_TRIGGER_SESSION_STATE_CHANGE => Trigger::SessionChange,
                    TASK_TRIGGER_REGISTRATION => Trigger::Registration,
                    TASK_TRIGGER_TIME => {
                        let mut interval = BSTR::new();
                        let repeats = (trigger.Repetition())
                            .and_then(|repetition| repetition.Interval(&mut interval))
                            .is_ok()
                            && !interval.is_empty();
                        Trigger::Time { repeats }
                    }
                    _ => Trigger::Custom,
                })
            })
            .collect()
    }
}

const APPROVED: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
const POLICY_RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run";

/// `Run`, `RunOnce` and policy `Run` values and Startup folder shortcuts, less those turned off
/// in Task Manager.
fn sign_in() -> Vec<Entry> {
    let mut startup = leftovers::run_values(&VIEWS);
    for view in [View::Machine, View::User] {
        let Some(key) = view.open(POLICY_RUN) else {
            continue;
        };
        let location = view.display(POLICY_RUN);
        for (name, value) in key.values().into_iter().flatten() {
            if let Ok(command) = String::try_from(value) {
                startup.push(StartupEntry {
                    id: format!(r"{location}\{name}"),
                    location: location.clone(),
                    name,
                    launch: Launch::CommandLine(command),
                    all_users: matches!(view, View::Machine),
                });
            }
        }
    }
    startup.extend(leftovers::shortcuts());
    (startup.into_iter())
        .filter(|startup| !disabled(startup))
        .map(|startup| {
            let folder = !startup.id.starts_with("HK");
            let when = if folder || !startup.location.ends_with("RunOnce") {
                "at every sign-in"
            } else {
                "once, at the next sign-in"
            };
            Entry {
                machine: startup.all_users,
                facts: json!({ "location": startup.location, "name": startup.name }),
                ..entry(
                    if folder {
                        Source::StartupFolder
                    } else {
                        Source::Run
                    },
                    startup.id,
                    startup.name,
                    vec![startup.launch],
                    when,
                )
            }
        })
        .collect()
}

/// Turned off in Task Manager, which records that under the hive and view of the entry.
fn disabled(startup: &StartupEntry) -> bool {
    let (hive, kind) = match startup.location.as_str() {
        _ if !startup.id.starts_with("HK") => (
            if startup.all_users {
                &LOCAL_MACHINE
            } else {
                &CURRENT_USER
            },
            "StartupFolder",
        ),
        location if location.starts_with(r"HKCU\") && location.ends_with(r"\Run") => {
            (&CURRENT_USER, "Run")
        }
        location
            if location.starts_with(r"HKLM\SOFTWARE\WOW6432Node\")
                && location.ends_with(r"\Run") =>
        {
            (&LOCAL_MACHINE, "Run32")
        }
        location
            if location.starts_with(r"HKLM\")
                && location.ends_with(r"\Run")
                && !location.contains("Policies") =>
        {
            (&LOCAL_MACHINE, "Run")
        }
        _ => return false,
    };
    (hive.open(format!(r"{APPROVED}\{kind}")))
        .and_then(|key| key.get_bytes(&startup.name))
        .is_ok_and(|approval| disabled_in_task_manager(&approval))
}

const ACTIVE_SETUP: &str = r"SOFTWARE\Microsoft\Active Setup\Installed Components";

/// Components whose `StubPath` runs once for each user who signs in after it is installed.
fn active_setup() -> Vec<Entry> {
    let mut entries = Vec::new();
    for view in MACHINE_VIEWS {
        let Some(root) = view.open(ACTIVE_SETUP) else {
            continue;
        };
        for component in root.keys().into_iter().flatten() {
            let Ok(key) = root.open(&component) else {
                continue;
            };
            let installed = !matches!(key.get_u32("IsInstalled"), Ok(0))
                && key
                    .get_string("IsInstalled")
                    .map_or(true, |text| text.trim() != "0");
            let Some(stub) = key
                .get_string("StubPath")
                .ok()
                .filter(|stub| !stub.trim().is_empty())
            else {
                continue;
            };
            if !installed {
                continue;
            }
            let path = view.display(&format!(r"{ACTIVE_SETUP}\{component}"));
            let name = (key.get_string("").ok())
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| component.clone());
            entries.push(Entry {
                facts: json!({ "key": path, "component": component }),
                ..entry(
                    Source::ActiveSetup,
                    format!(r"{path}\StubPath"),
                    name,
                    vec![Launch::CommandLine(stub)],
                    "once for each user, at the first sign-in after it is installed or updated",
                )
            });
        }
    }
    entries
}

const MONITORS: &str = r"SYSTEM\CurrentControlSet\Control\Print\Monitors";

/// DLLs the print spooler loads as SYSTEM.
fn print_monitors() -> Vec<Entry> {
    let Ok(root) = LOCAL_MACHINE.open(MONITORS) else {
        return Vec::new();
    };
    (root.keys().into_iter().flatten())
        .filter_map(|name| {
            let driver = root
                .open(&name)
                .and_then(|key| key.get_string("Driver"))
                .ok()?;
            let path = system_file(driver.trim(), "dll");
            Some(Entry {
                privileged: Some("LocalSystem".into()),
                facts: json!({ "key": format!(r"HKLM\{MONITORS}\{name}"), "driver": driver }),
                ..entry(
                    Source::PrintMonitor,
                    format!(r"HKLM\{MONITORS}\{name}"),
                    name,
                    vec![Launch::Program {
                        path,
                        args: String::new(),
                    }],
                    "whenever the print spooler starts",
                )
            })
        })
        .collect()
}

/// `name` in System32, with `extension` when it has none; a path is kept as it is.
fn system_file(name: &str, extension: &str) -> String {
    if name.contains('\\') {
        return name.into();
    }
    let name = if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.{extension}")
    };
    format!(r"%SystemRoot%\System32\{name}")
}

const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

/// Winlogon values that differ from Windows' defaults. Windows reads `Shell` from the user's own
/// key too.
fn winlogon() -> Vec<Entry> {
    let root = machine::variable("SystemRoot").unwrap_or(r"C:\Windows");
    let mut entries = Vec::new();
    for (view, names) in [
        (
            View::Machine,
            &["Shell", "Userinit", "Taskman", "AppSetup", "VmApplet"][..],
        ),
        (View::User, &["Shell"][..]),
    ] {
        let Some(key) = view.open(WINLOGON) else {
            continue;
        };
        for &name in names {
            let Ok(value) = key.get_string(name) else {
                continue;
            };
            let extras = winlogon_extras(name, &value, root);
            if extras.is_empty() {
                continue;
            }
            entries.push(Entry {
                machine: !matches!(view, View::User),
                facts: json!({ "key": view.display(WINLOGON), "value": value }),
                ..entry(
                    Source::Hijack(Hijack::Winlogon),
                    view.display(&format!(r"{WINLOGON}\{name}")),
                    name.into(),
                    extras.into_iter().map(Launch::CommandLine).collect(),
                    "at every sign-in",
                )
            });
        }
    }
    entries
}

const WINDOWS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";

fn appinit() -> Vec<Entry> {
    let mut entries = Vec::new();
    for view in MACHINE_VIEWS {
        let Some(key) = view.open(WINDOWS) else {
            continue;
        };
        let Some(value) = key
            .get_string("AppInit_DLLs")
            .ok()
            .filter(|v| !v.trim().is_empty())
        else {
            continue;
        };
        let loaded = matches!(key.get_u32("LoadAppInit_DLLs"), Ok(1));
        let launches = (value.split([',', ' ']))
            .filter(|dll| !dll.is_empty())
            .map(|dll| Launch::Program {
                path: dll.into(),
                args: String::new(),
            })
            .collect();
        entries.push(Entry {
            facts: json!({
                "key": view.display(WINDOWS),
                "value": value,
                "loaded": loaded,
                "require_signed": key.get_u32("RequireSignedAppInit_DLLs").ok(),
            }),
            ..entry(
                Source::Hijack(Hijack::AppInit { loaded }),
                view.display(&format!(r"{WINDOWS}\AppInit_DLLs")),
                "AppInit_DLLs".into(),
                launches,
                "whenever a program loads user32.dll",
            )
        });
    }
    entries
}

const IFEO: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const SILENT_EXIT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
const FLG_MONITOR_SILENT_PROCESS_EXIT: u32 = 0x200;

/// Debuggers set for a program, also for a program at one path only (`UseFilter`), and silent
/// process exit monitors that are switched on. Keys the user may not read are skipped.
fn image_file_execution_options() -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen = Vec::new();
    let mut add = |entry: Entry, exe: &str| {
        let key = (
            exe.to_lowercase(),
            entry.source,
            entry.facts["value"].to_string().to_lowercase(),
        );
        if !seen.contains(&key) {
            seen.push(key);
            entries.push(entry);
        }
    };
    for view in MACHINE_VIEWS {
        let Some(root) = view.open(IFEO) else {
            continue;
        };
        for exe in root.keys().into_iter().flatten() {
            let Ok(key) = root.open(&exe) else {
                continue;
            };
            if let Some(entry) = debugger(view, &key, &exe, &exe) {
                add(entry, &exe);
            }
            for filter in key.keys().into_iter().flatten() {
                let path = format!(r"{exe}\{filter}");
                if let Some(entry) = key
                    .open(&filter)
                    .ok()
                    .and_then(|sub| debugger(view, &sub, &path, &exe))
                {
                    add(entry, &path);
                }
            }
            if global_flag(&key) & FLG_MONITOR_SILENT_PROCESS_EXIT == 0 {
                continue;
            }
            let Some(monitor) = view.open(&format!(r"{SILENT_EXIT}\{exe}")) else {
                continue;
            };
            let mode = monitor.get_u32("ReportingMode").unwrap_or(0);
            let Some(program) = monitor
                .get_string("MonitorProcess")
                .ok()
                .filter(|p| !p.trim().is_empty())
            else {
                continue;
            };
            if mode & 1 == 0 {
                continue;
            }
            let entry = Entry {
                facts: json!({ "key": view.display(&format!(r"{SILENT_EXIT}\{exe}")), "value": program }),
                ..entry(
                    Source::Hijack(Hijack::SilentProcessExit),
                    view.display(&format!(r"{SILENT_EXIT}\{exe}\MonitorProcess")),
                    exe.clone(),
                    vec![Launch::CommandLine(program)],
                    &format!("whenever {exe} exits"),
                )
            };
            add(entry, &exe);
        }
    }
    entries
}

/// The `Debugger` of the IFEO key at `path`; a filter key names the program's full path.
fn debugger(view: View, key: &Key, path: &str, exe: &str) -> Option<Entry> {
    let debugger = key
        .get_string("Debugger")
        .ok()
        .filter(|d| !d.trim().is_empty())?;
    let name = key
        .get_string("FilterFullPath")
        .unwrap_or_else(|_| exe.to_string());
    Some(Entry {
        facts: json!({ "key": view.display(&format!(r"{IFEO}\{path}")), "value": debugger }),
        ..entry(
            Source::Hijack(Hijack::IfeoDebugger),
            view.display(&format!(r"{IFEO}\{path}\Debugger")),
            name.clone(),
            vec![Launch::CommandLine(debugger)],
            &format!("whenever {name} is started"),
        )
    })
}

/// `GlobalFlag`, stored as a number or as hexadecimal text.
fn global_flag(key: &Key) -> u32 {
    key.get_u32("GlobalFlag").unwrap_or_else(|_| {
        let text = key.get_string("GlobalFlag").unwrap_or_default();
        let text = text.trim();
        let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
        hex.map_or_else(
            || text.parse().ok(),
            |hex| u32::from_str_radix(hex, 16).ok(),
        )
        .unwrap_or(0)
    })
}

const SESSION_MANAGER: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";

/// Native programs the session manager runs at boot, other than disk checking.
fn boot_execute() -> Vec<Entry> {
    let items = (LOCAL_MACHINE.open(SESSION_MANAGER))
        .and_then(|key| key.get_multi_string("BootExecute"))
        .unwrap_or_default();
    (items.into_iter())
        .filter(|item| !item.trim().is_empty() && !boot_execute_default(item))
        .map(|item| {
            let item = item.trim().to_string();
            let (program, args) = item.split_once(' ').unwrap_or((&item, ""));
            let program = if program.eq_ignore_ascii_case("autocheck") {
                args.split_whitespace().next().unwrap_or(program)
            } else {
                program
            };
            Entry {
                privileged: Some("SYSTEM".into()),
                facts: json!({ "key": format!(r"HKLM\{SESSION_MANAGER}"), "value": item }),
                ..entry(
                    Source::Hijack(Hijack::BootExecute),
                    format!(r"HKLM\{SESSION_MANAGER}\BootExecute\{program}"),
                    program.into(),
                    vec![Launch::Program {
                        path: system_file(program, "exe"),
                        args: String::new(),
                    }],
                    "at boot",
                )
            }
        })
        .collect()
}

const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";

/// Packages the Local Security Authority loads; the audit keeps those not signed for Windows.
fn lsa_packages() -> Vec<Entry> {
    let mut entries = Vec::new();
    for (path, value) in [
        (LSA.to_string(), "Authentication Packages"),
        (LSA.to_string(), "Notification Packages"),
        (LSA.to_string(), "Security Packages"),
        (format!(r"{LSA}\OSConfig"), "Security Packages"),
    ] {
        let items = (LOCAL_MACHINE.open(&path))
            .and_then(|key| key.get_multi_string(value))
            .unwrap_or_default();
        for item in items {
            let package = item.trim().trim_matches('"');
            if package.is_empty() {
                continue;
            }
            entries.push(Entry {
                privileged: Some("SYSTEM".into()),
                facts: json!({ "key": format!(r"HKLM\{path}"), "value": package }),
                ..entry(
                    Source::Hijack(Hijack::LsaPackage),
                    format!(r"HKLM\{path}\{value}\{package}"),
                    package.into(),
                    vec![Launch::Program {
                        path: system_file(package, "dll"),
                        args: String::new(),
                    }],
                    "at boot",
                )
            });
        }
    }
    entries
}

/// Command-line and script consumers in `root\subscription` that a binding ties to a filter.
/// The namespace is readable without administrator rights.
fn wmi_consumers() -> windows::core::Result<Vec<Entry>> {
    const RPC_C_AUTHN_WINNT: u32 = 10;
    const RPC_C_AUTHZ_NONE: u32 = 0;
    let services: IWbemServices = unsafe {
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;
        let empty = BSTR::new();
        let services = locator.ConnectServer(
            &BSTR::from(r"ROOT\subscription"),
            &empty,
            &empty,
            &empty,
            0,
            &empty,
            None,
        )?;
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )?;
        services
    };
    let bindings: Vec<(String, String)> = (query(
        &services,
        "SELECT Filter, Consumer FROM __FilterToConsumerBinding",
    )?
    .iter())
    .filter_map(|binding| {
        Some((
            text(binding, "Consumer")?,
            text(binding, "Filter").unwrap_or_default(),
        ))
    })
    .collect();
    let mut entries = Vec::new();
    for class in ["CommandLineEventConsumer", "ActiveScriptEventConsumer"] {
        for consumer in query(&services, &format!("SELECT * FROM {class}"))? {
            let Some(relpath) = text(&consumer, "__RELPATH") else {
                continue;
            };
            let Some((_, filter)) = (bindings.iter())
                .find(|(bound, _)| bound.to_lowercase().ends_with(&relpath.to_lowercase()))
            else {
                continue;
            };
            let field = |name| text(&consumer, name).filter(|value| !value.trim().is_empty());
            let (launches, value) = match class {
                "CommandLineEventConsumer" => {
                    let template = field("CommandLineTemplate").unwrap_or_default();
                    let launch = match field("ExecutablePath") {
                        Some(path) => Launch::Program {
                            path,
                            args: template.clone(),
                        },
                        None => Launch::CommandLine(template.clone()),
                    };
                    (vec![launch], template)
                }
                _ => {
                    let engine = field("ScriptingEngine").unwrap_or_default();
                    match field("ScriptFileName") {
                        Some(path) => (
                            vec![Launch::Program {
                                path: path.clone(),
                                args: String::new(),
                            }],
                            format!("{engine} {path}"),
                        ),
                        None => (
                            Vec::new(),
                            format!("{engine}: {}", field("ScriptText").unwrap_or_default()),
                        ),
                    }
                }
            };
            entries.push(Entry {
                privileged: Some("SYSTEM".into()),
                facts: json!({ "consumer": relpath, "filter": filter, "value": value }),
                ..entry(
                    Source::Hijack(Hijack::WmiConsumer),
                    format!(r"root\subscription:{relpath}"),
                    field("Name").unwrap_or_else(|| relpath.clone()),
                    launches,
                    "whenever its event filter matches",
                )
            });
        }
    }
    Ok(entries)
}

fn query(services: &IWbemServices, wql: &str) -> windows::core::Result<Vec<IWbemClassObject>> {
    let flags = WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_FORWARD_ONLY.0 | WBEM_FLAG_RETURN_IMMEDIATELY.0);
    let rows = unsafe { services.ExecQuery(&BSTR::from("WQL"), &BSTR::from(wql), flags, None)? };
    let mut objects = Vec::new();
    loop {
        let mut row = [None];
        let mut returned = 0;
        unsafe { rows.Next(WBEM_INFINITE, &mut row, &mut returned) }.ok()?;
        match row[0].take() {
            Some(object) if returned == 1 => objects.push(object),
            _ => return Ok(objects),
        }
    }
}

fn text(object: &IWbemClassObject, name: &str) -> Option<String> {
    let mut value = VARIANT::default();
    unsafe { object.Get(&HSTRING::from(name), 0, &mut value, None, None) }.ok()?;
    BSTR::try_from(&value)
        .ok()
        .map(|text| text.display().to_string())
}

fn places() -> Places {
    let folder = |id| junk::windows::known_folder(id).map(|path| path.display().to_string());
    let mut user: Vec<(Place, String)> = [
        (Place::Downloads, &FOLDERID_Downloads),
        (Place::Desktop, &FOLDERID_Desktop),
        (Place::Public, &FOLDERID_Public),
    ]
    .into_iter()
    .filter_map(|(place, id)| Some((place, folder(id)?)))
    .collect();
    let temp = std::env::temp_dir();
    user.push((Place::Temp, temp.display().to_string()));
    if let Ok(long) = std::fs::canonicalize(&temp) {
        let long = long.display().to_string();
        user.push((Place::Temp, long.trim_start_matches(r"\\?\").to_string()));
    }
    Places {
        profiles: folder(&FOLDERID_UserProfiles).unwrap_or_default(),
        windows: machine::variable("SystemRoot").unwrap_or_default().into(),
        user,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// Reads this machine's real configuration; it only reads.
    #[test]
    fn the_machine_scope_reports_nothing() {
        assert!(
            super::super::scan(crate::Scope::Machine)
                .unwrap()
                .is_empty()
        );
    }

    /// Reads this machine's real configuration; it only reads.
    #[test]
    fn this_machines_autostart_entries_are_read() {
        let started = Instant::now();
        let inventory = inventory().unwrap();
        let read = started.elapsed();
        let count = |source: Source| {
            inventory
                .entries
                .iter()
                .filter(|e| e.source == source)
                .count()
        };
        eprintln!(
            "read in {read:?}: {} services, {} drivers, {} tasks, {} run values, {} shortcuts, \
             {} active setup, {} print monitors, {} other",
            count(Source::Service),
            count(Source::Driver),
            count(Source::Task),
            count(Source::Run),
            count(Source::StartupFolder),
            count(Source::ActiveSetup),
            count(Source::PrintMonitor),
            inventory
                .entries
                .iter()
                .filter(|e| matches!(e.source, Source::Hijack(_)))
                .count(),
        );
        // An error would look like no subscriptions; the namespace must be readable unelevated.
        let com = Com::init().unwrap();
        wmi_consumers().unwrap();
        drop(com);
        let system = System::default();
        let started = Instant::now();
        let findings = super::super::audit(&inventory, &system);
        eprintln!(
            "audited in {:?}: {} distinct files verified, {} findings",
            started.elapsed(),
            system.signatures.borrow().len(),
            findings.len()
        );
        assert!(count(Source::Service) > 0 && count(Source::Driver) > 0 && count(Source::Task) > 0);
        assert!(inventory.entries.iter().all(|entry| !entry.id.is_empty()));
    }
}
