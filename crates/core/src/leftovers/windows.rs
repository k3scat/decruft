use std::io;
use std::path::Path;

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, RPC_E_CHANGED_MODE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRule3, NET_FW_ACTION_ALLOW, NET_FW_RULE_DIR_IN, NetFwPolicy2,
};
use windows::Win32::System::ApplicationInstallationAndServicing::{
    INSTALLSTATE_UNKNOWN, MsiQueryProductStateW,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    CoUninitialize, IDispatch, IPersistFile, STGM_READ,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::TaskScheduler::*;
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{
    FOLDERID_CommonStartup, FOLDERID_Startup, IShellLinkDataList, IShellLinkW, KF_FLAG_DEFAULT,
    SHGetKnownFolderPath, SLDF_HAS_DARWINID, SLGP_RAWPATH, ShellLink,
};
use windows::core::{BSTR, GUID, HSTRING, Interface};
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE};

use super::{
    FirewallRule, Host, InprocServer, InstalledApp, Inventory, Launch, MsiRegistration,
    PathVariable, Principal, SHELL_CLASSES, SHELL_HANDLERS, Service, ShellExtension, Start,
    StartupEntry, Task,
};
use crate::{Scope, security};

/// The machine as the scanning process sees it.
pub struct System;

impl Host for System {
    fn exists(&self, path: &str) -> bool {
        probe(path) != Probe::Missing
    }

    fn is_file(&self, path: &str) -> bool {
        !matches!(probe(path), Probe::Missing | Probe::Dir)
    }

    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn machine_var(&self, name: &str) -> Option<String> {
        crate::machine::variable(name).map(String::from)
    }
}

#[derive(PartialEq)]
enum Probe {
    Missing,
    File,
    Dir,
    Unknown,
}

/// Only "file/path not found" means missing. std also maps network errors to `NotFound`, and a
/// share that drops mid-scan must not make its files look deleted.
fn probe(path: &str) -> Probe {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_dir() => Probe::Dir,
        Ok(_) => Probe::File,
        Err(error)
            if [ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND]
                .iter()
                .any(|code| error.raw_os_error() == Some(code.0 as i32)) =>
        {
            Probe::Missing
        }
        Err(_) => Probe::Unknown,
    }
}

/// With [`Scope::Machine`], only what the elevated helper removes, read from HKLM alone: uninstall
/// entries, `Run` values, the system `PATH` and shell extensions registered for all users. No
/// HKCU, no Startup folder shortcuts, tasks, services or firewall rules.
pub fn inventory(scope: Scope) -> io::Result<Inventory> {
    if scope == Scope::Machine {
        return Ok(Inventory {
            apps: installed_apps(&MACHINE_VIEWS),
            startup: run_values(&MACHINE_VIEWS),
            path: path_variables(Scope::Machine),
            shell_extensions: shell_extensions(Scope::Machine),
            ..Inventory::default()
        });
    }
    let _com = Com::init()?;
    let mut startup = run_values(&VIEWS);
    startup.extend(shortcuts());
    // The firewall API fails when its service is stopped, as under a third-party firewall.
    let (firewall, firewall_unavailable) = match firewall_rules() {
        Ok(rules) => (rules, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    Ok(Inventory {
        apps: installed_apps(&VIEWS),
        startup,
        tasks: tasks()?,
        services: services(),
        firewall,
        firewall_unavailable,
        path: path_variables(Scope::User),
        shell_extensions: shell_extensions(Scope::User),
    })
}

pub(crate) struct Com;

impl Com {
    /// Joins the caller's apartment when the thread already has one of another kind.
    pub(crate) fn init() -> io::Result<Option<Com>> {
        let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if result == RPC_E_CHANGED_MODE {
            return Ok(None);
        }
        result.ok()?;
        Ok(Some(Com))
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum View {
    Machine,
    Machine32,
    User,
}

pub(crate) const VIEWS: [View; 3] = [View::Machine, View::Machine32, View::User];
pub(crate) const MACHINE_VIEWS: [View; 2] = [View::Machine, View::Machine32];

impl View {
    pub(crate) fn open(self, path: &str) -> Option<Key> {
        match self {
            View::Machine => LOCAL_MACHINE.options().read().wow64_64().open(path),
            View::Machine32 => LOCAL_MACHINE.options().read().wow64_32().open(path),
            View::User => CURRENT_USER.open(path),
        }
        .ok()
    }

    /// The path as regedit shows it.
    pub(crate) fn display(self, path: &str) -> String {
        match self {
            View::Machine => format!(r"HKLM\{path}"),
            View::Machine32 => {
                let path = path.replacen(r"SOFTWARE\", r"SOFTWARE\WOW6432Node\", 1);
                format!(r"HKLM\{path}")
            }
            View::User => format!(r"HKCU\{path}"),
        }
    }
}

const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

fn installed_apps(views: &[View]) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for &view in views {
        let Some(root) = view.open(UNINSTALL) else {
            continue;
        };
        let Ok(names) = root.keys() else {
            continue;
        };
        for name in names {
            let Ok(key) = root.open(&name) else {
                continue;
            };
            let string = |value| key.get_string(value).ok().filter(|s| !s.trim().is_empty());
            // Windows hides these from installed apps on purpose.
            if matches!(key.get_u32("SystemComponent"), Ok(1)) {
                continue;
            }
            let Some(display_name) = string("DisplayName") else {
                continue;
            };
            let msi = matches!(key.get_u32("WindowsInstaller"), Ok(1));
            apps.push(InstalledApp {
                key: view.display(&format!(r"{UNINSTALL}\{name}")),
                name: display_name,
                install_location: string("InstallLocation"),
                uninstall_string: string("UninstallString")
                    .or_else(|| string("QuietUninstallString")),
                msi: msi.then(|| msi_registration(&name)),
                bundle: key.get_value("BundleCachePath").is_ok(),
            });
        }
    }
    apps
}

fn msi_registration(product_code: &str) -> MsiRegistration {
    match unsafe { MsiQueryProductStateW(&HSTRING::from(product_code)) } {
        INSTALLSTATE_UNKNOWN => MsiRegistration::Unregistered,
        // Not a product code, or corrupt registration data.
        state if state.0 < 0 => MsiRegistration::Unknown,
        _ => MsiRegistration::Registered,
    }
}

const RUN_KEYS: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
];

pub(crate) fn run_values(views: &[View]) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    for &view in views {
        for path in RUN_KEYS {
            let Some(key) = view.open(path) else {
                continue;
            };
            let Ok(values) = key.values() else {
                continue;
            };
            let location = view.display(path);
            for (name, value) in values {
                let Ok(command) = String::try_from(value) else {
                    continue;
                };
                let name = if name.is_empty() {
                    "(Default)".into()
                } else {
                    name
                };
                entries.push(StartupEntry {
                    id: format!(r"{location}\{name}"),
                    location: location.clone(),
                    name,
                    launch: Launch::CommandLine(command),
                    all_users: !matches!(view, View::User),
                });
            }
        }
    }
    entries
}

pub(crate) fn shortcuts() -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    for folder in [FOLDERID_Startup, FOLDERID_CommonStartup] {
        let Some(dir) = known_folder(&folder) else {
            continue;
        };
        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        for file in files.flatten() {
            let path = file.path();
            let is_link = path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"));
            let Some((target, args)) = is_link.then(|| shortcut(&path)).flatten() else {
                continue;
            };
            entries.push(StartupEntry {
                location: dir.clone(),
                name: file.file_name().to_string_lossy().into(),
                id: path.display().to_string(),
                launch: Launch::Program { path: target, args },
                all_users: folder == FOLDERID_CommonStartup,
            });
        }
    }
    entries
}

fn known_folder(id: &GUID) -> Option<String> {
    unsafe {
        let path = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let text = path.to_string().ok();
        CoTaskMemFree(Some(path.0 as *const _));
        text
    }
}

/// Target and arguments of a shortcut; `None` when it does not point to a file path.
pub(crate) fn shortcut(path: &Path) -> Option<(String, String)> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let file: IPersistFile = link.cast().ok()?;
        file.Load(&HSTRING::from(path), STGM_READ).ok()?;
        // Advertised shortcuts are resolved by Windows Installer, not through their path.
        let flags = link.cast::<IShellLinkDataList>().ok()?.GetFlags().ok()?;
        if flags & SLDF_HAS_DARWINID.0 as u32 != 0 {
            return None;
        }
        let mut target = [0u16; 1024];
        link.GetPath(&mut target, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
            .ok()?;
        let mut args = [0u16; 4096];
        link.GetArguments(&mut args).ok()?;
        let target = from_wide(&target);
        (!target.is_empty()).then(|| (target, from_wide(&args)))
    }
}

fn from_wide(buffer: &[u16]) -> String {
    let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

/// Needs COM initialised on the calling thread.
pub(crate) fn tasks() -> io::Result<Vec<Task>> {
    let mut tasks = Vec::new();
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let local = VARIANT::default();
        service.Connect(&local, &local, &local, &local)?;
        collect_tasks(&service.GetFolder(&BSTR::from(r"\"))?, &mut tasks);
    }
    Ok(tasks)
}

/// Skips folders and tasks the current user may not read.
unsafe fn collect_tasks(folder: &ITaskFolder, out: &mut Vec<Task>) {
    unsafe {
        if let Ok(registered) = folder.GetTasks(TASK_ENUM_HIDDEN.0) {
            for i in 1..=registered.Count().unwrap_or(0) {
                let task = registered.get_Item(&VARIANT::from(i));
                if let Some(task) = task.ok().and_then(|task| read_task(&task)) {
                    out.push(task);
                }
            }
        }
        if let Ok(folders) = folder.GetFolders(0) {
            for i in 1..=folders.Count().unwrap_or(0) {
                if let Ok(subfolder) = folders.get_Item(&VARIANT::from(i)) {
                    collect_tasks(&subfolder, out);
                }
            }
        }
    }
}

pub(crate) unsafe fn read_task(task: &IRegisteredTask) -> Option<Task> {
    unsafe {
        let definition = task.Definition().ok()?;
        let actions = definition.Actions().ok()?;
        let mut count = 0;
        actions.Count(&mut count).ok()?;
        let mut launches = Vec::new();
        for i in 1..=count {
            let action = actions.get_Item(i).ok()?;
            let mut kind = TASK_ACTION_TYPE::default();
            action.Type(&mut kind).ok()?;
            if kind != TASK_ACTION_EXEC {
                continue;
            }
            let exec: IExecAction = action.cast().ok()?;
            let (mut path, mut args) = (BSTR::new(), BSTR::new());
            exec.Path(&mut path).ok()?;
            exec.Arguments(&mut args).ok()?;
            launches.push(Launch::Program {
                path: path.display().to_string(),
                args: args.display().to_string(),
            });
        }
        Some(Task {
            path: task.Path().ok()?.display().to_string(),
            enabled: task.Enabled().ok()?.as_bool(),
            actions: launches,
            principal: (definition.Principal().ok())
                .map(|principal| read_principal(&principal))
                .unwrap_or_default(),
        })
    }
}

unsafe fn read_principal(principal: &IPrincipal) -> Principal {
    let (mut user, mut group) = (BSTR::new(), BSTR::new());
    let mut logon = TASK_LOGON_TYPE::default();
    let mut level = TASK_RUNLEVEL_TYPE::default();
    unsafe {
        let _ = principal.UserId(&mut user);
        let _ = principal.GroupId(&mut group);
        let _ = principal.LogonType(&mut logon);
        let _ = principal.RunLevel(&mut level);
    }
    let sid = |name: &BSTR| {
        let name = name.display().to_string();
        (!name.trim().is_empty())
            .then(|| security::account_sid(name.trim()))
            .flatten()
    };
    Principal {
        user: sid(&user),
        group: sid(&group),
        service_account: logon == TASK_LOGON_SERVICE_ACCOUNT,
        highest: level == TASK_RUNLEVEL_HIGHEST,
    }
}

const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
const DRIVER_TYPES: u32 = 0x1 | 0x2 | 0x8;
const PROCESS_TYPES: u32 = 0x10 | 0x20;
const USER_SERVICE: u32 = 0x40;
const USER_SERVICE_INSTANCE: u32 = 0x80;

/// Reads the service database itself: the SCM hides some services from unelevated callers and
/// does not list drivers that were loaded without it.
pub(crate) fn services() -> Vec<Service> {
    let Ok(root) = LOCAL_MACHINE.open(SERVICES) else {
        return Vec::new();
    };
    let Ok(names) = root.keys() else {
        return Vec::new();
    };
    names
        .filter_map(|name| {
            let key = root.open(&name).ok()?;
            let kind = key.get_u32("Type").ok()?;
            // Per-user instances repeat their template; a delete flag means removal awaits a reboot.
            if kind & (DRIVER_TYPES | PROCESS_TYPES) == 0
                || kind & USER_SERVICE_INSTANCE != 0
                || matches!(key.get_u32("DeleteFlag"), Ok(1))
            {
                return None;
            }
            let start = match key.get_u32("Start") {
                Ok(0) => Start::Boot,
                Ok(1) => Start::System,
                Ok(2) => Start::Auto,
                Ok(4) => Start::Disabled,
                _ => Start::Demand,
            };
            Some(Service {
                display_name: display_name(key.get_string("DisplayName").ok(), &name),
                image_path: key.get_string("ImagePath").unwrap_or_default(),
                driver: kind & DRIVER_TYPES != 0,
                start,
                service_dll: (key.open("Parameters"))
                    .and_then(|parameters| parameters.get_string("ServiceDll"))
                    .or_else(|_| key.get_string("ServiceDll"))
                    .ok(),
                account: key.get_string("ObjectName").ok(),
                per_user: kind & USER_SERVICE != 0,
                name,
            })
        })
        .collect()
}

/// Needs COM initialised on the calling thread.
fn firewall_rules() -> windows::core::Result<Vec<FirewallRule>> {
    let mut rules = Vec::new();
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
        let all: IEnumVARIANT = policy.Rules()?._NewEnum()?.cast()?;
        loop {
            let mut batch: [VARIANT; 64] = std::array::from_fn(|_| VARIANT::default());
            let mut fetched = 0;
            all.Next(&mut batch, &mut fetched).ok()?;
            for item in &batch[..fetched as usize] {
                let rule: INetFwRule = IDispatch::try_from(item)?.cast()?;
                rules.push(read_rule(&rule));
            }
            if (fetched as usize) < batch.len() {
                return Ok(rules);
            }
        }
    }
}

unsafe fn read_rule(rule: &INetFwRule) -> FirewallRule {
    let text = |value: windows::core::Result<BSTR>| {
        value.map(|t| t.display().to_string()).unwrap_or_default()
    };
    unsafe {
        FirewallRule {
            name: text(rule.Name()),
            application: text(rule.ApplicationName()),
            grouping: text(rule.Grouping()),
            package: (rule.cast::<INetFwRule3>())
                .map(|rule| text(rule.LocalAppPackageId()))
                .unwrap_or_default(),
            inbound: rule.Direction() == Ok(NET_FW_RULE_DIR_IN),
            allow: rule.Action() == Ok(NET_FW_ACTION_ALLOW),
            enabled: rule.Enabled().is_ok_and(|enabled| enabled.as_bool()),
        }
    }
}

/// The raw system and user `PATH` values, unexpanded; with [`Scope::Machine`] only the system's.
pub(crate) fn path_variables(scope: Scope) -> Vec<PathVariable> {
    let system = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    [
        (
            true,
            LOCAL_MACHINE.open(system),
            format!(r"HKLM\{system}\Path"),
        ),
        (
            false,
            CURRENT_USER.open("Environment"),
            r"HKCU\Environment\Path".into(),
        ),
    ]
    .into_iter()
    .filter(|(machine, _, _)| *machine || scope == Scope::User)
    .filter_map(|(machine, key, location)| {
        Some(PathVariable {
            value: key.ok()?.get_string("Path").ok()?,
            location,
            machine,
        })
    })
    .collect()
}

/// Handlers registered for all users and, unless `scope` is [`Scope::Machine`], for the current
/// user. Handler keys are shared by both registry views; the classes they name are not.
fn shell_extensions(scope: Scope) -> Vec<ShellExtension> {
    let views: &[View] = match scope {
        Scope::User => &[View::Machine, View::User],
        Scope::Machine => &[View::Machine],
    };
    let mut extensions = Vec::new();
    for &view in views {
        for class in SHELL_CLASSES {
            for kind in SHELL_HANDLERS {
                let path = format!(r"SOFTWARE\Classes\{class}\shellex\{kind}");
                let Some(handlers) = view.open(&path) else {
                    continue;
                };
                for name in handlers.keys().into_iter().flatten() {
                    let path = format!(r"{path}\{name}");
                    let value = (view.open(&path))
                        .and_then(|key| key.get_string("").ok())
                        .unwrap_or_default();
                    // The class is the default value, or else the key's name.
                    let Some(clsid) = [value.trim(), name.trim()]
                        .into_iter()
                        .find(|t| is_clsid(t))
                    else {
                        continue;
                    };
                    extensions.push(ShellExtension {
                        key: view.display(&path),
                        servers: inproc_servers(clsid, scope),
                        clsid: clsid.to_string(),
                    });
                }
            }
        }
    }
    extensions
}

fn is_clsid(text: &str) -> bool {
    let parts: Vec<_> = (text.strip_prefix('{'))
        .and_then(|text| text.strip_suffix('}'))
        .map_or_else(Vec::new, |text| text.split('-').collect());
    parts.iter().map(|part| part.len()).eq([8, 4, 4, 4, 12])
        && parts
            .iter()
            .all(|part| part.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Where COM finds the class's in-process server, as the merged classes view would: for each
/// bitness, the current user's registration before the machine's. With [`Scope::Machine`], only
/// the machine's.
fn inproc_servers(clsid: &str, scope: Scope) -> Vec<InprocServer> {
    let native = format!(r"SOFTWARE\Classes\CLSID\{clsid}");
    let wow = format!(r"SOFTWARE\Classes\WOW6432Node\CLSID\{clsid}");
    [
        [(View::User, &native), (View::Machine, &native)],
        [(View::User, &wow), (View::Machine32, &native)],
    ]
    .map(|registrations| {
        registrations
            .into_iter()
            .filter(|(view, _)| scope == Scope::User || !matches!(view, View::User))
    })
    .into_iter()
    .filter_map(|registrations| {
        registrations.into_iter().find_map(|(view, path)| {
            let server = view.open(&format!(r"{path}\InprocServer32"))?;
            let treat_as = view.open(&format!(r"{path}\TreatAs")).is_some();
            Some(InprocServer {
                key: view.display(&format!(r"{path}\InprocServer32")),
                machine: !matches!(view, View::User),
                path: (server.get_string("").ok())
                    .filter(|path| !treat_as && !path.trim().is_empty()),
            })
        })
    })
    .collect()
}

/// `DisplayName` is often an indirect resource string, sometimes with a fallback after `;`.
fn display_name(raw: Option<String>, service: &str) -> String {
    match raw {
        Some(name) if name.starts_with('@') => name
            .rsplit_once(';')
            .map_or(service, |(_, fallback)| fallback)
            .to_string(),
        Some(name) if !name.trim().is_empty() => name,
        _ => service.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads this machine's real registry; it only reads.
    #[test]
    fn the_machine_scope_reads_only_machine_wide_entries() {
        let inventory = inventory(Scope::Machine).unwrap();
        assert!(inventory.tasks.is_empty() && inventory.services.is_empty());
        assert!(inventory.firewall.is_empty() && inventory.firewall_unavailable.is_none());
        assert_eq!(inventory.path.len(), 1);
        assert!(inventory.path[0].machine && inventory.path[0].location.starts_with(r"HKLM\"));
        assert!(inventory.shell_extensions.iter().all(|extension| {
            extension.key.starts_with(r"HKLM\")
                && (extension.servers.iter())
                    .all(|server| server.machine && server.key.starts_with(r"HKLM\"))
        }));
        assert!(
            inventory
                .apps
                .iter()
                .all(|app| app.key.starts_with(r"HKLM\"))
        );
        assert!(
            (inventory.startup.iter())
                .all(|entry| entry.all_users && entry.id.starts_with(r"HKLM\"))
        );
    }

    /// Reads this machine's real scheduled tasks; it only reads.
    #[test]
    fn task_principals_resolve_to_sids() {
        let _com = Com::init().unwrap();
        let tasks = tasks().unwrap();
        let principals = || tasks.iter().map(|task| &task.principal);
        assert!(
            principals().any(|p| p.service_account && p.user.as_deref() == Some(security::SYSTEM))
        );
        // Windows runs some of its tasks for INTERACTIVE or Users.
        assert!(principals().any(|p| p.group.as_deref().is_some_and(|g| g.starts_with("S-1-5-"))));
    }
}
