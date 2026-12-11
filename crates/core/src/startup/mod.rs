//! What starts by itself: services, drivers, scheduled tasks, sign-in entries and the less common
//! places Windows runs code from, and which of them deserve a look.

use std::cmp::Reverse;

use serde_json::{Value, json};

use crate::leftovers::command::file_name;
use crate::leftovers::{self, Host, Launch, MachineScope, Service, Target};
use crate::{Finding, Module, Severity};

mod patterns;
mod places;
#[cfg(windows)]
mod trust;
#[cfg(windows)]
mod windows;

pub use places::{Place, Places};

/// Scans this machine and the current user. With [`crate::Scope::Machine`] it reads nothing and
/// reports nothing: none of its findings is removable.
#[cfg(windows)]
pub(crate) fn scan(scope: crate::Scope) -> std::io::Result<Vec<Finding>> {
    if scope == crate::Scope::Machine {
        return Ok(Vec::new());
    }
    Ok(audit(&windows::inventory()?, &windows::System::default()))
}

#[derive(Debug, Default)]
pub struct Inventory {
    pub entries: Vec<Entry>,
    pub places: Places,
}

/// Something Windows starts by itself.
#[derive(Debug, Clone)]
pub struct Entry {
    pub source: Source,
    /// Where it is registered: a registry value, a task path, a service name, a shortcut path or
    /// a WMI object.
    pub id: String,
    pub name: String,
    /// What it starts; for a service, its `ImagePath` as a command line.
    pub launches: Vec<Launch>,
    /// For a service or driver, whose file is found as Windows finds it.
    pub service: Option<Service>,
    /// Registered for every user or run as another account, so only machine-wide variables
    /// expand in it.
    pub machine: bool,
    /// The account it runs as, when that is the system, a service account or the kernel.
    pub privileged: Option<String>,
    /// A scheduled task marked hidden that starts at boot or sign-in.
    pub hidden: bool,
    /// When it starts, such as "at every sign-in".
    pub when: String,
    /// Facts about the registration, shown as evidence.
    pub facts: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Service,
    Driver,
    Task,
    /// A `Run` or `RunOnce` value, or one set by policy.
    Run,
    StartupFolder,
    ActiveSetup,
    PrintMonitor,
    Hijack(Hijack),
}

/// Mechanisms with few legitimate uses, each reported under its own rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hijack {
    IfeoDebugger,
    SilentProcessExit,
    /// `loaded` is `LoadAppInit_DLLs`: without it Windows ignores the list.
    AppInit {
        loaded: bool,
    },
    Winlogon,
    BootExecute,
    LsaPackage,
    WmiConsumer,
}

impl Source {
    fn id(self) -> &'static str {
        match self {
            Source::Service | Source::Driver => "service",
            Source::Task => "scheduled_task",
            Source::Run | Source::StartupFolder => "startup",
            Source::ActiveSetup => "active_setup",
            Source::PrintMonitor => "print_monitor",
            Source::Hijack(Hijack::IfeoDebugger) => "ifeo",
            Source::Hijack(Hijack::SilentProcessExit) => "silent_process_exit",
            Source::Hijack(Hijack::AppInit { .. }) => "appinit",
            Source::Hijack(Hijack::Winlogon) => "winlogon",
            Source::Hijack(Hijack::BootExecute) => "boot_execute",
            Source::Hijack(Hijack::LsaPackage) => "lsa",
            Source::Hijack(Hijack::WmiConsumer) => "wmi",
        }
    }
}

/// A scheduled task trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    Boot,
    Logon,
    Idle,
    Daily,
    Weekly,
    Monthly,
    Event,
    SessionChange,
    Custom,
    /// At a set time; `repeats` when it has a repetition interval.
    Time {
        repeats: bool,
    },
    Registration,
}

impl Trigger {
    /// Starts the task again and again by itself. A one-time time trigger and the trigger at
    /// registration start it once at most.
    pub fn recurs(self) -> bool {
        !matches!(
            self,
            Trigger::Time { repeats: false } | Trigger::Registration
        )
    }

    pub fn id(self) -> &'static str {
        match self {
            Trigger::Boot => "boot",
            Trigger::Logon => "logon",
            Trigger::Idle => "idle",
            Trigger::Daily => "daily",
            Trigger::Weekly => "weekly",
            Trigger::Monthly => "monthly",
            Trigger::Event => "event",
            Trigger::SessionChange => "session_change",
            Trigger::Custom => "custom",
            Trigger::Time { .. } => "repeating_time",
            Trigger::Registration => "registration",
        }
    }

    pub fn when(self) -> &'static str {
        match self {
            Trigger::Boot => "at boot",
            Trigger::Logon => "at sign-in",
            Trigger::Idle => "when the computer is idle",
            Trigger::Daily => "daily",
            Trigger::Weekly => "weekly",
            Trigger::Monthly => "monthly",
            Trigger::Event => "when an event is logged",
            Trigger::SessionChange => "when a session is locked, unlocked or connected",
            Trigger::Custom => "on a trigger Windows defines",
            Trigger::Time { .. } => "repeatedly",
            Trigger::Registration => "when registered",
        }
    }
}

/// Task Manager's "Disabled" for a startup entry: the first byte of its `StartupApproved` value
/// is odd (`03` or `07`; enabled entries have `02` or `06`).
pub fn disabled_in_task_manager(approval: &[u8]) -> bool {
    approval.first().is_some_and(|flags| flags & 1 == 1)
}

/// The commands of a Winlogon value that Windows does not set by default: for `Userinit`, the
/// items other than `userinit.exe`; for the other values, the whole value.
pub fn winlogon_extras(name: &str, value: &str, system_root: &str) -> Vec<String> {
    let value = value.trim();
    let is = |item: &str, file: &str| {
        let item = item.trim().trim_matches('"');
        [
            file.to_string(),
            format!(r"{system_root}\{file}"),
            format!(r"%SystemRoot%\{file}"),
            format!(r"%windir%\{file}"),
        ]
        .iter()
        .any(|default| item.eq_ignore_ascii_case(default))
    };
    let single = |default: bool| {
        if default || value.is_empty() {
            Vec::new()
        } else {
            vec![value.to_string()]
        }
    };
    match name.to_ascii_lowercase().as_str() {
        "userinit" => (value.split(','))
            .map(str::trim)
            .filter(|item| {
                !item.is_empty() && !is(item, r"system32\userinit.exe") && !is(item, "userinit.exe")
            })
            .map(String::from)
            .collect(),
        "shell" => single(is(value.trim_end_matches(','), "explorer.exe")),
        "vmapplet" => single(
            value
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .eq_ignore_ascii_case("SystemPropertiesPerformance.exe /pagefile"),
        ),
        _ => single(false),
    }
}

/// Windows' own `BootExecute` item: disk checking by `autochk`, with whatever options it was
/// scheduled with.
pub fn boot_execute_default(item: &str) -> bool {
    let words: Vec<String> = item
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    words.len() >= 2 && words[0] == "autocheck" && words[1] == "autochk"
}

/// Read-only view of the machine with the signatures of its files.
pub trait Inspect: Host {
    fn signature(&self, path: &str) -> Signature;
    /// SHA-256, size and times of a file, for evidence.
    fn file(&self, path: &str) -> Value;
    /// Someone other than an administrator can change the file, as the privilege module decides.
    fn changeable(&self, path: &str) -> bool;
}

/// The Authenticode signature of a file, embedded or in a catalog Windows has installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    Valid {
        signer: String,
        /// The chain ends in a Microsoft root and the signer is not Microsoft's publisher for
        /// third-party hardware drivers.
        microsoft: bool,
        /// The catalog that lists the file, when it is signed that way.
        catalog: Option<String>,
    },
    /// Signed, but Windows does not accept the signature.
    Invalid {
        signer: Option<String>,
        reason: String,
    },
    Unsigned,
    /// The file is of a kind that carries no signature, and no catalog lists it.
    NotSignable,
    Unreadable(String),
}

impl Signature {
    fn windows(&self) -> bool {
        matches!(
            self,
            Signature::Valid {
                microsoft: true,
                ..
            }
        )
    }

    fn evidence(&self) -> Value {
        match self {
            Signature::Valid {
                signer, catalog, ..
            } => json!({ "signature": "valid", "signer": signer, "catalog": catalog }),
            Signature::Invalid { signer, reason } => {
                json!({ "signature": "invalid", "signer": signer, "reason": reason })
            }
            Signature::Unsigned => json!({ "signature": "unsigned" }),
            Signature::NotSignable => json!({ "signature": "not_signable" }),
            Signature::Unreadable(error) => json!({ "signature": "unreadable", "reason": error }),
        }
    }
}

/// Applies the rules to collected entries, sorted most severe first.
pub fn audit(inventory: &Inventory, host: &dyn Inspect) -> Vec<Finding> {
    let mut findings: Vec<Finding> = (inventory.entries.iter())
        .flat_map(|entry| audit_entry(entry, &inventory.places, host))
        .collect();
    findings.sort_by_key(|finding| Reverse(finding.severity));
    findings
}

struct File {
    path: String,
    signature: Signature,
}

fn audit_entry(entry: &Entry, places: &Places, host: &dyn Inspect) -> Vec<Finding> {
    let machine = MachineScope(host);
    let scope: &dyn Host = if entry.machine { &machine } else { host };
    let targets = match &entry.service {
        Some(service) => vec![leftovers::service_target(service, scope)],
        None => (entry.launches.iter())
            .map(|launch| leftovers::launch_target(launch, scope))
            .collect(),
    };
    let mut files: Vec<File> = Vec::new();
    for target in &targets {
        if let Target::Present(path) = target
            && !files
                .iter()
                .any(|file| file.path.eq_ignore_ascii_case(path))
        {
            files.push(File {
                signature: host.signature(path),
                path: path.clone(),
            });
        }
    }
    let unknown = targets.contains(&Target::Unknown);
    let report = Report {
        entry,
        subject_id: subject_id(entry),
        evidence: evidence(entry, &files),
    };
    if let Source::Hijack(hijack) = entry.source {
        return audit_hijack(&report, hijack, &files, host)
            .into_iter()
            .collect();
    }
    let mut findings = Vec::new();
    let unsigned: Vec<&File> = (files.iter())
        .filter(|file| {
            matches!(
                file.signature,
                Signature::Unsigned | Signature::Invalid { .. }
            )
        })
        .collect();
    if !unsigned.is_empty() {
        findings.push(unsigned_finding(&report, &unsigned, host));
    }
    let placed: Vec<(&File, Place)> = (files.iter())
        .filter_map(|file| Some((file, places.classify(&file.path)?)))
        .collect();
    if !placed.is_empty() {
        findings.push(location_finding(&report, &placed));
    }
    if let Some(found) = entry.launches.iter().find_map(patterns::find) {
        findings.push(inline_finding(&report, &found));
    }
    let all_windows = !files.is_empty() && !unknown && files.iter().all(|f| f.signature.windows());
    if entry.hidden && !all_windows {
        findings.push(hidden_finding(&report, &files));
    }
    let third_party = |file: &File| {
        let name = file_name(&file.path).to_ascii_lowercase();
        let host = patterns::HOSTS.contains(&name.strip_suffix(".exe").unwrap_or(&name));
        host || !file.signature.windows()
    };
    if unknown || files.iter().any(third_party) {
        findings.push(present_finding(&report, &files, unknown));
    }
    findings
}

struct Report<'a> {
    entry: &'a Entry,
    subject_id: String,
    evidence: Value,
}

impl Report<'_> {
    fn finding(
        &self,
        rule: &'static str,
        severity: Severity,
        title: &str,
        detail: String,
    ) -> Finding {
        Finding {
            module: Module::Startup,
            rule,
            severity,
            title: title.into(),
            subject: self.entry.name.clone(),
            subject_id: self.subject_id.clone(),
            detail,
            reclaimable_bytes: None,
            remediation: None,
            evidence: self.evidence.clone(),
        }
    }

    /// Such as "The scheduled task \Vendor\Update".
    fn what(&self) -> String {
        let entry = self.entry;
        match entry.source {
            Source::Service => format!("The service {}", entry.id),
            Source::Driver => format!("The driver {}", entry.id),
            Source::Task => format!("The scheduled task {}", entry.id),
            Source::Run => format!("The startup value {}", entry.id),
            Source::StartupFolder => format!("The Startup folder shortcut {}", entry.id),
            Source::ActiveSetup => format!("The Active Setup component {}", entry.id),
            Source::PrintMonitor => format!("The print monitor {}", entry.id),
            Source::Hijack(_) => format!("The registration {}", entry.id),
        }
    }

    fn runs_as(&self) -> String {
        (self.entry.privileged.as_deref())
            .map(|account| match account {
                "the kernel" => " It runs in the kernel.".to_string(),
                account => format!(" It runs as {}", sentence(account)),
            })
            .unwrap_or_default()
    }
}

fn evidence(entry: &Entry, files: &[File]) -> Value {
    let mut evidence = json!({ "source": entry.source.id() });
    if let Value::Object(facts) = &entry.facts {
        for (key, value) in facts {
            evidence[key] = value.clone();
        }
    }
    if entry.service.is_none() && !entry.launches.is_empty() {
        evidence["launch"] = json!(
            entry
                .launches
                .iter()
                .map(leftovers::launch_evidence)
                .collect::<Vec<_>>()
        );
    }
    evidence["files"] = json!(
        files
            .iter()
            .map(|file| {
                let mut value = file.signature.evidence();
                value["path"] = json!(file.path);
                value
            })
            .collect::<Vec<_>>()
    );
    evidence
}

const UNSIGNED: &str = "startup.entry.unsigned";
const LOCATION: &str = "startup.entry.user-writable-location";
const INLINE: &str = "startup.entry.script-or-inline-command";
const HIDDEN: &str = "startup.task.hidden";
const PRESENT: &str = "startup.entry.present";

fn unsigned_finding(report: &Report, files: &[&File], host: &dyn Inspect) -> Finding {
    let entry = report.entry;
    let sentences: Vec<String> = (files.iter())
        .map(|file| match &file.signature {
            Signature::Invalid { signer, reason } => {
                let by = signer
                    .as_deref()
                    .map(|s| format!(" by {s}"))
                    .unwrap_or_default();
                format!(
                    "{} carries a signature{by} that Windows does not accept: {reason}.",
                    file.path
                )
            }
            _ => format!(
                "{} has no Authenticode signature, embedded or in a catalog Windows has installed.",
                file.path
            ),
        })
        .collect();
    let changeable =
        entry.privileged.is_some() && files.iter().any(|file| host.changeable(&file.path));
    let cross = if changeable {
        " Non-administrators can also change it; the privilege module reports that."
    } else {
        ""
    };
    let mut finding = report.finding(
        UNSIGNED,
        if entry.privileged.is_some() {
            Severity::High
        } else {
            Severity::Medium
        },
        "Startup entry whose program has no valid signature",
        format!(
            "{} runs {} {}.{} {} Many small tools and in-house programs are unsigned, so this \
             alone does not make it harmful; check where it came from.{cross}",
            report.what(),
            names(files.iter().map(|file| file.path.as_str())),
            entry.when,
            report.runs_as(),
            sentences.join(" "),
        ),
    );
    finding.evidence["unsigned"] = json!(
        files
            .iter()
            .map(|file| host.file(&file.path))
            .collect::<Vec<_>>()
    );
    finding
}

fn location_finding(report: &Report, placed: &[(&File, Place)]) -> Finding {
    let sentences: Vec<String> = (placed.iter())
        .map(|(file, place)| format!("{} is in {}.", file.path, place.describe()))
        .collect();
    report.finding(
        LOCATION,
        Severity::Medium,
        "Startup entry that runs from a temporary, download or shared folder",
        format!(
            "{} runs {} {}. {} Installers do not put programs there: files there are downloads, \
             temporary copies or files put there by hand, and other programs can replace them.",
            report.what(),
            names(placed.iter().map(|(file, _)| file.path.as_str())),
            report.entry.when,
            sentences.join(" ")
        ),
    )
}

fn inline_finding(report: &Report, found: &patterns::Match) -> Finding {
    let mut finding = report.finding(
        INLINE,
        Severity::Medium,
        "Startup entry that runs an inline command or code from another computer",
        format!(
            "{} runs {} {} with {}: {}. What runs is written into the command line or fetched when \
             it starts, so no file of it can be checked for a signature. Installed software rarely \
             starts this way.",
            report.what(),
            found.program,
            report.entry.when,
            found.what,
            crate::clean(&found.argument, 200),
        ),
    );
    finding.evidence["matched"] = json!(found.argument);
    finding
}

fn hidden_finding(report: &Report, files: &[File]) -> Finding {
    let runs = match files.is_empty() {
        true => "a program whose file cannot be determined".to_string(),
        false => names(files.iter().map(|file| file.path.as_str())),
    };
    report.finding(
        HIDDEN,
        Severity::Low,
        "Hidden scheduled task that starts at boot or sign-in",
        format!(
            "{} is marked hidden, so Task Scheduler lists it only with \"Show Hidden Tasks\" \
             turned on. It starts {} and runs {runs}, which is not signed by Microsoft. Windows \
             hides many of its own tasks; other software rarely does.",
            report.what(),
            report.entry.when,
        ),
    )
}

fn present_finding(report: &Report, files: &[File], unknown: bool) -> Finding {
    let signers: Vec<String> = (files.iter())
        .map(|file| match &file.signature {
            Signature::Valid { signer, .. } => {
                format!("{} is signed by {}", file.path, sentence(signer))
            }
            _ => format!("{} is not validly signed.", file.path),
        })
        .collect();
    let undetermined = if unknown {
        " What it runs could not be determined from the command alone."
    } else {
        ""
    };
    report.finding(
        PRESENT,
        Severity::Info,
        "Program that starts by itself",
        format!(
            "{} runs {} {}.{} {}{undetermined} It is listed so that a saved baseline notices when \
             a new one appears; this alone says nothing is wrong with it.",
            report.what(),
            if files.is_empty() {
                "a command".to_string()
            } else {
                names(files.iter().map(|file| file.path.as_str()))
            },
            report.entry.when,
            report.runs_as(),
            signers.join(" "),
        ),
    )
}

fn audit_hijack(
    report: &Report,
    hijack: Hijack,
    files: &[File],
    host: &dyn Inspect,
) -> Option<Finding> {
    let entry = report.entry;
    let value = entry.facts["value"].as_str().unwrap_or_default();
    let runs = names(files.iter().map(|file| file.path.as_str()));
    let runs = if runs.is_empty() {
        crate::clean(value, 200)
    } else {
        runs
    };
    let signed = (files.iter())
        .map(|file| match &file.signature {
            Signature::Valid { signer, .. } => {
                format!(" {} is signed by {}", file.path, sentence(signer))
            }
            _ => format!(" {} has no valid signature.", file.path),
        })
        .collect::<String>();
    let (rule, severity, title, detail) = match hijack {
        Hijack::IfeoDebugger => (
            "startup.hijack.ifeo-debugger",
            Severity::High,
            "Program started in place of another (Image File Execution Options)",
            format!(
                "Whenever {} is started, Windows starts {runs} instead and hands it the original \
                 command line ({}).{signed} Debugging tools set this on purpose, Process Explorer \
                 to replace Task Manager, and some privacy tweaks to stop a program from running. \
                 It is also a known way to run code in place of a program, such as the \
                 accessibility tools at the sign-in screen.",
                entry.name, entry.id
            ),
        ),
        Hijack::SilentProcessExit => (
            "startup.hijack.silent-process-exit",
            Severity::High,
            "Program started whenever another exits (silent process exit monitor)",
            format!(
                "Whenever {} exits, Windows starts {runs} ({}).{signed} Some diagnostic setups \
                 use this deliberately; few programs register it.",
                entry.name, entry.id
            ),
        ),
        Hijack::AppInit { loaded } => (
            "startup.hijack.appinit-dlls",
            if loaded {
                Severity::High
            } else {
                Severity::Low
            },
            "DLL listed to load into every program that uses user32 (AppInit_DLLs)",
            format!(
                "{} lists {runs}.{signed} {}",
                entry.id,
                if loaded {
                    "LoadAppInit_DLLs is 1, so Windows loads it into every desktop program that \
                     loads user32.dll, unless Secure Boot is on. Some older security and \
                     accessibility software uses this; Microsoft deprecated it."
                } else {
                    "LoadAppInit_DLLs is not 1, so Windows does not load it now; setting that \
                     value would. Uninstallers sometimes leave the list behind."
                }
            ),
        ),
        Hijack::Winlogon => (
            "startup.hijack.winlogon",
            Severity::High,
            "Sign-in program that differs from Windows' default (Winlogon)",
            format!(
                "{} is {}, not Windows' default, so Windows starts {runs} at every sign-in.{signed} \
                 Kiosk setups and some management software change it deliberately.",
                entry.id,
                crate::clean(value, 200)
            ),
        ),
        Hijack::BootExecute => (
            "startup.hijack.boot-execute",
            Severity::High,
            "Program run at boot before Windows starts (BootExecute)",
            format!(
                "{} runs {} at every boot, before Windows starts its services and before any \
                 sign-in, with full rights.{signed} Disk checking and some defragmentation and \
                 anti-malware tools use this deliberately.",
                entry.id,
                crate::clean(value, 200)
            ),
        ),
        Hijack::LsaPackage => {
            if files.is_empty() || files.iter().all(|file| file.signature.windows()) {
                return None;
            }
            (
                "startup.hijack.lsa-package",
                Severity::High,
                "Package loaded by the Local Security Authority that is not Windows'",
                format!(
                    "{} names {}, so the Local Security Authority (lsass.exe) loads {runs} at \
                     boot.{signed} Code loaded there sees sign-in credentials. Some security and \
                     single sign-on products register packages deliberately.",
                    entry.id, entry.name
                ),
            )
        }
        Hijack::WmiConsumer => (
            "startup.hijack.wmi-consumer",
            Severity::High,
            "Command run by a WMI event subscription",
            format!(
                "The WMI event consumer {} is bound to an event filter, so the WMI service runs \
                 {runs} as SYSTEM whenever the filter's event occurs.{signed} Some management \
                 software uses this deliberately; most programs never do.",
                entry.id
            ),
        ),
    };
    let changeable = files.iter().any(|file| host.changeable(&file.path));
    let cross = if changeable {
        " Non-administrators can change the file it names."
    } else {
        ""
    };
    Some(report.finding(rule, severity, title, format!("{detail}{cross}")))
}

/// `text` ending a sentence, without a second full stop after an abbreviation such as "Inc.".
fn sentence(text: &str) -> String {
    match text.ends_with('.') {
        true => text.into(),
        false => format!("{text}."),
    }
}

/// Paths joined as "a, b and c".
fn names<'a>(paths: impl Iterator<Item = &'a str>) -> String {
    let paths: Vec<&str> = paths.collect();
    match paths.split_last() {
        None => String::new(),
        Some((last, [])) => last.to_string(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// `<id>|<16 hex digits>`: where the entry is registered, and a hash of what it runs (the
/// service's `ImagePath` and `ServiceDll`, or each launch's program and arguments and the
/// registry value it came from, lowercased), so that
/// another command under the same name is another subject. Version-numbered folders and driver
/// store folders hash alike, and a version in the registration's name becomes `*`, so an update
/// that moves a program to its next version, or renames its service after it, is not.
pub fn subject_id(entry: &Entry) -> String {
    let text = match &entry.service {
        Some(service) => format!(
            "{}\n{}",
            service.image_path,
            service.service_dll.as_deref().unwrap_or_default()
        ),
        None => (entry.launches.iter())
            .map(|launch| match launch {
                Launch::CommandLine(line) => line.clone(),
                Launch::Program { path, args } => format!("{path} {args}"),
            })
            .chain(entry.facts["value"].as_str().map(String::from))
            .collect::<Vec<_>>()
            .join("\n"),
    };
    format!("{}|{}", without_versions(&entry.id), fingerprint(&text))
}

/// Each run of three or more dot-separated numbers becomes `*`, as in
/// `ContosoUpdaterService12.0.3456.0`. Digits without such dots are left alone: they may tell
/// entries apart rather than versions.
fn without_versions(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    let mut rest = id;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = (rest.find(|c: char| !c.is_ascii_digit() && c != '.')).unwrap_or(rest.len());
        let run = rest[..end].trim_end_matches('.');
        let parts: Vec<&str> = run.split('.').collect();
        if parts.len() >= 3 && parts.iter().all(|part| !part.is_empty()) {
            out.push('*');
        } else {
            out.push_str(run);
        }
        rest = &rest[run.len()..];
    }
    out.push_str(rest);
    out
}

fn fingerprint(text: &str) -> String {
    let text = text.trim().to_lowercase();
    let normalized: Vec<String> = text.split('\\').map(normalize_segment).collect();
    // FNV-1a: stable across builds and platforms, which std's hasher is not.
    let hash = (normalized.join("\\").bytes()).fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}

/// `1.2.3` becomes `*`, and a driver store folder `x.inf_amd64_0123456789abcdef` loses its hash.
fn normalize_segment(segment: &str) -> String {
    let version = segment.starts_with(|c: char| c.is_ascii_digit())
        && segment.contains('.')
        && segment.chars().all(|c| c.is_ascii_digit() || c == '.');
    if version {
        return "*".into();
    }
    match segment.rsplit_once('_') {
        Some((head, hash))
            if head.contains(".inf_")
                && hash.len() == 16
                && hash.chars().all(|c| c.is_ascii_hexdigit()) =>
        {
            format!("{head}_*")
        }
        _ => segment.into(),
    }
}

#[cfg(test)]
pub(crate) mod tests;
