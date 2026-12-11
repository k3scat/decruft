use std::collections::HashMap;

use super::*;
use crate::leftovers::Start;
use crate::leftovers::command::tests::FakeHost;

/// A machine whose files are signed by Microsoft unless given another signature.
struct Fake {
    host: FakeHost,
    signatures: HashMap<String, Signature>,
}

impl Fake {
    fn new(files: &[(&str, Signature)]) -> Self {
        let paths: Vec<&str> = files.iter().map(|(path, _)| *path).collect();
        Fake {
            host: FakeHost::new(&paths),
            signatures: (files.iter())
                .map(|(path, signature)| (path.to_lowercase(), signature.clone()))
                .collect(),
        }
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
    fn signature(&self, path: &str) -> Signature {
        (self.signatures.get(&path.to_lowercase()).cloned()).unwrap_or_else(windows_signed)
    }

    fn file(&self, path: &str) -> Value {
        json!({ "path": path, "sha256": "00" })
    }

    fn changeable(&self, path: &str) -> bool {
        path.contains("Open")
    }
}

fn windows_signed() -> Signature {
    Signature::Valid {
        signer: "Microsoft Windows".into(),
        microsoft: true,
        catalog: None,
    }
}

fn vendor() -> Signature {
    Signature::Valid {
        signer: "Vendor Ltd".into(),
        microsoft: false,
        catalog: None,
    }
}

const USER_RUN: &str = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

fn run(name: &str, line: &str) -> Entry {
    Entry {
        source: Source::Run,
        id: format!(r"{USER_RUN}\{name}"),
        name: name.into(),
        launches: vec![Launch::CommandLine(line.into())],
        service: None,
        machine: false,
        privileged: None,
        hidden: false,
        when: "at every sign-in".into(),
        facts: json!({ "location": USER_RUN, "name": name }),
    }
}

fn service(name: &str, image: &str, driver: bool) -> Entry {
    Entry {
        source: if driver {
            Source::Driver
        } else {
            Source::Service
        },
        id: name.into(),
        name: name.into(),
        launches: vec![Launch::CommandLine(image.into())],
        service: Some(Service {
            name: name.into(),
            display_name: name.into(),
            image_path: image.into(),
            driver,
            start: Start::Auto,
            service_dll: None,
            account: None,
            per_user: false,
        }),
        machine: true,
        privileged: Some("LocalSystem".into()),
        when: "when Windows starts".into(),
        ..run(name, "")
    }
}

fn task(path: &str, program: &str, args: &str, hidden: bool) -> Entry {
    Entry {
        source: Source::Task,
        id: path.into(),
        name: file_name(path).into(),
        launches: vec![Launch::Program {
            path: program.into(),
            args: args.into(),
        }],
        machine: true,
        hidden,
        when: "at sign-in".into(),
        ..run(path, "")
    }
}

fn hijack(hijack: Hijack, id: &str, program: &str) -> Entry {
    Entry {
        source: Source::Hijack(hijack),
        id: id.into(),
        name: file_name(id).into(),
        launches: vec![Launch::Program {
            path: program.into(),
            args: String::new(),
        }],
        machine: true,
        facts: json!({ "value": program }),
        ..run(id, "")
    }
}

fn places() -> Places {
    Places {
        profiles: r"C:\Users".into(),
        windows: r"C:\Windows".into(),
        user: Vec::new(),
    }
}

fn rules(entries: Vec<Entry>, host: &Fake) -> Vec<(&'static str, Severity, String)> {
    let inventory = Inventory {
        entries,
        places: places(),
    };
    (audit(&inventory, host).into_iter())
        .map(|f| (f.rule, f.severity, f.subject))
        .collect()
}

const VENDOR_EXE: &str = r"C:\Program Files\Vendor\app.exe";
const OPEN_EXE: &str = r"C:\Program Files\Open\svc.exe";
const TOOL_EXE: &str = r"C:\Tools\tool.exe";
const TEMP_EXE: &str = r"C:\Users\me\AppData\Local\Temp\x\run.exe";
const PROGRAMS_EXE: &str = r"C:\Users\me\AppData\Local\Programs\App\app.exe";
const SCRIPT: &str = r"C:\Tools\run.bat";

fn host() -> Fake {
    Fake::new(&[
        (VENDOR_EXE, vendor()),
        (OPEN_EXE, Signature::Unsigned),
        (TOOL_EXE, Signature::Unsigned),
        (
            r"C:\Tools\bad.exe",
            Signature::Invalid {
                signer: Some("Vendor Ltd".into()),
                reason: "the signature does not match the file".into(),
            },
        ),
        (TEMP_EXE, vendor()),
        (PROGRAMS_EXE, vendor()),
        (SCRIPT, Signature::NotSignable),
        (r"C:\Windows\System32\mshta.exe", windows_signed()),
        (r"C:\Windows\System32\sethc.exe", windows_signed()),
        (r"C:\Windows\System32\msv1_0.dll", windows_signed()),
        (r"C:\Windows\System32\vendorlsa.dll", vendor()),
        (r"C:\Windows\System32\drivers\x.sys", windows_signed()),
    ])
}

#[test]
fn windows_own_entries_and_missing_programs_report_nothing() {
    let entries = vec![
        run("Health", r"C:\Windows\System32\sethc.exe"),
        service("Sys", r"\SystemRoot\System32\drivers\x.sys", true),
        task(
            r"\Microsoft\Windows\X",
            r"%windir%\system32\rundll32.exe",
            "shell32.dll,Run",
            false,
        ),
        run("Gone", r"D:\Gone\app.exe"),
        hijack(
            Hijack::LsaPackage,
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages\msv1_0",
            r"%SystemRoot%\System32\msv1_0.dll",
        ),
        hijack(
            Hijack::LsaPackage,
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages\gone",
            r"%SystemRoot%\System32\gone.dll",
        ),
    ];
    assert_eq!(rules(entries, &host()), []);
}

#[test]
fn unsigned_is_high_for_what_runs_as_the_system_and_medium_otherwise() {
    let entries = vec![
        run("Tool", TOOL_EXE),
        run("Bad", r"C:\Tools\bad.exe"),
        run("Script", SCRIPT),
        service("Svc", &format!(r#""{OPEN_EXE}" -run"#), false),
    ];
    let host = host();
    let findings = audit(
        &Inventory {
            entries,
            places: places(),
        },
        &host,
    );
    let rules: Vec<_> = (findings.iter())
        .map(|f| (f.rule, f.severity, f.subject.as_str()))
        .collect();
    assert_eq!(
        rules,
        [
            (UNSIGNED, Severity::High, "Svc"),
            (UNSIGNED, Severity::Medium, "Tool"),
            (UNSIGNED, Severity::Medium, "Bad"),
            (PRESENT, Severity::Info, "Tool"),
            (PRESENT, Severity::Info, "Bad"),
            (PRESENT, Severity::Info, "Script"),
            (PRESENT, Severity::Info, "Svc"),
        ]
    );
    assert!(
        findings[0]
            .detail
            .contains("the privilege module reports that")
    );
    assert!(
        findings[2]
            .detail
            .contains("signature by Vendor Ltd that Windows does not accept")
    );
    assert_eq!(findings[1].evidence["unsigned"][0]["sha256"], "00");
}

#[test]
fn only_temporary_download_and_shared_folders_are_reported_as_locations() {
    assert_eq!(
        rules(
            vec![run("Temp", TEMP_EXE), run("Programs", PROGRAMS_EXE)],
            &host()
        ),
        [
            (LOCATION, Severity::Medium, "Temp".to_string()),
            (PRESENT, Severity::Info, "Temp".to_string()),
            (PRESENT, Severity::Info, "Programs".to_string()),
        ]
    );
}

#[test]
fn inline_commands_are_reported_and_listed_even_through_a_windows_program() {
    assert_eq!(
        rules(
            vec![
                run("Enc", "powershell -nop -enc SQBFAFgA"),
                run(
                    "Hta",
                    r"C:\Windows\System32\mshta.exe http://example.test/a"
                ),
            ],
            &host()
        ),
        [
            (INLINE, Severity::Medium, "Enc".to_string()),
            (INLINE, Severity::Medium, "Hta".to_string()),
            (PRESENT, Severity::Info, "Enc".to_string()),
            (PRESENT, Severity::Info, "Hta".to_string()),
        ]
    );
}

#[test]
fn hidden_tasks_are_reported_unless_they_run_windows_programs() {
    let entries = vec![
        task(r"\Vendor\Hidden", VENDOR_EXE, "", true),
        task(
            r"\Microsoft\Windows\Hidden",
            r"C:\Windows\System32\mshta.exe",
            "x.hta",
            true,
        ),
        task(r"\Microsoft\Windows\Fake", VENDOR_EXE, "", true),
        task(r"\Vendor\Shown", VENDOR_EXE, "", false),
    ];
    let found = rules(entries, &host());
    let hidden: Vec<_> = found.iter().filter(|(rule, ..)| *rule == HIDDEN).collect();
    assert_eq!(hidden.len(), 2);
    assert!(
        hidden
            .iter()
            .all(|(_, severity, _)| *severity == Severity::Low)
    );
    assert_eq!(
        (found.iter())
            .filter(|(rule, ..)| *rule == HIDDEN)
            .map(|(.., name)| name.as_str())
            .collect::<Vec<_>>(),
        ["Hidden", "Fake"]
    );
}

#[test]
fn hijack_mechanisms_have_one_rule_each() {
    let ifeo = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let entries = vec![
        hijack(
            Hijack::IfeoDebugger,
            &format!(r"{ifeo}\sethc.exe\Debugger"),
            r"C:\Windows\System32\cmd.exe",
        ),
        hijack(
            Hijack::LsaPackage,
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages\vendorlsa",
            r"%SystemRoot%\System32\vendorlsa.dll",
        ),
        hijack(
            Hijack::AppInit { loaded: false },
            r"HKLM\x\AppInit_DLLs",
            TOOL_EXE,
        ),
        hijack(
            Hijack::AppInit { loaded: true },
            r"HKLM\y\AppInit_DLLs",
            TOOL_EXE,
        ),
        hijack(Hijack::Winlogon, r"HKLM\x\Winlogon\Shell", VENDOR_EXE),
        hijack(
            Hijack::WmiConsumer,
            r"root\subscription:CommandLineEventConsumer.Name='x'",
            TOOL_EXE,
        ),
        hijack(Hijack::BootExecute, r"HKLM\x\BootExecute\tool", TOOL_EXE),
        hijack(
            Hijack::SilentProcessExit,
            r"HKLM\x\SilentProcessExit\a.exe",
            TOOL_EXE,
        ),
    ];
    let found: Vec<_> = (rules(entries, &host()).into_iter())
        .map(|(rule, severity, _)| (rule, severity))
        .collect();
    assert_eq!(
        found,
        [
            ("startup.hijack.ifeo-debugger", Severity::High),
            ("startup.hijack.lsa-package", Severity::High),
            ("startup.hijack.appinit-dlls", Severity::High),
            ("startup.hijack.winlogon", Severity::High),
            ("startup.hijack.wmi-consumer", Severity::High),
            ("startup.hijack.boot-execute", Severity::High),
            ("startup.hijack.silent-process-exit", Severity::High),
            ("startup.hijack.appinit-dlls", Severity::Low),
        ]
    );
}

#[test]
fn subject_ids_are_stable_and_change_with_the_command() {
    let id = |line: &str| subject_id(&run("App", line));
    let base = id(r#""C:\Program Files\App\1.2.3\app.exe" --background"#);
    assert!(base.starts_with(&format!(r"{USER_RUN}\App|")));
    assert_eq!(base.len(), USER_RUN.len() + r"\App|".len() + 16);
    assert_eq!(
        base,
        id(r#""C:\Program Files\App\1.2.3\app.exe" --background"#)
    );
    assert_eq!(
        base,
        id(r#"  "c:\program files\app\1.2.4\APP.exe" --background "#)
    );
    assert_ne!(
        base,
        id(r#""C:\Program Files\App\1.2.3\other.exe" --background"#)
    );
    assert_ne!(base, id(r#""C:\Program Files\App\1.2.3\app.exe" --evil"#));
    assert_ne!(
        base,
        subject_id(&run(
            "Other",
            r#""C:\Program Files\App\1.2.3\app.exe" --background"#
        ))
    );
    let driver_store = |hash: &str| {
        id(&format!(
            r"C:\Windows\System32\DriverStore\FileRepository\rt.inf_amd64_{hash}\svc.exe"
        ))
    };
    assert_eq!(
        driver_store("30d37ac5e2b542c3"),
        driver_store("0123456789abcdef")
    );
    // The algorithm is part of the baseline format: a change would make every entry look new.
    assert_eq!(fingerprint("a"), "af63dc4c8601ec8c");
}

#[test]
fn a_version_in_the_registration_name_does_not_change_the_subject_id() {
    let updater = |name: &str, version: &str| {
        let image = format!(
            r#""C:\Program Files (x86)\Contoso\ContosoUpdater\{version}\updater.exe" --system --windows-service"#
        );
        subject_id(&service(&format!("{name}{version}"), &image, false))
    };
    let id = updater("ContosoUpdaterService", "12.0.3456.0");
    assert!(id.starts_with("ContosoUpdaterService*|"), "{id}");
    assert_eq!(id, updater("ContosoUpdaterService", "13.0.100.12"));
    assert_ne!(id, updater("ContosoUpdaterInternalService", "12.0.3456.0"));
    assert_eq!(
        without_versions(r"\Vendor\Updater 1.2.3.4 {GUID}\Task v2.0.10."),
        r"\Vendor\Updater * {GUID}\Task v*."
    );

    // Digits that are not such a version may tell entries apart, so they stay.
    for name in [
        "AppService2024",
        "HP 7112 Status Monitor",
        "IntuitUpdateServiceV5",
        "Monitor 2.0",
        "Odd 1..2.3",
        "Agent 36E241D23554966B",
    ] {
        assert_eq!(without_versions(name), name);
        let id = subject_id(&service(name, r"C:\Vendor\svc.exe", false));
        assert!(id.starts_with(&format!("{name}|")), "{id}");
    }
    assert_ne!(
        subject_id(&service("AppService1", r"C:\Vendor\svc.exe", false)),
        subject_id(&service("AppService2", r"C:\Vendor\svc.exe", false))
    );
}

#[test]
fn triggers_and_task_manager_approval() {
    assert!(Trigger::Logon.recurs() && Trigger::Time { repeats: true }.recurs());
    assert!(!Trigger::Time { repeats: false }.recurs() && !Trigger::Registration.recurs());
    assert!(disabled_in_task_manager(&[3, 0, 0]) && disabled_in_task_manager(&[7]));
    assert!(!disabled_in_task_manager(&[2, 0]) && !disabled_in_task_manager(&[6]));
    assert!(!disabled_in_task_manager(&[]));
}

/// Scans before and after an entry is added and another's program is swapped for an unsigned
/// one, for the baseline's tests: `Vendor` and `Added` are new subjects, the old `Vendor` resolved.
pub(crate) fn scans_before_and_after_changes() -> (Vec<Finding>, Vec<Finding>) {
    let host = host();
    let scan = |entries: Vec<Entry>| {
        audit(
            &Inventory {
                entries,
                places: places(),
            },
            &host,
        )
    };
    let before = vec![
        run("Vendor", VENDOR_EXE),
        run("Health", r"C:\Windows\System32\sethc.exe"),
    ];
    let mut after = before.clone();
    after.push(run("Added", PROGRAMS_EXE));
    after[0] = run("Vendor", TOOL_EXE);
    (scan(before), scan(after))
}

/// One finding of every rule, for the removability table.
pub(crate) fn findings_of_every_rule() -> Vec<Finding> {
    let ifeo = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let entries = vec![
        run("Tool", TOOL_EXE),
        run("Temp", TEMP_EXE),
        run("Enc", "powershell -enc SQBFAFgA"),
        task(r"\Vendor\Hidden", VENDOR_EXE, "", true),
        hijack(
            Hijack::IfeoDebugger,
            &format!(r"{ifeo}\a.exe\Debugger"),
            TOOL_EXE,
        ),
        hijack(
            Hijack::SilentProcessExit,
            r"HKLM\x\SilentProcessExit\a.exe",
            TOOL_EXE,
        ),
        hijack(
            Hijack::AppInit { loaded: true },
            r"HKLM\x\AppInit_DLLs",
            TOOL_EXE,
        ),
        hijack(Hijack::Winlogon, r"HKLM\x\Winlogon\Shell", TOOL_EXE),
        hijack(Hijack::BootExecute, r"HKLM\x\BootExecute\tool", TOOL_EXE),
        hijack(
            Hijack::LsaPackage,
            r"HKLM\x\Lsa\Security Packages\vendorlsa",
            r"%SystemRoot%\System32\vendorlsa.dll",
        ),
        hijack(Hijack::WmiConsumer, r"root\subscription:X", TOOL_EXE),
    ];
    let mut findings = audit(
        &Inventory {
            entries,
            places: places(),
        },
        &host(),
    );
    let mut seen = std::collections::HashSet::new();
    findings.retain(|finding| seen.insert(finding.rule));
    findings
}

#[test]
fn only_values_windows_does_not_set_are_winlogon_extras() {
    let extras = |name, value| winlogon_extras(name, value, r"C:\WINDOWS");
    assert!(extras("Shell", "explorer.exe").is_empty());
    assert!(extras("Shell", r"C:\Windows\explorer.exe").is_empty());
    assert!(extras("Userinit", r"C:\Windows\system32\userinit.exe,").is_empty());
    assert!(extras("Userinit", r"%SystemRoot%\System32\USERINIT.EXE").is_empty());
    assert!(extras("VmApplet", "SystemPropertiesPerformance.exe  /pagefile").is_empty());
    assert!(extras("Taskman", "").is_empty());
    assert_eq!(
        extras(
            "Userinit",
            r"C:\Windows\system32\userinit.exe, C:\Tools\x.exe,"
        ),
        [r"C:\Tools\x.exe"]
    );
    assert_eq!(
        extras("Shell", "explorer.exe, x.exe"),
        ["explorer.exe, x.exe"]
    );
    assert_eq!(
        extras("Shell", r"C:\Kiosk\kiosk.exe"),
        [r"C:\Kiosk\kiosk.exe"]
    );
    assert_eq!(extras("Taskman", r"C:\Tools\tm.exe"), [r"C:\Tools\tm.exe"]);
}

#[test]
fn autochk_is_the_only_default_boot_program() {
    assert!(boot_execute_default("autocheck autochk *"));
    assert!(boot_execute_default("autocheck  AUTOCHK /q /v *"));
    assert!(!boot_execute_default("autocheck tool.exe"));
    assert!(!boot_execute_default("sdnclean64.exe /x"));
}
