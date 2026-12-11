//! Machine-wide folders and environment variables, read only from sources administrators
//! control: the system directory API and HKLM. Never from the environment or the user's
//! profile, which the user controls even in an elevated process.

use std::sync::OnceLock;

use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_registry::LOCAL_MACHINE;

/// The only variables a machine-wide entry may use; anything else in it cannot be resolved.
pub const VARIABLES: [&str; 12] = [
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
    "PUBLIC",
];

/// Every variable of [`VARIABLES`] that this machine defines, with its trusted value.
pub fn variables() -> &'static [(&'static str, String)] {
    static VARIABLES: OnceLock<Vec<(&'static str, String)>> = OnceLock::new();
    VARIABLES.get_or_init(resolve)
}

/// The trusted value of a variable of [`VARIABLES`], matched case-insensitively.
pub fn variable(name: &str) -> Option<&'static str> {
    variables()
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn resolve() -> Vec<(&'static str, String)> {
    let mut buffer = [0u16; 260];
    let len = unsafe { GetSystemWindowsDirectoryW(Some(&mut buffer)) } as usize;
    let Some(root) =
        (0 < len && len < buffer.len()).then(|| String::from_utf16_lossy(&buffer[..len]))
    else {
        return Vec::new();
    };
    let mut variables = vec![("SystemRoot", root.clone()), ("windir", root.clone())];
    if root.as_bytes().get(1) == Some(&b':') {
        variables.push(("SystemDrive", root[..2].to_owned()));
    }
    let read = |key: &str, value: &str, variables: &[(&str, String)]| {
        let text = LOCAL_MACHINE
            .options()
            .read()
            .wow64_64()
            .open(key)
            .and_then(|key| key.get_string(value))
            .ok()?;
        expand(&text, variables)
    };
    let version = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
    let profiles = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    for (names, key, value) in [
        (&["ProgramFiles"][..], version, "ProgramFilesDir"),
        (&["ProgramFiles(x86)"], version, "ProgramFilesDir (x86)"),
        (&["ProgramW6432"], version, "ProgramW6432Dir"),
        (&["CommonProgramFiles"], version, "CommonFilesDir"),
        (
            &["CommonProgramFiles(x86)"],
            version,
            "CommonFilesDir (x86)",
        ),
        (&["CommonProgramW6432"], version, "CommonW6432Dir"),
        (&["ProgramData", "ALLUSERSPROFILE"], profiles, "ProgramData"),
        (&["PUBLIC"], profiles, "Public"),
    ] {
        if let Some(text) = read(key, value, &variables) {
            variables.extend(names.iter().map(|name| (*name, text.clone())));
        }
    }
    variables
}

/// Expands `%SystemDrive%` and `%SystemRoot%` from `variables`; `None` for anything else.
fn expand(text: &str, variables: &[(&str, String)]) -> Option<String> {
    let mut expanded = String::new();
    let mut parts = text.split('%');
    expanded.push_str(parts.next()?);
    while let Some(name) = parts.next() {
        let (_, value) = variables
            .iter()
            .filter(|(known, _)| ["SystemDrive", "SystemRoot"].contains(known))
            .find(|(known, _)| known.eq_ignore_ascii_case(name))?;
        expanded.push_str(value);
        expanded.push_str(parts.next()?);
    }
    Some(expanded)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    const CHILD: &str = "DECRUFT_TEST_POISONED_ENVIRONMENT";

    /// Runs again in a child process whose environment names other folders for every variable.
    #[test]
    fn values_come_from_the_system_not_the_environment() {
        if std::env::var_os(CHILD).is_some() {
            let variables = variables();
            assert_eq!(variables.len(), VARIABLES.len(), "{variables:?}");
            for (name, value) in variables {
                assert!(VARIABLES.contains(name));
                assert!(
                    !value.contains("Poisoned") && !value.starts_with("Q:"),
                    "{name}={value}"
                );
            }
            assert_eq!(variable("WINDIR"), variable("SystemRoot"));
            assert_eq!(variable("TEMP"), None);
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args([
            "--exact",
            "machine::tests::values_come_from_the_system_not_the_environment",
        ]);
        child.env(CHILD, "1").env("SystemDrive", "Q:");
        for name in VARIABLES.into_iter().filter(|name| *name != "SystemDrive") {
            child.env(name, r"Q:\Poisoned");
        }
        let output = child.output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn only_the_system_drive_and_root_are_expanded() {
        let variables = [
            ("SystemDrive", "C:".to_string()),
            ("SystemRoot", r"C:\Windows".to_string()),
        ];
        let expand = |text| expand(text, &variables);
        assert_eq!(
            expand(r"%SystemDrive%\ProgramData").unwrap(),
            r"C:\ProgramData"
        );
        assert_eq!(expand(r"%SYSTEMROOT%\x").unwrap(), r"C:\Windows\x");
        assert_eq!(expand(r"D:\Data").unwrap(), r"D:\Data");
        for text in [
            r"%USERPROFILE%\x",
            r"%SystemDrive",
            "%%x",
            r"%ProgramData%\x",
        ] {
            assert_eq!(expand(text), None, "{text}");
        }
    }
}
