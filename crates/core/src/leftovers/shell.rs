//! Shell extension handlers whose DLL is gone.

use serde_json::json;

use super::command::{self, Host, MachineScope, Target};
use super::{file_name, finding, registry_removal};
use crate::{Finding, Severity};

/// The classes whose handlers are looked at: those of files, folders and drives.
pub(crate) const SHELL_CLASSES: [&str; 6] = [
    "*",
    "AllFilesystemObjects",
    "Directory",
    r"Directory\Background",
    "Folder",
    "Drive",
];
pub(crate) const SHELL_HANDLERS: [&str; 4] = [
    "ContextMenuHandlers",
    "DragDropHandlers",
    "PropertySheetHandlers",
    "CopyHookHandlers",
];

/// A handler registered under `<class>\shellex\<kind>\<name>`.
#[derive(Debug, Clone)]
pub struct ShellExtension {
    /// The handler's registry key, as regedit shows it.
    pub key: String,
    pub clsid: String,
    /// The in-process server COM would load for the class: at most one per bitness, the user's
    /// registration taking precedence over the machine's. Empty when the class is not registered.
    pub servers: Vec<InprocServer>,
}

#[derive(Debug, Clone)]
pub struct InprocServer {
    /// The `InprocServer32` key, as regedit shows it.
    pub key: String,
    /// Registered for all users, in HKLM.
    pub machine: bool,
    /// The server file as written; `None` when it cannot be read, such as when the class is
    /// redirected with `TreatAs` or names no file.
    pub path: Option<String>,
}

/// Reported only when every registration of the class names a server file that is missing.
pub(super) fn audit(extension: &ShellExtension, host: &dyn Host) -> Option<Finding> {
    let machine = MachineScope(host);
    let mut missing = Vec::new();
    for server in &extension.servers {
        let scope: &dyn Host = if server.machine { &machine } else { host };
        match command::path(server.path.as_deref()?, scope) {
            Target::Missing(path) => missing.push((server, path)),
            _ => return None,
        }
    }
    let (_, first) = missing.first()?;
    let detail = format!(
        "The shell extension {} uses class {}, whose DLL {first} no longer exists. Explorer \
         skips it; the registration was most likely left behind by uninstalled software.",
        extension.key, extension.clsid
    );
    let finding = finding(
        "leftover.shell-extension.dll-missing",
        Severity::Low,
        "Shell extension whose DLL is missing",
        file_name(&extension.key),
        &extension.key,
        detail,
        json!({
            "source": "shell_extension",
            "key": extension.key,
            "clsid": extension.clsid,
            "servers": missing.iter().map(|(server, path)| json!({
                "key": server.key,
                "server": server.path,
                "missing": path,
            })).collect::<Vec<_>>(),
            "missing": missing.iter().map(|(_, path)| path).collect::<Vec<_>>(),
        }),
    );
    Some(Finding {
        remediation: Some(registry_removal(
            &extension.key,
            "this shell extension's handler key",
        )),
        ..finding
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leftovers::command::tests::FakeHost;

    const KEY: &str = r"HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\Old";

    fn server(machine: bool, path: Option<&str>) -> InprocServer {
        InprocServer {
            key: r"HKLM\SOFTWARE\Classes\CLSID\{X}\InprocServer32".into(),
            machine,
            path: path.map(Into::into),
        }
    }

    fn reported(servers: Vec<InprocServer>) -> bool {
        let host = FakeHost::new(&[r"C:\Program Files\Kept\ext.dll"]);
        let extension = ShellExtension {
            key: KEY.into(),
            clsid: "{X}".into(),
            servers,
        };
        audit(&extension, &host).is_some()
    }

    #[test]
    fn a_handler_is_reported_only_when_every_server_is_missing() {
        let gone = Some(r"C:\Program Files\Gone\ext.dll");
        assert!(reported(vec![server(true, gone)]));
        assert!(reported(vec![server(false, gone), server(true, gone)]));
        assert!(reported(vec![server(
            false,
            Some(r"%LOCALAPPDATA%\Gone\x.dll")
        )]));
        for servers in [
            vec![],
            vec![server(true, None)],
            vec![
                server(true, gone),
                server(true, Some(r"C:\Program Files\Kept\ext.dll")),
            ],
            vec![server(true, Some(r"%LOCALAPPDATA%\Gone\x.dll"))],
            vec![server(true, Some(r"E:\Absent\x.dll"))],
            vec![server(true, Some("mscoree.dll"))],
            vec![server(true, gone), server(true, None)],
        ] {
            assert!(!reported(servers.clone()), "{servers:?}");
        }
    }

    #[test]
    fn the_finding_names_the_handler_and_its_registration() {
        let host = FakeHost::new(&[]);
        let extension = ShellExtension {
            key: KEY.into(),
            clsid: "{X}".into(),
            servers: vec![server(true, Some(r#""C:\Gone\ext.dll""#))],
        };
        let finding = audit(&extension, &host).unwrap();
        assert_eq!(
            (finding.subject.as_str(), finding.subject_id.as_str()),
            ("Old", KEY)
        );
        assert_eq!(finding.evidence["missing"], json!([r"C:\Gone\ext.dll"]));
        let remediation = finding.remediation.unwrap();
        assert!(remediation.requires_elevation && remediation.reversible);
    }
}
