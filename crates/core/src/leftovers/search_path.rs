//! `PATH` entries that point to folders that do not exist.

use std::collections::HashSet;

use serde_json::json;

use super::command::{self, Host};
use super::finding;
use crate::{Finding, Remediation, Severity};

/// A raw `PATH` value as stored in the registry, before Windows expands it.
#[derive(Debug, Clone)]
pub struct PathVariable {
    /// The registry value, as regedit shows it.
    pub location: String,
    /// The system `PATH`, rather than the user's.
    pub machine: bool,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEntry {
    /// 1-based position in the value, counting empty entries.
    pub position: usize,
    pub raw: String,
    /// Expanded absolute folder, without a trailing separator except at a drive root.
    pub path: String,
}

/// The entries of a `PATH` value whose folder can be determined, each folder once: empty and
/// relative entries, UNC paths and entries with variables `host` does not know are left out.
pub fn entries(value: &str, host: &dyn Host) -> Vec<PathEntry> {
    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for (index, raw) in value.split(';').enumerate() {
        let trimmed = raw.trim();
        let unquoted = (trimmed.strip_prefix('"'))
            .and_then(|text| text.strip_suffix('"'))
            .unwrap_or(trimmed);
        if unquoted.is_empty() || unquoted.contains('"') {
            continue;
        }
        let Some(path) =
            command::expand(unquoted, host).and_then(|path| command::normalize(&path, host))
        else {
            continue;
        };
        let path = match path.trim_end_matches('\\') {
            drive if drive.len() == 2 => format!(r"{drive}\"),
            folder => folder.to_string(),
        };
        if seen.insert(path.to_lowercase()) {
            entries.push(PathEntry {
                position: index + 1,
                raw: raw.to_string(),
                path,
            });
        }
    }
    entries
}

/// One finding per entry whose folder is gone from a drive that is present. Removal is offered
/// only for an entry written exactly once, so that removing and restoring it are never a guess.
pub(super) fn audit(variable: &PathVariable, host: &dyn Host) -> Vec<Finding> {
    let (which, severity, approval) = if variable.machine {
        ("system", Severity::Low, " with administrator approval")
    } else {
        ("user", Severity::Info, "")
    };
    entries(&variable.value, host)
        .into_iter()
        .filter(|entry| !host.exists(&entry.path) && host.exists(&entry.path[..3]))
        .map(|entry| {
            let copies = variable
                .value
                .split(';')
                .filter(|raw| *raw == entry.raw)
                .count();
            let (remediation, note) = if copies == 1 {
                let remediation = Remediation {
                    summary: format!(
                        "Remove this entry from the {which} PATH{approval}, leaving the other \
                         entries as they are; this can be undone."
                    ),
                    requires_elevation: variable.machine,
                    available: false,
                    reversible: true,
                };
                (Some(remediation), String::new())
            } else {
                let note = format!(
                    " It is written {copies} times in the value, so Decruft does not offer to \
                     remove it: which copy to remove would be a guess."
                );
                (None, note)
            };
            let finding = finding(
                "leftover.path.folder-missing",
                severity,
                "PATH entry for a folder that does not exist",
                &entry.path,
                &format!(r"{}\{}", variable.location, entry.path.to_lowercase()),
                format!(
                    "Entry {} of the {which} PATH points to {}, which does not exist, so \
                     programs searching the PATH look there for nothing. Such entries are \
                     usually left behind by uninstalled software, though some programs add a \
                     folder before they create it.{note}",
                    entry.position, entry.path
                ),
                json!({
                    "source": "path",
                    "location": variable.location,
                    "position": entry.position,
                    "raw": entry.raw,
                    "expanded": entry.path,
                    "missing": [entry.path],
                }),
            );
            Finding {
                remediation,
                ..finding
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leftovers::MachineScope;
    use crate::leftovers::command::tests::FakeHost;

    fn paths(value: &str, host: &dyn Host) -> Vec<(usize, String)> {
        entries(value, host)
            .into_iter()
            .map(|entry| (entry.position, entry.path))
            .collect()
    }

    #[test]
    fn entries_are_expanded_unquoted_and_deduplicated() {
        let host = FakeHost::new(&[]);
        let value = concat!(
            r"C:\Windows\System32;;%SystemRoot%\system32\;",
            r#""C:\Program Files\App";C:\Program Files\App\\; ;"#,
            r"%LOCALAPPDATA%\Tools;relative\bin;\\server\share;%NOPE%\x;C:\;D:;",
            r#"C:\Half"Quoted"#,
        );
        assert_eq!(
            paths(value, &host),
            [
                (1, r"C:\Windows\System32".to_string()),
                (4, r"C:\Program Files\App".to_string()),
                (7, r"C:\Users\me\AppData\Local\Tools".to_string()),
                (11, r"C:\".to_string()),
            ]
        );
        // The system PATH knows only the trusted machine-wide variables.
        let machine = paths(value, &MachineScope(&host));
        assert!(!machine.iter().any(|(_, path)| path.contains("AppData")));
        assert_eq!(machine.len(), 3);
    }

    #[test]
    fn only_missing_folders_on_present_drives_are_reported() {
        let host = FakeHost::new(&[r"C:\Tools\bin\tool.exe"]);
        let variable = |machine| PathVariable {
            location: r"HKCU\Environment\Path".into(),
            machine,
            value: r"C:\Tools\bin;C:\Gone\bin\;E:\Absent;C:\Gone\bin;%LOCALAPPDATA%\Gone".into(),
        };
        let findings = audit(&variable(false), &host);
        let reported: Vec<_> = findings
            .iter()
            .map(|f| {
                (
                    f.subject.as_str(),
                    f.severity,
                    f.evidence["position"].as_u64(),
                )
            })
            .collect();
        assert_eq!(
            reported,
            [
                (r"C:\Gone\bin", Severity::Info, Some(2)),
                (r"C:\Users\me\AppData\Local\Gone", Severity::Info, Some(5)),
            ]
        );
        assert_eq!(findings[0].evidence["raw"], r"C:\Gone\bin\");
        assert_eq!(findings[0].subject_id, r"HKCU\Environment\Path\c:\gone\bin");
        let system = audit(&variable(true), &MachineScope(&host));
        assert_eq!(system.len(), 1);
        assert_eq!(system[0].severity, Severity::Low);
        let offered =
            |finding: &Finding| finding.remediation.as_ref().map(|r| r.requires_elevation);
        assert_eq!(
            findings.iter().map(offered).collect::<Vec<_>>(),
            [Some(false); 2]
        );
        assert_eq!(offered(&system[0]), Some(true));
    }

    #[test]
    fn an_entry_written_twice_is_reported_but_not_offered() {
        let host = FakeHost::new(&[r"C:\Kept\tool.exe"]);
        let variable = PathVariable {
            location: r"HKCU\Environment\Path".into(),
            machine: false,
            value: r"C:\Gone;C:\Kept;C:\Gone".into(),
        };
        let findings = audit(&variable, &host);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].remediation.is_none());
        assert!(findings[0].detail.contains("written 2 times"));
    }
}
