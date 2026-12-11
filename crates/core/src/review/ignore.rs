//! Findings the user accepted, each with a reason, kept in `%LOCALAPPDATA%\Decruft\ignore.json`.
//!
//! The list labels findings and never hides them: anything running as the user can add entries,
//! so a tool that left ignored findings out would let malware hide, say, a rogue root
//! certificate. Every finding is still scanned, shown, counted and removable.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::FindingId;
use crate::Finding;

/// The longest reason accepted, in characters.
pub const MAX_REASON: usize = 500;

/// Why and when a finding was ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ignored {
    pub reason: String,
    #[serde(with = "time::serde::rfc3339")]
    pub added: OffsetDateTime,
}

/// A finding the user accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreEntry {
    #[serde(flatten)]
    pub id: FindingId,
    /// The finding's subject when it was ignored, to show the entry once it no longer occurs.
    pub subject: String,
    /// The finding's title when it was ignored.
    pub title: String,
    #[serde(flatten)]
    pub ignored: Ignored,
}

/// The ignore list: at most one entry per finding, in the order they were first added.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreList {
    pub entries: Vec<IgnoreEntry>,
}

/// A finding and, when the ignore list names it, why it was ignored.
#[derive(Debug, Clone, Serialize)]
pub struct Labelled {
    #[serde(flatten)]
    pub finding: Finding,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignored: Option<Ignored>,
}

impl IgnoreList {
    pub fn get(&self, id: &FindingId) -> Option<&IgnoreEntry> {
        self.entries.iter().find(|entry| &entry.id == id)
    }

    /// Labels the findings the list names. Every finding is returned, in the same order.
    pub fn annotate(&self, findings: Vec<Finding>) -> Vec<Labelled> {
        findings
            .into_iter()
            .map(|finding| Labelled {
                ignored: self.get(&finding.id()).map(|entry| entry.ignored.clone()),
                finding,
            })
            .collect()
    }
}

/// The user's ignore list; empty when there is none. A file that cannot be read or is not valid
/// is an error, never taken for an empty list.
pub fn load() -> io::Result<IgnoreList> {
    load_in(&crate::user_state_dir()?)
}

/// Ignores `finding` for `reason`, which must be one line of at most [`MAX_REASON`] characters,
/// and returns the entry. An entry for the same finding is replaced.
pub fn add(finding: &Finding, reason: &str) -> io::Result<IgnoreEntry> {
    add_in(&crate::user_state_dir()?, finding, reason)
}

/// Removes the entry for `id`. Returns whether there was one.
pub fn remove(id: &FindingId) -> io::Result<bool> {
    remove_in(&crate::user_state_dir()?, id)
}

fn path(dir: &Path) -> PathBuf {
    dir.join("ignore.json")
}

fn check_reason(reason: &str) -> Result<&str, String> {
    let reason = reason.trim();
    if reason.is_empty() {
        Err("a reason is required".into())
    } else if reason.chars().count() > MAX_REASON {
        Err(format!("the reason is longer than {MAX_REASON} characters"))
    } else if reason.chars().any(char::is_control) {
        // Control characters could rewrite what a terminal shows around the reason.
        Err("the reason must be one line without control characters".into())
    } else {
        Ok(reason)
    }
}

pub(super) fn load_in(dir: &Path) -> io::Result<IgnoreList> {
    let path = path(dir);
    let list: IgnoreList = super::read(&path)?.unwrap_or_default();
    for entry in &list.entries {
        check_reason(&entry.ignored.reason).map_err(|message| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {message}", path.display()),
            )
        })?;
    }
    Ok(list)
}

fn add_in(dir: &Path, finding: &Finding, reason: &str) -> io::Result<IgnoreEntry> {
    let reason =
        check_reason(reason).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut list = load_in(dir)?;
    let entry = IgnoreEntry {
        id: finding.id(),
        subject: finding.subject.clone(),
        title: finding.title.clone(),
        ignored: Ignored {
            reason: reason.to_owned(),
            added: super::now(),
        },
    };
    match list.entries.iter_mut().find(|old| old.id == entry.id) {
        Some(old) => *old = entry.clone(),
        None => list.entries.push(entry.clone()),
    }
    super::write(&path(dir), &list)?;
    Ok(entry)
}

fn remove_in(dir: &Path, id: &FindingId) -> io::Result<bool> {
    let mut list = load_in(dir)?;
    let before = list.entries.len();
    list.entries.retain(|entry| &entry.id != id);
    if list.entries.len() == before {
        return Ok(false);
    }
    super::write(&path(dir), &list)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;

    use super::{MAX_REASON, add_in, load_in, path, remove_in};
    use crate::review::Counts;
    use crate::review::tests::{TempDir, finding};
    use crate::{Module, Severity};

    #[test]
    fn entries_are_added_listed_and_removed() {
        let dir = TempDir::new("ignore-round-trip");
        assert!(load_in(&dir.0).unwrap().entries.is_empty());

        let root = finding(
            Module::Certs,
            "cert.root.not-in-program",
            "abc",
            Severity::High,
        );
        let entry = add_in(&dir.0, &root, "  Corporate proxy root  ").unwrap();
        assert_eq!(entry.id, root.id());
        assert_eq!(entry.subject, root.subject);
        assert_eq!(entry.title, root.title);
        assert_eq!(entry.ignored.reason, "Corporate proxy root");
        assert_eq!(load_in(&dir.0).unwrap().entries, [entry]);

        assert!(remove_in(&dir.0, &root.id()).unwrap());
        assert!(!remove_in(&dir.0, &root.id()).unwrap());
        assert!(load_in(&dir.0).unwrap().entries.is_empty());
    }

    #[test]
    fn adding_a_finding_again_replaces_its_reason() {
        let dir = TempDir::new("ignore-again");
        let first = finding(
            Module::Leftovers,
            "leftover.app.steam-gone",
            "1",
            Severity::Low,
        );
        let second = finding(
            Module::Leftovers,
            "leftover.app.steam-gone",
            "2",
            Severity::Low,
        );
        add_in(&dir.0, &first, "old reason").unwrap();
        add_in(&dir.0, &second, "other").unwrap();
        add_in(&dir.0, &first, "new reason").unwrap();

        let list = load_in(&dir.0).unwrap();
        assert_eq!(list.entries.len(), 2);
        assert_eq!(list.entries[0].id, first.id());
        assert_eq!(list.entries[0].ignored.reason, "new reason");
    }

    #[test]
    fn a_reason_is_required_and_kept_to_one_short_line() {
        let dir = TempDir::new("ignore-reason");
        let f = finding(
            Module::Drivers,
            "driver.package.unused",
            "oem1.inf",
            Severity::Info,
        );
        let long = "x".repeat(MAX_REASON + 1);
        for reason in ["", "   ", "two\nlines", "\u{1b}[2Khidden", &long] {
            let error = add_in(&dir.0, &f, reason).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{reason:?}");
        }
        assert!(!path(&dir.0).exists());
        add_in(&dir.0, &f, &"x".repeat(MAX_REASON)).unwrap();
    }

    #[test]
    fn a_corrupt_list_is_an_error_and_is_not_overwritten() {
        let dir = TempDir::new("ignore-corrupt");
        fs::create_dir_all(&dir.0).unwrap();
        let f = finding(Module::Certs, "cert.root.expired", "abc", Severity::Low);
        let entry = r#"{"module": "certs", "rule": "r", "subject_id": "s", "subject": "S",
            "title": "T", "added": "2026-01-01T00:00:00Z", "reason": "#;
        for text in [
            "{not json".to_string(),
            format!(r#"{{"version": 1, "entries": [{entry} "a\u001bb"}}]}}"#),
            r#"{"version": 1, "entries": [{"module": "nope"}]}"#.to_string(),
        ] {
            fs::write(path(&dir.0), &text).unwrap();
            assert_eq!(
                load_in(&dir.0).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{text}"
            );
            assert!(add_in(&dir.0, &f, "reason").is_err());
            assert!(remove_in(&dir.0, &f.id()).is_err());
            assert_eq!(fs::read_to_string(path(&dir.0)).unwrap(), text);
        }
        fs::write(
            path(&dir.0),
            format!(r#"{{"version": 1, "entries": [{entry} "ok"}}]}}"#),
        )
        .unwrap();
        assert_eq!(load_in(&dir.0).unwrap().entries.len(), 1);
    }

    #[test]
    fn annotating_labels_findings_without_dropping_any() {
        let dir = TempDir::new("ignore-annotate");
        let findings = vec![
            finding(
                Module::Certs,
                "cert.root.not-in-program",
                "a",
                Severity::High,
            ),
            finding(Module::Certs, "cert.root.expired", "a", Severity::Low),
            finding(Module::Certs, "cert.root.expired", "b", Severity::Low),
            finding(Module::Certs, "cert.root.weak-key", "c", Severity::Medium),
        ];
        add_in(&dir.0, &findings[0], "Our proxy").unwrap();
        add_in(&dir.0, &findings[2], "Old but harmless").unwrap();
        let other_module = finding(Module::Junk, "cert.root.expired", "a", Severity::Low);
        add_in(&dir.0, &other_module, "Not a cert").unwrap();

        let labelled = load_in(&dir.0).unwrap().annotate(findings.clone());
        assert_eq!(labelled.len(), findings.len());
        for (labelled, finding) in labelled.iter().zip(&findings) {
            assert_eq!(labelled.finding.id(), finding.id());
        }
        let reasons: Vec<_> = labelled
            .iter()
            .map(|l| l.ignored.as_ref().map(|i| i.reason.as_str()))
            .collect();
        assert_eq!(
            reasons,
            [Some("Our proxy"), None, Some("Old but harmless"), None]
        );

        let counts: Counts = labelled
            .iter()
            .map(|l| (l.finding.severity, l.ignored.is_some()))
            .collect();
        assert_eq!(counts.total, 4);
        assert_eq!(counts.ignored_total(), 2);
        assert_eq!(
            counts.ignored.into_iter().collect::<Vec<_>>(),
            [(Severity::Low, 1), (Severity::High, 1)]
        );
    }
}
