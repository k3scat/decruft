//! What the user keeps about findings between scans: the findings they accepted ([`ignore`]), a
//! snapshot to compare later scans with ([`baseline`]) and when the scheduled comparison last ran
//! ([`check`]).
//!
//! All three are kept per user in `%LOCALAPPDATA%\Decruft`, which anything running as the user can
//! write. So they only label findings and never hide one, and nothing outside this module reads
//! them: not the scanners, not the removal engine, not the elevated helper.
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::{Finding, Module, Severity};

pub mod baseline;
pub mod check;
pub mod ignore;

/// What identifies a finding from one scan to the next: its module, rule and subject id. Two
/// rules about the same subject are two findings. A finding with an empty subject id is
/// identified by its module and rule alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingId {
    pub module: Module,
    pub rule: String,
    pub subject_id: String,
}

// `Module` does not implement `Hash`; its id identifies it equally.
impl Hash for FindingId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.module.id(), &self.rule, &self.subject_id).hash(state);
    }
}

impl Finding {
    pub fn id(&self) -> FindingId {
        FindingId {
            module: self.module,
            rule: self.rule.to_owned(),
            subject_id: self.subject_id.clone(),
        }
    }
}

/// A number of findings and, among them, the ignored ones by severity, so that wherever findings
/// are counted an ignored one stays visible, and an ignored high-severity one stands out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub total: usize,
    /// Ignored findings among `total` by severity; severities with none are left out.
    pub ignored: BTreeMap<Severity, usize>,
}

impl Counts {
    pub fn ignored_total(&self) -> usize {
        self.ignored.values().sum()
    }

    fn add(&mut self, severity: Severity, ignored: bool) {
        self.total += 1;
        if ignored {
            *self.ignored.entry(severity).or_default() += 1;
        }
    }
}

/// Counts findings given as their severity and whether they are ignored.
impl FromIterator<(Severity, bool)> for Counts {
    fn from_iter<I: IntoIterator<Item = (Severity, bool)>>(findings: I) -> Self {
        let mut counts = Counts::default();
        for (severity, ignored) in findings {
            counts.add(severity, ignored);
        }
        counts
    }
}

/// The format of the files kept here. A file of another version is refused, never guessed at.
const VERSION: u64 = 1;

#[derive(Serialize)]
struct Versioned<'a, T> {
    version: u64,
    #[serde(flatten)]
    content: &'a T,
}

/// `None` when the file does not exist.
fn read<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    let bytes = match fs::read(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        bytes => bytes?,
    };
    let invalid = |message: String| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {message}", path.display()),
        )
    };
    let value: Value = serde_json::from_slice(&bytes).map_err(|e| invalid(e.to_string()))?;
    match value.get("version").and_then(Value::as_u64) {
        Some(VERSION) => serde_json::from_value(value)
            .map(Some)
            .map_err(|e| invalid(e.to_string())),
        Some(version) => Err(invalid(format!(
            "format version {version} is not supported"
        ))),
        None => Err(invalid("no format version".into())),
    }
}

/// Replaces the file in one step, so a crash leaves either version whole.
fn write<T: Serialize>(path: &Path, content: &T) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let temp = path.with_extension("tmp");
    let mut file = File::create(&temp)?;
    let versioned = Versioned {
        version: VERSION,
        content,
    };
    file.write_all(&serde_json::to_vec_pretty(&versioned)?)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, path)
}

/// The current UTC time to the second.
fn now() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now.replace_nanosecond(0).unwrap_or(now)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};
    use std::{fs, io};

    use serde_json::json;

    use super::{FindingId, read};
    use crate::{Finding, Module, Severity};

    pub(crate) fn finding(
        module: Module,
        rule: &'static str,
        subject_id: &str,
        severity: Severity,
    ) -> Finding {
        Finding {
            module,
            rule,
            severity,
            title: format!("Title of {rule}"),
            subject: format!("Subject {subject_id}"),
            subject_id: subject_id.into(),
            detail: String::new(),
            reclaimable_bytes: None,
            remediation: None,
            evidence: json!({}),
        }
    }

    pub(crate) struct TempDir(pub(crate) PathBuf);

    impl TempDir {
        pub(crate) fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("decruft-review-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_finding_is_identified_by_module_rule_and_subject() {
        let expired = finding(Module::Certs, "cert.root.expired", "a", Severity::Low);
        let weak = finding(Module::Certs, "cert.root.weak-key", "a", Severity::Low);
        assert_ne!(expired.id(), weak.id());

        let mut other = expired.clone();
        other.severity = Severity::High;
        other.title = "Another title".into();
        other.detail = "Another detail".into();
        assert_eq!(expired.id(), other.id());

        let unique: HashSet<FindingId> = [expired.id(), weak.id(), other.id()].into();
        assert_eq!(unique.len(), 2);
    }

    #[test]
    fn a_finding_without_subject_is_identified_by_module_and_rule() {
        let first = finding(
            Module::Certs,
            "cert.root.list-missing",
            "",
            Severity::Medium,
        );
        let mut again = first.clone();
        again.subject = "Something else".into();
        assert_eq!(first.id(), again.id());
        assert_ne!(
            first.id(),
            finding(Module::Certs, "cert.root.expired", "", Severity::Medium).id()
        );
        assert_ne!(
            first.id(),
            finding(
                Module::Drivers,
                "cert.root.list-missing",
                "",
                Severity::Medium
            )
            .id()
        );
    }

    #[test]
    fn files_of_another_version_are_refused() {
        let dir = TempDir::new("version");
        fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("file.json");
        for text in [r#"{"version": 2, "entries": []}"#, r#"{"entries": []}"#] {
            fs::write(&path, text).unwrap();
            let error = read::<serde_json::Value>(&path).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{text}");
        }
        assert!(
            read::<serde_json::Value>(&dir.0.join("missing.json"))
                .unwrap()
                .is_none()
        );
    }

    fn identifiers(path: &Path, out: &mut Vec<(PathBuf, String)>) {
        if path.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                identifiers(&entry.unwrap().path(), out);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            for line in fs::read_to_string(path).unwrap().lines() {
                let code = line.split("//").next().unwrap();
                for word in code.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
                    out.push((path.to_owned(), word.to_owned()));
                }
            }
        }
    }

    /// The anti-hiding rule: what the user's ignore list and baseline say must never change what
    /// is scanned or removed, so only `lib.rs` names this module in the core, and the elevated
    /// helper does not name it at all.
    #[test]
    fn nothing_but_the_front_ends_reads_the_ignore_list_or_baseline() {
        let core = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut words = Vec::new();
        identifiers(&core, &mut words);
        identifiers(&core.join("../../helper/src"), &mut words);
        for walked in ["remediate/mod.rs", "client.rs"] {
            assert!(
                words.iter().any(|(path, _)| path.ends_with(walked)),
                "{walked}"
            );
        }
        let users: Vec<_> = words
            .iter()
            .filter(|(path, word)| {
                word == "review"
                    && !path.starts_with(core.join("review"))
                    && path != &core.join("lib.rs")
            })
            .map(|(path, _)| path)
            .collect();
        assert!(users.is_empty(), "{users:?}");
    }
}
