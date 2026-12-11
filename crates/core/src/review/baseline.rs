//! A snapshot of findings, kept in `%LOCALAPPDATA%\Decruft\baseline.json`, and what changed
//! since: a cheap tripwire for a new root certificate, startup entry, driver or service.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::ignore::{IgnoreList, Ignored};
use super::{Counts, FindingId};
use crate::{Finding, Module, Severity};

/// A finding as the baseline keeps it: without detail, evidence or size, which change while the
/// finding stays the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineFinding {
    #[serde(flatten)]
    pub id: FindingId,
    pub severity: Severity,
    pub title: String,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    #[serde(with = "time::serde::rfc3339")]
    pub taken: OffsetDateTime,
    /// The modules scanned. One not listed is not covered, which differs from having no findings.
    pub modules: Vec<Module>,
    /// At most one per identity.
    pub findings: Vec<BaselineFinding>,
}

/// A finding that appeared, disappeared or changed severity since the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    #[serde(flatten)]
    pub id: FindingId,
    /// The severity now; for a resolved finding, the baseline's.
    pub severity: Severity,
    /// The baseline's severity, when it differs from `severity`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_severity: Option<Severity>,
    pub title: String,
    pub subject: String,
    /// Set when the ignore list names the finding. A labelled change is still listed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignored: Option<Ignored>,
}

/// A module that could not be scanned: its findings were not compared, so none of them is
/// reported as resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unknown {
    pub module: Module,
    pub error: String,
    /// How many of the baseline's findings are in this module.
    pub baseline_findings: usize,
}

/// What changed between a baseline and a scan, module by module in the order compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diff {
    #[serde(with = "time::serde::rfc3339")]
    pub baseline_taken: OffsetDateTime,
    /// The modules scanned and compared.
    pub compared: Vec<Module>,
    /// Findings whose identity is not in the baseline.
    pub new: Vec<Change>,
    /// Findings of the baseline that no longer occur.
    pub resolved: Vec<Change>,
    pub severity_changed: Vec<Change>,
    pub unchanged: Counts,
    pub unknown: Vec<Unknown>,
    /// Modules the baseline does not cover, so not scanned: those requested, or when none were,
    /// the [`default_modules`] it lacks, such as one added since it was saved.
    pub not_covered: Vec<Module>,
}

impl Baseline {
    /// A baseline taken now of `findings`, the result of scanning `modules`. Of findings with the
    /// same identity, the first is kept.
    pub fn new(modules: &[Module], findings: &[Finding]) -> Self {
        let mut seen = HashSet::new();
        Baseline {
            taken: super::now(),
            modules: modules.to_vec(),
            findings: findings
                .iter()
                .filter(|finding| seen.insert(finding.id()))
                .map(|finding| BaselineFinding {
                    id: finding.id(),
                    severity: finding.severity,
                    title: finding.title.clone(),
                    subject: finding.subject.clone(),
                })
                .collect(),
        }
    }

    /// The [`default_modules`] the baseline does not cover, such as one added since it was saved.
    pub fn not_covered(&self) -> Vec<Module> {
        (default_modules().into_iter())
            .filter(|module| !self.modules.contains(module))
            .collect()
    }

    /// Compares the baseline with a scan of `requested`, or of every module it covers when
    /// `requested` is empty, listing the default modules it lacks as not covered. `scan` is
    /// called once for each requested module the baseline covers. Findings the ignore list names
    /// are labelled, never left out.
    pub fn diff(
        &self,
        requested: &[Module],
        ignore: &IgnoreList,
        mut scan: impl FnMut(Module) -> io::Result<Vec<Finding>>,
    ) -> Diff {
        let mut diff = Diff {
            baseline_taken: self.taken,
            compared: Vec::new(),
            new: Vec::new(),
            resolved: Vec::new(),
            severity_changed: Vec::new(),
            unchanged: Counts::default(),
            unknown: Vec::new(),
            not_covered: Vec::new(),
        };
        let requested = if requested.is_empty() {
            [self.modules.clone(), self.not_covered()].concat()
        } else {
            requested.to_vec()
        };
        let mut modules = Vec::new();
        for module in requested {
            if !modules.contains(&module) {
                modules.push(module);
            }
        }
        let change = |id: FindingId, severity, title: &str, subject: &str| Change {
            ignored: ignore.get(&id).map(|entry| entry.ignored.clone()),
            id,
            severity,
            baseline_severity: None,
            title: title.to_owned(),
            subject: subject.to_owned(),
        };
        for module in modules {
            if !self.modules.contains(&module) {
                diff.not_covered.push(module);
                continue;
            }
            let before: HashMap<&FindingId, &BaselineFinding> = self
                .findings
                .iter()
                .filter(|finding| finding.id.module == module)
                .map(|finding| (&finding.id, finding))
                .collect();
            let findings = match scan(module) {
                Ok(findings) => findings,
                Err(error) => {
                    diff.unknown.push(Unknown {
                        module,
                        error: error.to_string(),
                        baseline_findings: before.len(),
                    });
                    continue;
                }
            };
            diff.compared.push(module);
            let mut seen = HashSet::new();
            for finding in &findings {
                let id = finding.id();
                if !seen.insert(id.clone()) {
                    continue;
                }
                let now = change(id, finding.severity, &finding.title, &finding.subject);
                match before.get(&now.id) {
                    None => diff.new.push(now),
                    Some(was) if was.severity != now.severity => {
                        diff.severity_changed.push(Change {
                            baseline_severity: Some(was.severity),
                            ..now
                        })
                    }
                    Some(_) => diff.unchanged.add(now.severity, now.ignored.is_some()),
                }
            }
            for was in self.findings.iter().filter(|f| f.id.module == module) {
                if !seen.contains(&was.id) {
                    let gone = change(was.id.clone(), was.severity, &was.title, &was.subject);
                    diff.resolved.push(gone);
                }
            }
        }
        diff
    }
}

/// Every module except junk, whose findings come and go as caches fill and empty.
pub fn default_modules() -> Vec<Module> {
    Module::ALL
        .into_iter()
        .filter(|&module| module != Module::Junk)
        .collect()
}

/// The user's baseline, or `None` when none was saved.
pub fn load() -> io::Result<Option<Baseline>> {
    load_in(&crate::user_state_dir()?)
}

/// Saves `baseline` as the user's baseline, replacing the previous one in one step.
pub fn save(baseline: &Baseline) -> io::Result<()> {
    save_in(&crate::user_state_dir()?, baseline)
}

fn path(dir: &Path) -> PathBuf {
    dir.join("baseline.json")
}

pub(super) fn load_in(dir: &Path) -> io::Result<Option<Baseline>> {
    super::read(&path(dir))
}

fn save_in(dir: &Path, baseline: &Baseline) -> io::Result<()> {
    super::write(&path(dir), baseline)
}

#[cfg(test)]
mod tests {
    use std::{fs, io};

    use super::{Baseline, Change, default_modules, load_in, path, save_in};
    use crate::review::ignore::{IgnoreEntry, IgnoreList, Ignored};
    use crate::review::tests::{TempDir, finding};
    use crate::{Finding, Module, Severity};

    const NOT_IN_PROGRAM: &str = "cert.root.not-in-program";
    const STEAM: &str = "leftover.app.steam-gone";

    fn baseline() -> Baseline {
        Baseline::new(
            &[Module::Certs, Module::Leftovers],
            &[
                finding(Module::Certs, NOT_IN_PROGRAM, "same", Severity::Medium),
                finding(Module::Certs, NOT_IN_PROGRAM, "raised", Severity::Low),
                finding(Module::Certs, NOT_IN_PROGRAM, "gone", Severity::High),
                finding(Module::Leftovers, STEAM, "game", Severity::Low),
            ],
        )
    }

    fn ignoring(findings: &[Finding]) -> IgnoreList {
        IgnoreList {
            entries: findings
                .iter()
                .map(|f| IgnoreEntry {
                    id: f.id(),
                    subject: f.subject.clone(),
                    title: f.title.clone(),
                    ignored: Ignored {
                        reason: "accepted".into(),
                        added: crate::review::now(),
                    },
                })
                .collect(),
        }
    }

    fn subjects(changes: &[Change]) -> Vec<&str> {
        changes.iter().map(|c| c.id.subject_id.as_str()).collect()
    }

    #[test]
    fn a_baseline_is_saved_and_replaced_whole() {
        let dir = TempDir::new("baseline-save");
        assert_eq!(load_in(&dir.0).unwrap(), None);
        let first = baseline();
        save_in(&dir.0, &first).unwrap();
        assert_eq!(load_in(&dir.0).unwrap(), Some(first));

        // A temporary file a crash left behind does not stop the next save.
        fs::write(path(&dir.0).with_extension("tmp"), "partial").unwrap();
        let second = Baseline::new(&[Module::Drivers], &[]);
        save_in(&dir.0, &second).unwrap();
        assert_eq!(load_in(&dir.0).unwrap(), Some(second));
        let files: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(files, ["baseline.json"]);

        let text = fs::read_to_string(path(&dir.0)).unwrap();
        assert!(text.contains(r#""version": 1"#), "{text}");
        fs::write(path(&dir.0), "{").unwrap();
        assert_eq!(
            load_in(&dir.0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_baseline_keeps_identity_severity_title_and_subject_only() {
        let mut f = finding(Module::Junk, "junk.user-temp", "c:\\temp", Severity::Low);
        f.reclaimable_bytes = Some(42);
        f.detail = "Detail".into();
        let baseline = Baseline::new(&[Module::Junk], &[f.clone(), f.clone()]);
        assert_eq!(baseline.findings.len(), 1);
        let json = serde_json::to_value(&baseline.findings[0]).unwrap();
        let keys: Vec<_> = json.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            [
                "module",
                "rule",
                "subject_id",
                "severity",
                "title",
                "subject"
            ]
        );
    }

    #[test]
    fn diff_reports_new_resolved_and_changed_findings() {
        let now = vec![
            finding(Module::Certs, NOT_IN_PROGRAM, "raised", Severity::High),
            finding(Module::Certs, NOT_IN_PROGRAM, "same", Severity::Medium),
            finding(Module::Certs, NOT_IN_PROGRAM, "added", Severity::High),
            // Another rule about a subject the baseline knows is another finding.
            finding(Module::Certs, "cert.root.expired", "same", Severity::Low),
        ];
        let diff = baseline().diff(&[Module::Certs], &IgnoreList::default(), |module| {
            assert_eq!(module, Module::Certs);
            Ok(now.clone())
        });
        assert_eq!(diff.compared, [Module::Certs]);
        assert_eq!(subjects(&diff.new), ["added", "same"]);
        assert_eq!(diff.new[1].id.rule, "cert.root.expired");
        assert_eq!(subjects(&diff.resolved), ["gone"]);
        assert_eq!(diff.resolved[0].severity, Severity::High);
        assert_eq!(subjects(&diff.severity_changed), ["raised"]);
        assert_eq!(diff.severity_changed[0].severity, Severity::High);
        assert_eq!(
            diff.severity_changed[0].baseline_severity,
            Some(Severity::Low)
        );
        assert_eq!(diff.unchanged.total, 1);
        assert!(diff.unknown.is_empty() && diff.not_covered.is_empty());
    }

    #[test]
    fn diff_compares_every_covered_module_by_default() {
        let mut scanned = Vec::new();
        let diff = baseline().diff(&[], &IgnoreList::default(), |module| {
            scanned.push(module);
            Ok(Vec::new())
        });
        assert_eq!(scanned, [Module::Certs, Module::Leftovers]);
        assert_eq!(subjects(&diff.resolved), ["same", "raised", "gone", "game"]);
        // A module added since the baseline was saved is not silently left out.
        let lacking = [Module::Drivers, Module::Privilege, Module::Startup];
        assert_eq!(baseline().not_covered(), lacking);
        assert_eq!(diff.not_covered, lacking);
    }

    #[test]
    fn a_module_that_fails_is_unknown_not_resolved() {
        let diff = baseline().diff(&[], &IgnoreList::default(), |module| match module {
            Module::Certs => Err(io::Error::other("access denied")),
            _ => Ok(vec![finding(
                Module::Leftovers,
                STEAM,
                "game",
                Severity::Low,
            )]),
        });
        assert_eq!(diff.compared, [Module::Leftovers]);
        assert_eq!(diff.unknown.len(), 1);
        assert_eq!(diff.unknown[0].module, Module::Certs);
        assert_eq!(diff.unknown[0].baseline_findings, 3);
        assert!(diff.unknown[0].error.contains("access denied"));
        assert!(diff.resolved.is_empty() && diff.new.is_empty());
        assert_eq!(diff.unchanged.total, 1);
    }

    #[test]
    fn a_module_the_baseline_does_not_cover_is_not_scanned() {
        let diff = baseline().diff(
            &[Module::Junk, Module::Leftovers, Module::Junk],
            &IgnoreList::default(),
            |module| {
                assert_eq!(module, Module::Leftovers);
                Ok(Vec::new())
            },
        );
        assert_eq!(diff.not_covered, [Module::Junk]);
        assert_eq!(diff.compared, [Module::Leftovers]);
        assert!(diff.new.is_empty());
    }

    #[test]
    fn a_new_or_swapped_startup_entry_is_new_in_the_diff() {
        let (before, after) = crate::startup::tests::scans_before_and_after_changes();
        let baseline = Baseline::new(&[Module::Startup], &before);
        let diff = baseline.diff(&[], &IgnoreList::default(), |_| Ok(after.clone()));
        let new: Vec<_> = (diff.new.iter())
            .map(|c| (c.id.rule.as_str(), c.subject.as_str()))
            .collect();
        assert_eq!(
            new,
            [
                ("startup.entry.unsigned", "Vendor"),
                ("startup.entry.present", "Vendor"),
                ("startup.entry.present", "Added"),
            ]
        );
        assert_eq!(diff.resolved.len(), 1);
        assert_eq!(diff.resolved[0].subject, "Vendor");
    }

    #[test]
    fn default_modules_are_all_but_junk() {
        let modules = default_modules();
        assert!(!modules.contains(&Module::Junk));
        assert_eq!(modules.len(), Module::ALL.len() - 1);
    }

    #[test]
    fn ignored_findings_are_labelled_and_still_listed() {
        let added = finding(Module::Certs, NOT_IN_PROGRAM, "added", Severity::High);
        let same = finding(Module::Certs, NOT_IN_PROGRAM, "same", Severity::Medium);
        let gone = finding(Module::Certs, NOT_IN_PROGRAM, "gone", Severity::High);
        let ignore = ignoring(&[added.clone(), same.clone(), gone]);
        let diff = baseline().diff(&[Module::Certs], &ignore, |_| {
            Ok(vec![added.clone(), same.clone()])
        });
        assert_eq!(subjects(&diff.new), ["added"]);
        assert!(diff.new[0].ignored.is_some());
        assert_eq!(subjects(&diff.resolved), ["raised", "gone"]);
        assert!(diff.resolved[0].ignored.is_none());
        assert!(diff.resolved[1].ignored.is_some());
        assert_eq!(diff.unchanged.total, 1);
        assert_eq!(diff.unchanged.ignored_total(), 1);
    }
}
