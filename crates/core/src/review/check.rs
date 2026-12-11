//! The scheduled check: the comparison `decruft diff` makes, run by the Task Scheduler, which
//! asks for a notification when something new appears and keeps when it ran and what it found in
//! `%LOCALAPPDATA%\Decruft\check.json`. It changes nothing else: not the baseline, not the ignore
//! list, not the system.

use std::cmp::Reverse;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::baseline::{self, Change, Diff};
use super::ignore;
use crate::{Finding, Module, Severity};

/// When the last check ran and what it found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastCheck {
    #[serde(with = "time::serde::rfc3339")]
    pub checked: OffsetDateTime,
    pub outcome: Outcome,
    /// Modules of the baseline that could not be scanned, so were not compared.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_compared: Vec<Module>,
    /// Default modules the baseline does not cover, so were not scanned. Nothing is notified
    /// about them: a new baseline includes them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_covered: Vec<Module>,
    /// Why the notification could not be handed to Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    /// No baseline is saved, so nothing was compared.
    NoBaseline,
    /// Nothing to notify about: see [`alerts`].
    NothingNew,
    /// `count` findings to notify about, the most severe of them `highest`.
    Changed {
        count: usize,
        highest: Severity,
    },
    Failed {
        error: String,
    },
}

/// What the check notifies about, most severe first: new findings that are not ignored, and
/// findings more severe than in the baseline, ignored or not, since an ignored finding was
/// accepted at its lower severity.
pub fn alerts(diff: &Diff) -> Vec<&Change> {
    let new = diff.new.iter().filter(|change| change.ignored.is_none());
    let raised = (diff.severity_changed.iter()).filter(|change| {
        change
            .baseline_severity
            .is_some_and(|was| change.severity > was)
    });
    let mut alerts: Vec<&Change> = new.chain(raised).collect();
    alerts.sort_by_key(|change| Reverse(change.severity));
    alerts
}

/// The languages of the desktop app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    En,
    Es,
    ZhHans,
    ZhHant,
    Ja,
}

impl Language {
    /// The first of `preferred`, language tags most preferred first, that Decruft has, any
    /// region of it, as the app picks its own; English otherwise.
    pub fn pick<S: AsRef<str>>(preferred: &[S]) -> Language {
        for tag in preferred {
            let tag = tag.as_ref().to_ascii_lowercase();
            let mut subtags = tag.split(['-', '_']);
            let rest: Vec<&str> = match subtags.next() {
                Some("en") => return Language::En,
                Some("es") => return Language::Es,
                Some("ja") => return Language::Ja,
                Some("zh") => subtags.collect(),
                _ => continue,
            };
            let traditional = if rest.contains(&"hant") || rest.contains(&"hans") {
                rest.contains(&"hant")
            } else {
                rest.iter()
                    .any(|region| matches!(*region, "tw" | "hk" | "mo"))
            };
            return if traditional {
                Language::ZhHant
            } else {
                Language::ZhHans
            };
        }
        Language::En
    }
}

/// The notification's text in one language: `{n}` and `{date}` are replaced.
struct Texts {
    /// One new finding, and several.
    new: [&'static str; 2],
    /// New or more severe findings, one and several.
    new_or_raised: [&'static str; 2],
    highest: &'static str,
    /// Info, low, medium, high.
    severities: [&'static str; 4],
}

fn texts(language: Language) -> Texts {
    match language {
        Language::En => Texts {
            new: [
                "Decruft: {n} new finding since {date}",
                "Decruft: {n} new findings since {date}",
            ],
            new_or_raised: [
                "Decruft: {n} new or more severe finding since {date}",
                "Decruft: {n} new or more severe findings since {date}",
            ],
            highest: "Highest severity: {severity}",
            severities: ["Info", "Low", "Medium", "High"],
        },
        Language::Es => Texts {
            new: [
                "Decruft: {n} hallazgo nuevo desde el {date}",
                "Decruft: {n} hallazgos nuevos desde el {date}",
            ],
            new_or_raised: [
                "Decruft: {n} hallazgo nuevo o más grave desde el {date}",
                "Decruft: {n} hallazgos nuevos o más graves desde el {date}",
            ],
            highest: "Gravedad máxima: {severity}",
            severities: ["Info", "Baja", "Media", "Alta"],
        },
        Language::ZhHans => Texts {
            new: ["Decruft：自 {date} 以来有 {n} 个新的发现项"; 2],
            new_or_raised: ["Decruft：自 {date} 以来有 {n} 个新增或严重性升高的发现项"; 2],
            highest: "最高严重性：{severity}",
            severities: ["信息", "低", "中", "高"],
        },
        Language::ZhHant => Texts {
            new: ["Decruft：自 {date} 以來有 {n} 個新的發現項目"; 2],
            new_or_raised: ["Decruft：自 {date} 以來有 {n} 個新增或嚴重性升高的發現項目"; 2],
            highest: "最高嚴重性：{severity}",
            severities: ["資訊", "低", "中", "高"],
        },
        Language::Ja => Texts {
            new: ["Decruft: {date} 以降、新しい検出項目が {n} 件あります"; 2],
            new_or_raised: ["Decruft: {date} 以降、新しい検出項目または重大度が上がった検出項目が {n} 件あります";
                2],
            highest: "最も高い重大度: {severity}",
            severities: ["情報", "低", "中", "高"],
        },
    }
}

/// The longest subject a notification shows, in characters.
const MAX_SUBJECT: usize = 60;

/// The notification's three lines for `alerts`, most severe first: how many since `since`, the
/// baseline's date as the user writes dates; the highest severity; and up to two subjects. The
/// subjects are written by other software, so they are escaped and cut; Windows shows each line
/// as plain text.
pub fn message(language: Language, alerts: &[&Change], since: &str) -> [String; 3] {
    let texts = texts(language);
    let forms = if alerts
        .iter()
        .any(|change| change.baseline_severity.is_some())
    {
        texts.new_or_raised
    } else {
        texts.new
    };
    let count = alerts.len();
    let title = forms[usize::from(count != 1)]
        .replace("{date}", since)
        .replace("{n}", &count.to_string());
    let highest = alerts
        .first()
        .map_or(Severity::Info, |change| change.severity);
    let severity = texts.severities[highest as usize];
    let subjects: Vec<String> = (alerts.iter().take(2))
        .map(|change| {
            let named = if change.subject.is_empty() {
                &change.title
            } else {
                &change.subject
            };
            crate::clean(named, MAX_SUBJECT)
        })
        .collect();
    [
        title,
        texts.highest.replace("{severity}", severity),
        subjects.join(" · "),
    ]
}

/// Compares the user's baseline with a fresh scan of the modules it covers, asks for a
/// notification when there is something to notify about, and records the check. A missing
/// baseline is recorded and nothing else is done. An unreadable ignore list labels nothing, so
/// every new finding counts.
#[cfg(windows)]
pub fn run() -> io::Result<LastCheck> {
    use crate::schedule;
    check_in(&crate::user_state_dir()?, crate::scan, |diff, alerts| {
        let language = Language::pick(&schedule::languages());
        let since = schedule::local_date(diff.baseline_taken);
        schedule::notify(&message(language, alerts, &since))
    })
}

/// The last check recorded, `None` when none ran.
pub fn last() -> io::Result<Option<LastCheck>> {
    super::read(&path(&crate::user_state_dir()?))
}

fn path(dir: &Path) -> PathBuf {
    dir.join("check.json")
}

fn check_in(
    dir: &Path,
    scan: impl FnMut(Module) -> io::Result<Vec<Finding>>,
    notify: impl FnOnce(&Diff, &[&Change]) -> io::Result<()>,
) -> io::Result<LastCheck> {
    let mut last = LastCheck {
        checked: super::now(),
        outcome: Outcome::NoBaseline,
        not_compared: Vec::new(),
        not_covered: Vec::new(),
        notify_error: None,
    };
    match baseline::load_in(dir) {
        Ok(None) => {}
        Err(error) => {
            last.outcome = Outcome::Failed {
                error: error.to_string(),
            }
        }
        Ok(Some(baseline)) => {
            let ignore = ignore::load_in(dir).unwrap_or_default();
            let diff = baseline.diff(&[], &ignore, scan);
            last.not_compared = diff.unknown.iter().map(|unknown| unknown.module).collect();
            last.not_covered.clone_from(&diff.not_covered);
            let alerts = alerts(&diff);
            if let Some(top) = alerts.first() {
                last.outcome = Outcome::Changed {
                    count: alerts.len(),
                    highest: top.severity,
                };
                last.notify_error = notify(&diff, &alerts).err().map(|e| e.to_string());
            } else {
                last.outcome = Outcome::NothingNew;
            }
        }
    }
    super::write(&path(dir), &last)?;
    Ok(last)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::{fs, io, slice};

    use super::{Language, LastCheck, Outcome, alerts, check_in, message, path};
    use crate::review::baseline::{Baseline, Change, Diff};
    use crate::review::ignore::{IgnoreEntry, IgnoreList, Ignored};
    use crate::review::tests::{TempDir, finding};
    use crate::{Finding, Module, Severity};

    const RULE: &str = "cert.root.not-in-program";

    fn diff(before: &[Finding], now: &[Finding], ignored: &[&Finding]) -> Diff {
        let entries = (ignored.iter())
            .map(|f| IgnoreEntry {
                id: f.id(),
                subject: f.subject.clone(),
                title: f.title.clone(),
                ignored: Ignored {
                    reason: "accepted".into(),
                    added: crate::review::now(),
                },
            })
            .collect();
        let list = IgnoreList { entries };
        Baseline::new(&[Module::Certs], before).diff(&[], &list, |_| Ok(now.to_vec()))
    }

    fn subjects(alerts: &[&Change]) -> Vec<String> {
        alerts.iter().map(|c| c.id.subject_id.clone()).collect()
    }

    #[test]
    fn new_findings_that_are_not_ignored_and_raised_severities_alert() {
        let old = finding(Module::Certs, RULE, "old", Severity::Low);
        let accepted = finding(Module::Certs, RULE, "accepted", Severity::Medium);
        let added = finding(Module::Certs, RULE, "added", Severity::Low);
        let mut raised = old.clone();
        raised.severity = Severity::High;

        let only_ignored = diff(
            slice::from_ref(&old),
            &[old.clone(), accepted.clone()],
            &[&accepted],
        );
        assert_eq!(only_ignored.new.len(), 1);
        assert!(alerts(&only_ignored).is_empty());

        let now = [raised.clone(), accepted.clone(), added.clone()];
        let both = diff(slice::from_ref(&old), &now, &[&accepted]);
        assert_eq!(subjects(&alerts(&both)), ["old", "added"]);

        // Ignoring a finding accepted it at the severity it had then.
        let ignored_raised = diff(slice::from_ref(&old), &[raised], &[&old]);
        assert_eq!(subjects(&alerts(&ignored_raised)), ["old"]);

        let mut lowered = old.clone();
        lowered.severity = Severity::Info;
        let resolved_or_lower = diff(&[old.clone(), added.clone()], &[lowered], &[]);
        assert!(alerts(&resolved_or_lower).is_empty());
    }

    #[test]
    fn a_check_without_baseline_is_recorded_and_quiet() {
        let dir = TempDir::new("check-none");
        let last = check_in(
            &dir.0,
            |_| panic!("nothing is scanned"),
            |_, _| panic!("nothing is notified"),
        )
        .unwrap();
        assert_eq!(last.outcome, Outcome::NoBaseline);
        assert!(path(&dir.0).exists());
        assert!(!dir.0.join("baseline.json").exists());
    }

    #[test]
    fn a_check_notifies_records_and_leaves_the_baseline_alone() {
        let dir = TempDir::new("check-run");
        let old = finding(Module::Certs, RULE, "old", Severity::Low);
        let added = finding(Module::Certs, RULE, "added", Severity::High);
        let saved = Baseline::new(&[Module::Certs, Module::Drivers], slice::from_ref(&old));
        crate::review::write(&dir.0.join("baseline.json"), &saved).unwrap();
        let before = fs::read(dir.0.join("baseline.json")).unwrap();

        let notified = Cell::new(0);
        let last = check_in(
            &dir.0,
            |module| match module {
                Module::Certs => Ok(vec![old.clone(), added.clone()]),
                _ => Err(io::Error::other("access denied")),
            },
            |diff, alerts| {
                assert_eq!(diff.baseline_taken, saved.taken);
                assert_eq!(subjects(alerts), ["added"]);
                notified.set(notified.get() + 1);
                Err(io::Error::other("notifications are off"))
            },
        )
        .unwrap();
        assert_eq!(notified.get(), 1);
        assert_eq!(
            last.outcome,
            Outcome::Changed {
                count: 1,
                highest: Severity::High
            }
        );
        assert_eq!(last.not_compared, [Module::Drivers]);
        let lacking = [Module::Leftovers, Module::Privilege, Module::Startup];
        assert_eq!(last.not_covered, lacking);
        assert_eq!(last.notify_error.as_deref(), Some("notifications are off"));
        assert_eq!(fs::read(dir.0.join("baseline.json")).unwrap(), before);
        assert_eq!(
            super::super::read::<LastCheck>(&path(&dir.0)).unwrap(),
            Some(last)
        );

        let unchanged = |module| match module {
            Module::Certs => Ok(vec![old.clone()]),
            _ => Ok(Vec::new()),
        };
        let quiet = check_in(&dir.0, unchanged, |_, _| unreachable!()).unwrap();
        assert_eq!(quiet.outcome, Outcome::NothingNew);
        assert_eq!(quiet.not_covered, lacking);
        assert_eq!(super::super::read(&path(&dir.0)).unwrap(), Some(quiet));
    }

    #[test]
    fn an_unreadable_baseline_is_a_failed_check() {
        let dir = TempDir::new("check-corrupt");
        fs::create_dir_all(&dir.0).unwrap();
        fs::write(dir.0.join("baseline.json"), "{").unwrap();
        let last = check_in(&dir.0, |_| unreachable!(), |_, _| unreachable!()).unwrap();
        assert!(matches!(last.outcome, Outcome::Failed { .. }), "{last:?}");
    }

    #[test]
    fn the_message_counts_names_the_highest_severity_and_two_subjects() {
        let low = finding(Module::Certs, RULE, "a", Severity::Low);
        let high = finding(Module::Certs, RULE, "b", Severity::High);
        let medium = finding(Module::Certs, RULE, "c", Severity::Medium);
        let d = diff(&[], &[low, high, medium], &[]);
        let lines = message(Language::En, &alerts(&d), "12/1/2026");
        assert_eq!(
            lines,
            [
                "Decruft: 3 new findings since 12/1/2026",
                "Highest severity: High",
                "Subject b · Subject c",
            ]
        );

        let one = diff(
            &[],
            &[finding(Module::Certs, RULE, "a", Severity::Info)],
            &[],
        );
        let lines = message(Language::Es, &alerts(&one), "1/12/2026");
        assert_eq!(lines[0], "Decruft: 1 hallazgo nuevo desde el 1/12/2026");
        assert_eq!(lines[1], "Gravedad máxima: Info");

        let old = finding(Module::Certs, RULE, "a", Severity::Low);
        let mut raised = old.clone();
        raised.severity = Severity::Medium;
        let d = diff(&[old], &[raised], &[]);
        let lines = message(Language::ZhHant, &alerts(&d), "2026/12/1");
        assert_eq!(
            lines[0],
            "Decruft：自 2026/12/1 以來有 1 個新增或嚴重性升高的發現項目"
        );
        assert_eq!(lines[1], "最高嚴重性：中");
    }

    #[test]
    fn hostile_subjects_are_shown_as_plain_short_text() {
        let mut f = finding(Module::Certs, RULE, "x", Severity::High);
        f.subject = "<text>bad</text>\u{1b}[2J\r\nnext\u{202e}gpj.exe\u{200b}".into();
        let mut long = finding(Module::Certs, RULE, "y", Severity::High);
        long.subject = "é".repeat(500);
        let mut untitled = finding(Module::Certs, RULE, "z", Severity::Low);
        untitled.subject = String::new();
        let d = diff(&[], &[f, long, untitled], &[]);
        let subjects = &message(Language::En, &alerts(&d), "")[2];
        let (first, second) = subjects.split_once(" · ").unwrap();
        // Markup stays text: Windows sets it as a text node, never parses it.
        assert_eq!(
            first,
            r"<text>bad</text>\u{1b}[2J\u{d}\u{a}next\u{202e}gpj.exe\u{200b}"
                .chars()
                .take(60)
                .chain(['…'])
                .collect::<String>()
        );
        assert!(!subjects.chars().any(char::is_control));
        assert_eq!(second.chars().count(), 61);
        assert!(second.ends_with('…'));
    }

    #[test]
    fn a_subject_less_finding_is_named_by_its_title() {
        let mut f = finding(Module::Certs, RULE, "", Severity::Low);
        f.subject = String::new();
        let d = diff(&[], &[f], &[]);
        assert_eq!(
            message(Language::En, &alerts(&d), "")[2],
            format!("Title of {RULE}")
        );
    }

    #[test]
    fn the_language_follows_the_preferred_ui_languages_as_the_app_does() {
        assert_eq!(Language::pick(&["fr-FR", "es-MX", "en-US"]), Language::Es);
        assert_eq!(Language::pick(&["zh-TW"]), Language::ZhHant);
        assert_eq!(Language::pick(&["zh-HK"]), Language::ZhHant);
        assert_eq!(Language::pick(&["zh-Hant-SG"]), Language::ZhHant);
        assert_eq!(Language::pick(&["zh-Hans-HK"]), Language::ZhHans);
        assert_eq!(Language::pick(&["zh-CN"]), Language::ZhHans);
        assert_eq!(Language::pick(&["ja-JP"]), Language::Ja);
        assert_eq!(Language::pick(&["de-DE"]), Language::En);
        assert_eq!(Language::pick::<&str>(&[]), Language::En);
    }

    #[test]
    fn the_last_check_round_trips_and_a_bad_file_is_refused() {
        let dir = TempDir::new("check-state");
        let last = LastCheck {
            checked: crate::review::now(),
            outcome: Outcome::Failed {
                error: "boom".into(),
            },
            not_compared: vec![Module::Privilege],
            not_covered: vec![Module::Startup],
            notify_error: None,
        };
        crate::review::write(&path(&dir.0), &last).unwrap();
        let text = fs::read_to_string(path(&dir.0)).unwrap();
        assert!(text.contains(r#""kind": "failed""#), "{text}");
        assert_eq!(crate::review::read(&path(&dir.0)).unwrap(), Some(last));

        fs::write(
            path(&dir.0),
            r#"{"version": 1, "checked": "x", "outcome": {"kind": "?"}}"#,
        )
        .unwrap();
        let error = crate::review::read::<LastCheck>(&path(&dir.0)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
