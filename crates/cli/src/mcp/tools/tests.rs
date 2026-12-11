use decruft_core::remediate::Plan;
use decruft_core::review::ignore::{Ignored, Labelled};
use decruft_core::{Finding, Module, Remediation, Severity};
use serde_json::{Value, json};
use time::macros::datetime;

use super::{Filter, MAX_ITEMS, MAX_TEXT, clean, confirm, sanitize, scan_page};

fn labelled(rule: &'static str, id: &str, severity: Severity, ignored: bool) -> Labelled {
    Labelled {
        finding: Finding {
            module: Module::Junk,
            rule,
            severity,
            title: format!("Title {rule}"),
            subject: format!("Subject {id}"),
            subject_id: id.into(),
            detail: "A long detail that rows leave out".into(),
            reclaimable_bytes: Some(10),
            remediation: None,
            evidence: json!({ "path": id }),
        },
        ignored: ignored.then(|| Ignored {
            reason: "Accepted".into(),
            added: datetime!(2026-12-10 12:00 UTC),
        }),
    }
}

fn removable(mut labelled: Labelled, elevated: bool, reversible: bool) -> Labelled {
    labelled.finding.remediation = Some(Remediation {
        summary: "Remove".into(),
        requires_elevation: elevated,
        available: true,
        reversible,
    });
    labelled
}

fn everything() -> Filter {
    Filter {
        severity: None,
        rule: None,
        removable: None,
        include_ignored: true,
    }
}

fn subject_ids(page: &Value) -> Vec<&str> {
    let rows = page["rows"].as_array().unwrap();
    rows.iter()
        .map(|row| row["subject_id"].as_str().unwrap())
        .collect()
}

#[test]
fn a_scan_page_counts_everything_and_lists_compact_rows() {
    let findings = vec![
        labelled("a", "1", Severity::High, true),
        removable(labelled("b", "2", Severity::Medium, false), false, false),
        removable(labelled("b", "3", Severity::Low, false), true, true),
        labelled("c", "4", Severity::Info, false),
    ];
    let page = scan_page(Module::Junk, &findings, &everything(), 0, 2);
    assert_eq!(
        page["summary"],
        json!({
            "total": 4,
            "by_severity": { "info": 1, "low": 1, "medium": 1, "high": 1 },
            "ignored": { "high": 1 },
            "reclaimable_bytes": 40,
            "matching": 4,
        })
    );
    assert_eq!(page["next_offset"], 2);
    assert_eq!(
        page["rows"],
        json!([
            { "rule": "a", "severity": "high", "title": "Title a", "subject": "Subject 1",
              "subject_id": "1", "bytes": 10, "ignored": "Accepted" },
            { "rule": "b", "severity": "medium", "title": "Title b", "subject": "Subject 2",
              "subject_id": "2", "bytes": 10, "removal": "user-permanent" },
        ])
    );
    let last = scan_page(Module::Junk, &findings, &everything(), 2, 2);
    assert_eq!(subject_ids(&last), ["3", "4"]);
    assert_eq!(last["rows"][0]["removal"], "admin-undoable");
    assert_eq!(last["next_offset"], Value::Null);
    let beyond = scan_page(Module::Junk, &findings, &everything(), 9, 2);
    assert_eq!(subject_ids(&beyond), Vec::<&str>::new());
}

#[test]
fn filters_select_rows_but_never_change_the_counts() {
    let findings = vec![
        labelled("a", "1", Severity::High, true),
        removable(labelled("b", "2", Severity::Medium, false), false, false),
        removable(labelled("b", "3", Severity::Low, false), true, true),
        labelled("c", "4", Severity::Info, false),
    ];
    let cases = [
        (
            Filter {
                severity: Some(Severity::Medium),
                ..everything()
            },
            vec!["1", "2"],
        ),
        (
            Filter {
                rule: Some("b".into()),
                ..everything()
            },
            vec!["2", "3"],
        ),
        (
            Filter {
                removable: Some(true),
                ..everything()
            },
            vec!["2", "3"],
        ),
        (
            Filter {
                removable: Some(false),
                ..everything()
            },
            vec!["1", "4"],
        ),
        (
            Filter {
                include_ignored: false,
                ..everything()
            },
            vec!["2", "3", "4"],
        ),
    ];
    for (filter, expected) in cases {
        let page = scan_page(Module::Junk, &findings, &filter, 0, 50);
        assert_eq!(subject_ids(&page), expected);
        assert_eq!(page["summary"]["matching"], expected.len());
        assert_eq!(page["summary"]["total"], 4);
        assert_eq!(page["summary"]["ignored"], json!({ "high": 1 }));
    }
}

#[test]
fn hostile_text_is_escaped_and_cut() {
    assert_eq!(clean("plain ünïcode", 100), "plain ünïcode");
    assert_eq!(
        clean("a\u{1b}[2Jb\r\nc\u{202e}d\u{200b}e\u{7f}", 100),
        "a\\u{1b}[2Jb\\u{d}\\u{a}c\\u{202e}d\\u{200b}e\\u{7f}"
    );
    assert_eq!(clean("abcdef", 3), "abc…");
    assert_eq!(
        clean(&"é".repeat(MAX_TEXT + 5), MAX_TEXT).chars().count(),
        MAX_TEXT + 1
    );

    let mut value = json!({
        "subject\u{1b}": "x\u{7}y",
        "evidence": { "long": "z".repeat(5000), "list": vec![1; MAX_ITEMS + 3] },
    });
    sanitize(&mut value);
    assert_eq!(value["subject\\u{1b}"], "x\\u{7}y");
    assert_eq!(
        value["evidence"]["long"].as_str().unwrap().chars().count(),
        MAX_TEXT + 1
    );
    let list = value["evidence"]["list"].as_array().unwrap();
    assert_eq!(list.len(), MAX_ITEMS + 1);
    assert_eq!(list[MAX_ITEMS], "… and 3 more");
}

#[test]
fn a_removal_needs_the_subject_the_plan_shows() {
    let plan = |subject: &str| Plan {
        module: Module::Leftovers,
        subject: subject.into(),
        subject_id: "HKCU\\Software\\Old".into(),
        summary: "Delete the key".into(),
        steps: Vec::new(),
        reclaimable_bytes: None,
        requires_elevation: false,
        available: true,
        reversible: true,
    };
    assert!(confirm(&plan("Old App"), "Old App").is_ok());
    for wrong in ["", "old app", "Old App ", "HKCU\\Software\\Old"] {
        let error = confirm(&plan("Old App"), wrong).unwrap_err();
        assert!(error.contains("nothing was changed"), "{error}");
    }
    // The agent sees a hostile subject escaped, and can confirm only what it saw.
    let hostile = plan("Old\u{1b}[2J App");
    assert!(confirm(&hostile, "Old\u{1b}[2J App").is_err());
    assert!(confirm(&hostile, "Old\\u{1b}[2J App").is_ok());
}
