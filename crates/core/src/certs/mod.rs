//! Audit of the trusted root certificate stores.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{Finding, Module, Remediation, Severity, remediate};

#[cfg(windows)]
pub(crate) mod windows;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    LocalMachine,
    CurrentUser,
}

/// Which physical store under `Root` holds the certificate, i.e. how it got there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Registry,
    ThirdParty,
    GroupPolicy,
    Enterprise,
    SmartCard,
    /// Windows Insider flight-signing roots.
    Flight,
}

#[derive(Debug, Clone, Serialize)]
pub struct RootCert {
    pub subject: String,
    pub sha1: String,
    /// Of the encoded certificate, computed rather than read from a stored property.
    pub sha256: String,
    pub location: Location,
    pub origin: Origin,
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    pub key_algorithm: String,
    pub key_bits: u32,
    pub has_private_key: bool,
    /// Disable date Windows has applied to this copy of the root. Windows enforces it only when set
    /// on the copy, not merely because the Microsoft root list says so.
    #[serde(with = "time::serde::rfc3339::option")]
    pub disabled_since: Option<OffsetDateTime>,
}

/// Roots in the Microsoft Trusted Root Program, keyed by uppercase SHA-1 thumbprint.
#[derive(Debug, Clone)]
pub struct TrustList {
    pub thumbprints: HashSet<String>,
    /// Roots Microsoft has disabled for every usage, with the date the disable takes effect.
    pub disabled: HashMap<String, OffsetDateTime>,
    pub issued: OffsetDateTime,
}

/// Every root of Microsoft's "Required trusted root certificates" article (KB 293781), which Windows
/// needs to operate and which must not be removed, even expired. The article gives no thumbprints:
/// each was taken from the root Windows ships with the subject, serial number and expiry the
/// article lists. Matched on SHA-1 only because subject names can be spoofed.
const BUILT_IN_ROOTS: [(&str, &str); 12] = [
    (
        "A43489159A520F0D93D032CCAF37E7FE20A8B419",
        "Microsoft Root Authority",
    ),
    (
        "CDD4EEAE6000AC7F40C3802C171E30148030C072",
        "Microsoft Root Certificate Authority",
    ),
    (
        "3B1EFD3A66EA28B16697394703A72CA340A05BD5",
        "Microsoft Root Certificate Authority 2010",
    ),
    (
        "8F43288AD272F3103B6FB1428485EA3014C0BCFE",
        "Microsoft Root Certificate Authority 2011",
    ),
    (
        "245C97DF7514E7CF2DF8BE72AE957B9E04741E85",
        "Copyright (c) 1997 Microsoft Corp.",
    ),
    (
        "7F88CD7223F3C813818C994614A89C99FA3B5247",
        "Microsoft Authenticode(tm) Root Authority",
    ),
    (
        "18F7C1FCC3090203FD5BAA2F861A754976C8DD25",
        "NO LIABILITY ACCEPTED, (c)97 VeriSign, Inc.",
    ),
    (
        "BE36A4562FB2EE05DBB3D32323ADF445084ED656",
        "Thawte Timestamping CA",
    ),
    (
        "92B46C76E13054E104F230517E6E504D43AB10B5",
        "Symantec Enterprise Mobile Root for Microsoft",
    ),
    (
        "06F1AA330B927B753A40E68CDF22E34BCBEF3352",
        "Microsoft ECC Product Root Certificate Authority 2018",
    ),
    (
        "31F9FC8BA3805986B721EA7295C65B3A44534274",
        "Microsoft ECC TS Root Certificate Authority 2018",
    ),
    (
        "0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8",
        "Microsoft Time Stamp Root Certificate Authority 2014",
    ),
];

/// Appended to the detail of every finding about one of [`BUILT_IN_ROOTS`].
const REQUIRED: &str = " Windows requires this root to operate correctly, as Microsoft's list of \
                        required trusted root certificates says, even when it has expired: it \
                        must not be removed, and Decruft does not offer to.";

/// Physical stores Decruft removes roots from. Windows or policy restores flight-signing and
/// policy-deployed roots after removal.
pub(crate) const REMOVABLE_ORIGINS: [Origin; 3] =
    [Origin::Registry, Origin::ThirdParty, Origin::SmartCard];

/// Scans the root stores of this machine and the current user, or with [`crate::Scope::Machine`]
/// only the machine's.
#[cfg(windows)]
pub(crate) fn scan(scope: crate::Scope) -> std::io::Result<Vec<Finding>> {
    let roots = windows::roots(scope)?;
    let trust = windows::trust_list()?;
    Ok(audit(&roots, trust.as_ref(), OffsetDateTime::now_utc()))
}

/// Applies the audit rules to already collected roots. Results are sorted most severe first.
pub fn audit(roots: &[RootCert], trust: Option<&TrustList>, now: OffsetDateTime) -> Vec<Finding> {
    let mut findings = Vec::new();
    if trust.is_none() {
        findings.push(Finding {
            module: Module::Certs,
            rule: "cert.trust-list.missing",
            severity: Severity::Low,
            title: "Microsoft root list is not cached on this machine".into(),
            subject: "Microsoft root list".into(),
            subject_id: String::new(),
            detail: "Roots could not be compared against the Microsoft Trusted Root Program. \
                     This usually means automatic root updates are disabled."
                .into(),
            reclaimable_bytes: None,
            remediation: None,
            evidence: serde_json::Value::Null,
        });
    }
    for cert in roots {
        let built_in = BUILT_IN_ROOTS.iter().any(|(sha1, _)| *sha1 == cert.sha1);
        // Windows keeps legacy roots it vouches for to validate old signatures.
        let vouched = built_in || trust.is_some_and(|trust| trust.thumbprints.contains(&cert.sha1));
        let unlisted = trust.is_some() && !vouched;
        // Roots Microsoft vouches for are never offered, nor any root when the list is missing.
        let removable = unlisted
            && cert.location == Location::LocalMachine
            && REMOVABLE_ORIGINS.contains(&cert.origin);
        let mut report = |rule, severity, title: &str, mut detail: String| {
            let severity = if built_in {
                detail.push_str(REQUIRED);
                Severity::Info
            } else {
                severity
            };
            let evidence = serde_json::to_value(cert).expect("RootCert serializes");
            // Uses the serialized names so the id matches what consumers see in the evidence.
            let subject_id = format!(
                "{}@{}/{}",
                cert.sha256,
                evidence["location"].as_str().unwrap_or_default(),
                evidence["origin"].as_str().unwrap_or_default()
            );
            findings.push(Finding {
                module: Module::Certs,
                rule,
                severity,
                title: title.into(),
                subject: cert.subject.clone(),
                subject_id,
                detail,
                reclaimable_bytes: None,
                remediation: (removable && severity > Severity::Info).then(|| {
                    Remediation::elevated(
                        "Delete this certificate from the machine's trusted root store; this \
                         can be undone.",
                        true,
                    )
                }),
                evidence,
            });
        };
        if cert.has_private_key {
            let program = if unlisted {
                ", and the root is not in the Microsoft Trusted Root Program"
            } else {
                ""
            };
            let detail = if built_in {
                "This copy names a private key on this machine. It cannot be Microsoft's own key, \
                 which never leaves Microsoft, so it cannot issue certificates this root vouches \
                 for."
                    .into()
            } else {
                format!(
                    "Anything that can read this key can issue certificates this machine \
                     trusts{program}. Typical of local proxies, development tools and \
                     interception software."
                )
            };
            report(
                "cert.root.private-key",
                Severity::High,
                "Trusted root with a private key on this machine",
                detail,
            );
        }
        let disabled = trust
            .and_then(|trust| trust.disabled.get(&cert.sha1))
            .filter(|since| **since <= now);
        if let Some(since) = disabled {
            let (severity, consequence) = if cert.disabled_since.is_some_and(|own| own <= now) {
                (
                    Severity::Info,
                    "Windows enforces this and keeps the root only to validate signatures \
                     timestamped before then.",
                )
            } else {
                (
                    Severity::High,
                    "This copy does not carry the disable date, so Windows still trusts it.",
                )
            };
            report(
                "cert.root.distrusted-by-microsoft",
                severity,
                "Trusted root disabled by Microsoft",
                format!(
                    "Microsoft disabled this root on {}. {consequence}",
                    since.date()
                ),
            );
        } else if unlisted && !cert.has_private_key {
            let (severity, how) = match (cert.origin, cert.location) {
                (Origin::GroupPolicy | Origin::Enterprise, _) => {
                    (Severity::Low, "deployed by an administrator policy")
                }
                (_, Location::CurrentUser) => (
                    Severity::High,
                    "installed for this user only, which needs no admin rights",
                ),
                (_, Location::LocalMachine) => (Severity::Medium, "installed machine-wide"),
            };
            report(
                "cert.root.not-in-program",
                severity,
                "Trusted root outside the Microsoft root program",
                format!("This root is {how} and is not in the Microsoft Trusted Root Program."),
            );
        }
        if is_weak_key(cert) {
            report(
                "cert.root.weak-key",
                if vouched {
                    Severity::Low
                } else {
                    Severity::Medium
                },
                "Trusted root with a weak key",
                format!(
                    "{} {} bits is below current minimums.",
                    cert.key_algorithm, cert.key_bits
                ),
            );
        }
        if cert.not_after < now {
            report(
                "cert.root.expired",
                if vouched {
                    Severity::Info
                } else {
                    Severity::Low
                },
                "Expired trusted root",
                format!("Expired on {}.", cert.not_after.date()),
            );
        }
    }
    findings.sort_by_key(|finding| Reverse(finding.severity));
    findings
        .iter_mut()
        .for_each(|f| remediate::set_available(f, None));
    findings
}

fn is_weak_key(cert: &RootCert) -> bool {
    match cert.key_algorithm.as_str() {
        "RSA" => cert.key_bits < 2048,
        "ECC" => cert.key_bits < 256,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-01-01 0:00 UTC);

    const MICROSOFT_ROOT_AUTHORITY: &str = "A43489159A520F0D93D032CCAF37E7FE20A8B419";

    fn cert() -> RootCert {
        RootCert {
            subject: "Example Root".into(),
            sha1: "AA".into(),
            sha256: "BB".into(),
            location: Location::LocalMachine,
            origin: Origin::Registry,
            not_before: datetime!(2020-01-01 0:00 UTC),
            not_after: datetime!(2030-01-01 0:00 UTC),
            key_algorithm: "RSA".into(),
            key_bits: 4096,
            has_private_key: false,
            disabled_since: None,
        }
    }

    fn legacy() -> RootCert {
        RootCert {
            key_bits: 1024,
            not_after: datetime!(2004-01-07 0:00 UTC),
            ..cert()
        }
    }

    fn trusting(thumbprints: &[&str]) -> TrustList {
        TrustList {
            thumbprints: thumbprints.iter().map(|t| t.to_string()).collect(),
            disabled: HashMap::new(),
            issued: NOW,
        }
    }

    fn disabling(thumbprint: &str, since: OffsetDateTime) -> TrustList {
        let mut trust = trusting(&[thumbprint]);
        trust.disabled.insert(thumbprint.into(), since);
        trust
    }

    fn rules(roots: &[RootCert], trust: Option<&TrustList>) -> Vec<(&'static str, Severity)> {
        audit(roots, trust, NOW)
            .iter()
            .map(|f| (f.rule, f.severity))
            .collect()
    }

    #[test]
    fn program_root_in_good_standing_is_silent() {
        assert!(rules(&[cert()], Some(&trusting(&["AA"]))).is_empty());
    }

    #[test]
    fn severity_of_unlisted_root_depends_on_how_it_was_installed() {
        let trust = trusting(&[]);
        let user = RootCert {
            location: Location::CurrentUser,
            ..cert()
        };
        let policy = RootCert {
            origin: Origin::GroupPolicy,
            ..user.clone()
        };
        let rule = "cert.root.not-in-program";
        assert_eq!(rules(&[cert()], Some(&trust)), [(rule, Severity::Medium)]);
        assert_eq!(rules(&[user], Some(&trust)), [(rule, Severity::High)]);
        assert_eq!(rules(&[policy], Some(&trust)), [(rule, Severity::Low)]);
    }

    #[test]
    fn missing_trust_list_is_reported_instead_of_flagging_every_root() {
        assert_eq!(
            rules(&[cert()], None),
            [("cert.trust-list.missing", Severity::Low)]
        );
    }

    #[test]
    fn one_root_can_break_several_rules_and_the_worst_comes_first() {
        let bad = RootCert {
            has_private_key: true,
            ..legacy()
        };
        assert_eq!(
            rules(&[bad], Some(&trusting(&[]))),
            [
                ("cert.root.private-key", Severity::High),
                ("cert.root.weak-key", Severity::Medium),
                ("cert.root.expired", Severity::Low),
            ]
        );
    }

    #[test]
    fn legacy_roots_microsoft_vouches_for_are_downgraded_by_thumbprint_only() {
        let built_in = [RootCert {
            sha1: MICROSOFT_ROOT_AUTHORITY.into(),
            ..legacy()
        }];
        let spoofed = RootCert {
            subject: "Microsoft Root Authority".into(),
            ..legacy()
        };
        assert_eq!(
            rules(&[legacy()], Some(&trusting(&["AA"]))),
            [
                ("cert.root.weak-key", Severity::Low),
                ("cert.root.expired", Severity::Info),
            ]
        );
        let required = [
            ("cert.root.weak-key", Severity::Info),
            ("cert.root.expired", Severity::Info),
        ];
        assert_eq!(rules(&built_in, Some(&trusting(&[]))), required);
        assert_eq!(rules(&built_in, None)[1..], required);
        assert_eq!(
            rules(&[spoofed], Some(&trusting(&[])))[0],
            ("cert.root.not-in-program", Severity::Medium)
        );
    }

    #[test]
    fn every_required_root_is_info_says_why_and_is_never_offered_whatever_it_trips() {
        let mut thumbprints: Vec<&str> = BUILT_IN_ROOTS.iter().map(|(sha1, _)| *sha1).collect();
        // The two the article lists that Microsoft's root program does not.
        for sha1 in [
            "245C97DF7514E7CF2DF8BE72AE957B9E04741E85",
            "7F88CD7223F3C813818C994614A89C99FA3B5247",
        ] {
            assert!(thumbprints.contains(&sha1));
        }
        thumbprints.sort();
        thumbprints.dedup();
        assert_eq!(thumbprints.len(), BUILT_IN_ROOTS.len());
        for sha1 in thumbprints {
            let worst = RootCert {
                sha1: sha1.into(),
                has_private_key: true,
                ..legacy()
            };
            for (trust, disabled) in [
                (None, false),
                (Some(trusting(&[])), false),
                (Some(disabling(sha1, NOW)), true),
            ] {
                let findings = audit(std::slice::from_ref(&worst), trust.as_ref(), NOW);
                let about_root: Vec<_> = (findings.iter())
                    .filter(|f| f.rule != "cert.trust-list.missing")
                    .collect();
                let mut expected = vec![
                    "cert.root.private-key",
                    "cert.root.weak-key",
                    "cert.root.expired",
                ];
                if disabled {
                    expected.insert(1, "cert.root.distrusted-by-microsoft");
                }
                let reported: Vec<_> = about_root.iter().map(|f| f.rule).collect();
                assert_eq!(reported, expected, "{sha1}");
                for finding in about_root {
                    assert_eq!(finding.severity, Severity::Info, "{sha1} {}", finding.rule);
                    assert!(finding.remediation.is_none(), "{sha1} {}", finding.rule);
                    assert!(finding.detail.contains("Windows requires this root"));
                }
            }
        }
    }

    #[test]
    fn an_unlisted_expired_weak_root_is_still_flagged_and_offered() {
        let findings = audit(&[legacy()], Some(&trusting(&[])), NOW);
        let flagged: Vec<_> = findings.iter().map(|f| (f.rule, f.severity)).collect();
        assert_eq!(
            flagged,
            [
                ("cert.root.not-in-program", Severity::Medium),
                ("cert.root.weak-key", Severity::Medium),
                ("cert.root.expired", Severity::Low),
            ]
        );
        assert!(findings.iter().all(|f| f.remediation.is_some()));
        assert!(!findings.iter().any(|f| f.detail.contains("requires")));
    }

    #[test]
    fn disabled_root_is_high_unless_windows_enforces_the_disable_on_this_copy() {
        let since = datetime!(2023-02-01 0:00 UTC);
        let trust = disabling("AA", since);
        let enforced = RootCert {
            disabled_since: Some(since),
            ..cert()
        };
        let rule = "cert.root.distrusted-by-microsoft";
        assert_eq!(rules(&[cert()], Some(&trust)), [(rule, Severity::High)]);
        assert_eq!(rules(&[enforced], Some(&trust)), [(rule, Severity::Info)]);
        assert!(
            rules(
                &[cert()],
                Some(&disabling("AA", datetime!(2027-01-01 0:00 UTC)))
            )
            .is_empty()
        );
    }

    #[test]
    fn disabled_built_in_root_is_info_even_when_windows_does_not_enforce_the_disable() {
        let built_in = RootCert {
            sha1: MICROSOFT_ROOT_AUTHORITY.into(),
            ..cert()
        };
        let findings = audit(
            &[built_in],
            Some(&disabling(MICROSOFT_ROOT_AUTHORITY, NOW)),
            NOW,
        );
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.module, Module::Certs);
        assert_eq!(finding.rule, "cert.root.distrusted-by-microsoft");
        assert_eq!(finding.severity, Severity::Info);
        assert_eq!(finding.title, "Trusted root disabled by Microsoft");
        assert_eq!(finding.subject, "Example Root");
        assert_eq!(finding.subject_id, "BB@local_machine/registry");
        assert!(finding.detail.contains("must not be removed"));
    }

    #[test]
    fn private_key_on_unlisted_root_is_a_single_finding_that_says_so() {
        let local = [RootCert {
            has_private_key: true,
            ..cert()
        }];
        let unlisted = audit(&local, Some(&trusting(&[])), NOW);
        let listed = audit(&local, Some(&trusting(&["AA"])), NOW);
        for findings in [&unlisted, &listed] {
            assert_eq!(findings.len(), 1);
            assert_eq!(
                (findings[0].rule, findings[0].severity),
                ("cert.root.private-key", Severity::High)
            );
        }
        assert!(
            unlisted[0]
                .detail
                .contains("not in the Microsoft Trusted Root Program")
        );
        assert!(!listed[0].detail.contains("Trusted Root Program"));
    }
}
