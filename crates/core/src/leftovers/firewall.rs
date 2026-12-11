//! Windows Firewall rules for programs that no longer exist.

use std::collections::BTreeMap;

use serde_json::json;

use super::command::{self, Host, Target, strip_prefix_ci};
use super::finding;
use crate::{Finding, Severity};

#[derive(Debug, Clone, Default)]
pub struct FirewallRule {
    pub name: String,
    /// The program the rule is bound to, as written in the rule; empty for port or service rules.
    pub application: String,
    /// Plain text, or an indirect resource string such as `@FirewallAPI.dll,-23255`.
    pub grouping: String,
    /// Set for rules of packaged apps, which apply to the package rather than to a path.
    pub package: String,
    pub inbound: bool,
    pub allow: bool,
    pub enabled: bool,
}

/// One finding per missing program, however many rules name it. `host` is the machine scope:
/// rules are machine-wide.
pub(super) fn audit(rules: &[FirewallRule], host: &dyn Host) -> Vec<Finding> {
    let mut missing: BTreeMap<String, (String, Vec<&FirewallRule>)> = BTreeMap::new();
    for rule in rules {
        if rule.application.trim().is_empty()
            || !rule.package.is_empty()
            || windows_group(&rule.grouping, host)
        {
            continue;
        }
        if let Target::Missing(path) = command::path(&rule.application, host)
            && !in_windows(&path, host)
        {
            (missing.entry(path.to_lowercase()))
                .or_insert_with(|| (path, Vec::new()))
                .1
                .push(rule);
        }
    }
    missing
        .into_iter()
        .map(|(id, (path, rules))| {
            let count = rules.len();
            let evidence = json!({
                "source": "firewall_rules",
                "missing": [path],
                "rule_count": count,
                "rules": rules.iter().map(|rule| json!({
                    "name": rule.name,
                    "application": rule.application,
                    "group": rule.grouping,
                    "direction": if rule.inbound { "inbound" } else { "outbound" },
                    "action": if rule.allow { "allow" } else { "block" },
                    "enabled": rule.enabled,
                })).collect::<Vec<_>>(),
            });
            let rules = if count == 1 { "rule" } else { "rules" };
            finding(
                "leftover.firewall.program-missing",
                Severity::Low,
                "Firewall rules for a program that no longer exists",
                &path,
                &id,
                format!(
                    "{count} Windows Firewall {rules} apply to {path}, which no longer exists, so \
                     they no longer do anything. They were most likely left behind when the \
                     program was uninstalled or updated to a new folder."
                ),
                evidence,
            )
        })
        .collect()
}

/// Says that the rules could not be listed, so that a scan without firewall findings is not
/// taken for a clean one.
pub(super) fn unavailable(error: &str) -> Finding {
    finding(
        "leftover.firewall.unavailable",
        Severity::Info,
        "Firewall rules could not be checked",
        "Windows Firewall rules",
        "",
        format!(
            "Windows Firewall did not list its rules ({error}), so rules for programs that no \
             longer exist were not looked for. This happens when the Windows Firewall service is \
             stopped, as it can be under a third-party firewall."
        ),
        json!({ "source": "firewall_rules", "error": error }),
    )
}

/// Windows' own rules name their group with a resource of a module in the Windows folder.
pub(super) fn windows_group(grouping: &str, host: &dyn Host) -> bool {
    let Some(resource) = grouping.strip_prefix('@') else {
        return false;
    };
    let module = resource.split(',').next().unwrap_or_default().trim();
    match command::path(module, host) {
        Target::Present(path) | Target::Missing(path) => in_windows(&path, host),
        _ => false,
    }
}

fn in_windows(path: &str, host: &dyn Host) -> bool {
    host.var("SystemRoot")
        .is_some_and(|root| strip_prefix_ci(path, &format!(r"{root}\")).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leftovers::MachineScope;
    use crate::leftovers::command::tests::FakeHost;

    fn rule(name: &str, application: &str, grouping: &str) -> FirewallRule {
        FirewallRule {
            name: name.into(),
            application: application.into(),
            grouping: grouping.into(),
            inbound: true,
            allow: true,
            enabled: true,
            ..FirewallRule::default()
        }
    }

    #[test]
    fn rules_are_grouped_by_missing_program() {
        let host = FakeHost::new(&[
            r"C:\Program Files\Kept\kept.exe",
            r"C:\Windows\System32\FirewallAPI.dll",
        ]);
        let gone = r"C:\Program Files\Gone\gone.exe";
        let rules = [
            rule("Gone (TCP-In)", gone, ""),
            FirewallRule {
                inbound: false,
                ..rule("Gone (UDP-Out)", r"%ProgramFiles%\GONE\gone.exe", "")
            },
            rule("Gone, other", r"C:\Program Files\Gone\gone", "Gone App"),
            rule("Kept", r"C:\Program Files\Kept\kept.exe", ""),
            rule("Windows", r"D:\Gone\x.exe", "@FirewallAPI.dll,-28502"),
            rule(
                "Windows path",
                r"%SystemRoot%\system32\gone.exe",
                "Third party",
            ),
            rule("Port only", "", ""),
            rule("Kernel", "System", ""),
            rule("Share", r"\\nas\share\x.exe", ""),
            rule("Absent drive", r"E:\Games\x.exe", ""),
            rule("Per-user variable", r"%LOCALAPPDATA%\x.exe", ""),
            FirewallRule {
                package: "S-1-15-2-1".into(),
                ..rule("Packaged", r"D:\Gone\app.exe", "")
            },
            rule(
                "Third-party resource",
                r"D:\Gone\x.exe",
                r"@D:\Gone\res.dll,-1",
            ),
        ];
        let findings = audit(&rules, &MachineScope(&host));
        let summary: Vec<_> = findings
            .iter()
            .map(|f| (f.subject_id.as_str(), f.evidence["rule_count"].as_u64()))
            .collect();
        assert_eq!(
            summary,
            [
                (r"c:\program files\gone\gone", Some(1)),
                (r"c:\program files\gone\gone.exe", Some(2)),
                (r"d:\gone\x.exe", Some(1)),
            ]
        );
        assert_eq!(findings[1].subject, gone);
        assert_eq!(findings[1].rule, "leftover.firewall.program-missing");
        assert!(findings.iter().all(|f| f.remediation.is_none()));
    }
}
