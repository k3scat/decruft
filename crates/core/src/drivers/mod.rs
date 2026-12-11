//! Old or unused packages in the Windows driver store, and driver files known to be vulnerable.

use std::collections::HashMap;

use serde::Serialize;
use serde_json::json;
use time::{Date, Month};

use crate::{Finding, Module, Remediation, Severity, remediate};

pub mod vulnerable;
#[cfg(windows)]
pub(crate) mod windows;

/// Classes whose packages are installed as print drivers or network components rather than on a
/// device, so device properties cannot show whether they are in use.
const OFF_DEVICE_CLASSES: [&str; 4] = [
    "{4d36e979-e325-11ce-bfc1-08002be10318}", // Printer
    "{4d36e974-e325-11ce-bfc1-08002be10318}", // NetService
    "{4d36e975-e325-11ce-bfc1-08002be10318}", // NetTrans
    "{4d36e973-e325-11ce-bfc1-08002be10318}", // NetClient
];

/// A third-party package in the driver store, published as `%windir%\INF\oemNN.inf`.
#[derive(Debug, Clone, Serialize)]
pub struct Package {
    pub published_name: String,
    /// File name of the INF as shipped, shared by every version of the driver.
    pub original_name: String,
    pub provider: String,
    pub class: String,
    pub class_guid: String,
    /// The `DriverVer` date and version as written in the INF.
    pub date: String,
    pub version: String,
    pub signer: Option<String>,
    pub store_folder: String,
    /// Whether the INF has models in a `[Manufacturer]` section, i.e. can be installed on a device.
    pub device_installable: bool,
    #[serde(skip)]
    pub size_bytes: Option<u64>,
}

impl Package {
    /// Driver store folders are named `<original name>_<architecture>_<hash>`.
    fn architecture(&self) -> Option<&str> {
        let folder = self.store_folder.rsplit(['\\', '/']).next()?;
        let prefix = folder.get(..self.original_name.len())?;
        if !prefix.eq_ignore_ascii_case(&self.original_name) {
            return None;
        }
        let (architecture, _) = folder[prefix.len()..].strip_prefix('_')?.split_once('_')?;
        Some(architecture)
    }

    fn driver_version(&self) -> Option<DriverVersion> {
        DriverVersion::parse(&self.date, &self.version)
    }

    fn is_sibling_of(&self, other: &Package) -> bool {
        self.original_name
            .eq_ignore_ascii_case(&other.original_name)
            && self.provider.eq_ignore_ascii_case(&other.provider)
            && self
                .architecture()
                .zip(other.architecture())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Only packages meant for devices can be judged by whether a device uses them.
    fn judgeable(&self) -> bool {
        self.device_installable
            && !self.class_guid.is_empty()
            && !OFF_DEVICE_CLASSES
                .iter()
                .any(|guid| guid.eq_ignore_ascii_case(&self.class_guid))
    }
}

/// A published driver package name, `oemNN.inf`, in any case.
pub(crate) fn is_published_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.strip_prefix("oem")
        .and_then(|rest| rest.strip_suffix(".inf"))
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// A `DriverVer`, ranked as Windows ranks drivers: by date, then by four-part version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DriverVersion {
    date: Date,
    version: [u16; 4],
}

impl DriverVersion {
    /// Parses an `mm/dd/yyyy` date and a `w[.x[.y[.z]]]` version; missing parts count as 0.
    fn parse(date: &str, version: &str) -> Option<Self> {
        let fields: Vec<&str> = version.trim().split('.').collect();
        if fields.len() > 4 {
            return None;
        }
        let mut parts = [0; 4];
        for (part, field) in parts.iter_mut().zip(fields) {
            *part = field.parse().ok()?;
        }
        Some(Self {
            date: parse_date(date)?,
            version: parts,
        })
    }
}

/// Parses an INF `mm/dd/yyyy` date.
fn parse_date(date: &str) -> Option<Date> {
    let [month, day, year] = date.trim().split('/').collect::<Vec<_>>()[..] else {
        return None;
    };
    Date::from_calendar_date(
        year.parse().ok()?,
        Month::try_from(month.parse::<u8>().ok()?).ok()?,
        day.parse().ok()?,
    )
    .ok()
}

/// The INF date as `yyyy-mm-dd`, or as written when it cannot be read.
fn iso_date(date: &str) -> String {
    parse_date(date).map_or_else(|| date.to_owned(), |date| date.to_string())
}

/// Scans the third-party packages in the driver store against every device this machine has
/// seen, connected or not, and, unless `scope` is [`crate::Scope::Machine`], the driver files
/// against the list of known vulnerable drivers: the elevated helper never acts on those. Fails
/// rather than guess when device usage cannot be read completely.
#[cfg(windows)]
pub(crate) fn scan(scope: crate::Scope) -> std::io::Result<Vec<Finding>> {
    let packages = windows::packages()?;
    let in_use = windows::in_use(&packages)?;
    let mut findings = audit(&packages, &in_use);
    if scope == crate::Scope::User {
        let list = vulnerable::embedded().map_err(std::io::Error::other)?;
        let files = vulnerable::windows::files(&packages)?;
        let today = time::OffsetDateTime::now_utc().date();
        let protection = vulnerable::windows::protection();
        findings.extend(vulnerable::audit(
            &files, list, today, protection, &findings,
        ));
        findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    }
    Ok(findings)
}

/// Applies the rules to collected packages. `in_use` maps the lowercase published name of every
/// package in use to what uses it; a package missing from it is taken to be used by nothing.
/// Results are sorted most severe first, then by reclaimable size.
pub fn audit(packages: &[Package], in_use: &HashMap<String, Vec<String>>) -> Vec<Finding> {
    let users = |package: &Package| in_use.get(&package.published_name.to_ascii_lowercase());
    let mut findings: Vec<Finding> = packages
        .iter()
        .filter(|package| package.judgeable() && users(package).is_none())
        .map(|package| {
            let mut evidence = serde_json::to_value(package).expect("Package serializes");
            evidence["date"] = json!(iso_date(&package.date));
            let newer = package.driver_version().and_then(|version| {
                packages
                    .iter()
                    .filter(|other| other.is_sibling_of(package))
                    .filter_map(|other| Some((other.driver_version()?, other)))
                    .filter(|(other_version, _)| *other_version > version)
                    .max_by_key(|(other_version, other)| (users(other).is_some(), *other_version))
                    .map(|(_, other)| other)
            });
            let (rule, severity, title, detail, remediation) = match newer {
                Some(newer) => {
                    let used_by = users(newer).cloned().unwrap_or_default();
                    let usage = if used_by.is_empty() {
                        "not in use either"
                    } else {
                        "in use"
                    };
                    let detail = format!(
                        "No device uses this package, connected or not. {} is a newer version \
                         of the same driver ({}, {}) and is {usage}.",
                        newer.published_name, newer.version, newer.date
                    );
                    evidence["superseded_by"] = json!({
                        "published_name": newer.published_name,
                        "version": newer.version,
                        "date": iso_date(&newer.date),
                        "store_folder": newer.store_folder,
                        "used_by": used_by,
                    });
                    (
                        "driver.package.superseded",
                        Severity::Low,
                        "Superseded driver package",
                        detail,
                        Some(Remediation::elevated(
                            "Delete this driver package from the driver store; it cannot be undone.",
                            false,
                        )),
                    )
                }
                None => (
                    "driver.package.unused",
                    Severity::Info,
                    "Driver package not used by any device",
                    "No device uses this package, connected or not, and no newer version of it was \
                     found in the store. It may still be needed: it can belong to a printer, a \
                     software component or a device that is unplugged or not yet connected, so \
                     do not assume it is junk."
                        .to_owned(),
                    None,
                ),
            };
            Finding {
                module: Module::Drivers,
                rule,
                severity,
                title: title.into(),
                subject: format!(
                    "{} {} {}",
                    package.provider, package.original_name, package.version
                ),
                subject_id: package.published_name.clone(),
                detail,
                reclaimable_bytes: package.size_bytes,
                remediation,
                evidence,
            }
        })
        .collect();
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.reclaimable_bytes.cmp(&a.reclaimable_bytes))
    });
    findings
        .iter_mut()
        .for_each(|f| remediate::set_available(f, None));
    findings
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const SYSTEM: &str = "{4d36e97d-e325-11ce-bfc1-08002be10318}";

    pub(crate) fn package(published: &str, version: &str, date: &str) -> Package {
        Package {
            published_name: published.into(),
            original_name: "fabrikam.inf".into(),
            provider: "Fabrikam".into(),
            class: "System".into(),
            class_guid: SYSTEM.into(),
            date: date.into(),
            version: version.into(),
            signer: None,
            store_folder: format!(
                r"C:\Windows\System32\DriverStore\FileRepository\fabrikam.inf_amd64_{published}"
            ),
            device_installable: true,
            size_bytes: Some(100),
        }
    }

    fn used(published: &[&str]) -> HashMap<String, Vec<String>> {
        published
            .iter()
            .map(|name| (name.to_string(), vec![format!(r"PCI\DEVICE\{name}")]))
            .collect()
    }

    fn rules(packages: &[Package], in_use: &[&str]) -> Vec<(String, &'static str)> {
        audit(packages, &used(in_use))
            .into_iter()
            .map(|f| (f.subject_id, f.rule))
            .collect()
    }

    fn version(version: &str, date: &str) -> DriverVersion {
        DriverVersion::parse(date, version).unwrap()
    }

    #[test]
    fn date_ranks_first_and_the_version_breaks_ties_numerically_part_by_part() {
        assert!(version("3.05.00.1349", "09/22/2025") > version("24.040.2.0574", "08/27/2024"));
        assert!(version("2.1", "02/01/2020") > version("2.1", "01/31/2020"));
        assert!(version("31.0.10.2", "01/01/2020") > version("31.0.9.20", "01/01/2020"));
        assert!(version("1.10", "01/01/2020") > version("1.9.9.9", "01/01/2020"));
        assert_eq!(version("2.1", "1/2/2020"), version("2.1.0.0", "01/02/2020"));
        for (date, ver) in [
            ("01/01/2020", "1.2.3.4.5"),
            ("01/01/2020", "70000.0"),
            ("01/01/2020", "1.x"),
            ("01/01/2020", ""),
            ("2020-01-01", "1.0"),
            ("13/01/2020", "1.0"),
        ] {
            assert_eq!(DriverVersion::parse(date, ver), None, "{date} {ver}");
        }
    }

    #[test]
    fn older_unused_version_is_superseded_by_the_newest_version_in_use() {
        let packages = [
            package("oem1.inf", "31.0.9.0", "01/01/2024"),
            package("oem2.inf", "31.0.10.0", "06/01/2024"),
            package("oem3.inf", "31.0.11.0", "09/01/2024"),
        ];
        let findings = audit(&packages, &used(&["oem2.inf"]));
        let rules: Vec<_> = findings.iter().map(|f| (&*f.subject_id, f.rule)).collect();
        assert_eq!(
            rules,
            [
                ("oem1.inf", "driver.package.superseded"),
                ("oem3.inf", "driver.package.unused"),
            ]
        );
        let superseded = &findings[0];
        assert_eq!(superseded.severity, Severity::Low);
        assert_eq!(superseded.subject, "Fabrikam fabrikam.inf 31.0.9.0");
        assert_eq!(superseded.reclaimable_bytes, Some(100));
        assert_eq!(
            superseded.evidence["superseded_by"]["published_name"],
            "oem2.inf"
        );
        assert_eq!(
            superseded.evidence["superseded_by"]["used_by"][0],
            r"PCI\DEVICE\oem2.inf"
        );
        assert_eq!(superseded.evidence["date"], "2024-01-01");
        assert_eq!(superseded.evidence["superseded_by"]["date"], "2024-06-01");
        assert!(superseded.remediation.as_ref().unwrap().requires_elevation);
        assert_eq!(findings[1].remediation, None);
    }

    #[test]
    fn a_package_in_use_is_never_reported_whatever_its_siblings() {
        let packages = [
            package("OEM1.INF", "1.0", "01/01/2020"),
            package("oem2.inf", "2.0", "01/01/2021"),
        ];
        assert_eq!(
            rules(&packages, &["oem1.inf", "oem2.inf"]),
            Vec::<(String, &str)>::new()
        );
        assert_eq!(
            rules(&packages, &["oem1.inf"]),
            [("oem2.inf".into(), "driver.package.unused")]
        );
    }

    #[test]
    fn other_architectures_providers_and_unreadable_versions_are_not_siblings() {
        let old = package("oem1.inf", "1.0", "01/01/2020");
        let newer_as = |published: &str| package(published, "2.0", "01/01/2021");
        let arm = Package {
            store_folder: r"C:\FileRepository\fabrikam.inf_arm64_oem2.inf".into(),
            ..newer_as("oem2.inf")
        };
        let other_provider = Package {
            provider: "Contoso".into(),
            ..newer_as("oem3.inf")
        };
        let unparsed_old = Package {
            version: "1.0 beta".into(),
            ..old.clone()
        };
        let unknown_arch = Package {
            store_folder: r"C:\FileRepository\renamed".into(),
            ..old.clone()
        };
        for (old, newer) in [
            (&old, &arm),
            (&old, &other_provider),
            (&unparsed_old, &newer_as("oem2.inf")),
            (&unknown_arch, &newer_as("oem2.inf")),
        ] {
            let findings = rules(&[old.clone(), newer.clone()], &[&newer.published_name]);
            assert_eq!(findings, [("oem1.inf".into(), "driver.package.unused")]);
        }
    }

    #[test]
    fn packages_not_installed_on_devices_are_never_judged() {
        let printer = Package {
            class_guid: "{4D36E979-E325-11CE-BFC1-08002BE10318}".into(),
            ..package("oem1.inf", "1.0", "01/01/2020")
        };
        let primitive = Package {
            device_installable: false,
            ..package("oem2.inf", "1.0", "01/01/2020")
        };
        let no_class = Package {
            class_guid: String::new(),
            ..package("oem3.inf", "1.0", "01/01/2020")
        };
        let newest = package("oem4.inf", "2.0", "01/01/2021");
        assert!(rules(&[printer, primitive, no_class, newest], &["oem4.inf"]).is_empty());
    }

    #[test]
    fn superseded_comes_before_unused_and_larger_before_smaller() {
        let sized = |published: &str, version: &str, size| Package {
            size_bytes: Some(size),
            original_name: format!("{published}x"),
            store_folder: format!(r"C:\FileRepository\{published}x_amd64_1"),
            ..package(published, version, "01/01/2020")
        };
        let packages = [
            sized("a", "1.0", 10),
            sized("b", "1.0", 50),
            package("oem1.inf", "1.0", "01/01/2020"),
            package("oem2.inf", "2.0", "01/01/2020"),
        ];
        assert_eq!(
            rules(&packages, &["oem2.inf"]),
            [
                ("oem1.inf".into(), "driver.package.superseded"),
                ("b".into(), "driver.package.unused"),
                ("a".into(), "driver.package.unused"),
            ]
        );
    }
}
