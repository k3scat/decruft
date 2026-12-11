//! Driver files that match a public list of drivers known to be vulnerable or malicious, the
//! drivers a "bring your own vulnerable driver" attack loads to reach the kernel.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::OnceLock;

use serde::Serialize;
use serde_json::json;
use time::Date;
use time::macros::format_description;

use super::Package;
use crate::leftovers::Start;
use crate::{Finding, Module, Severity};

#[cfg(windows)]
pub(crate) mod windows;

/// The list counts as outdated once it is this many days old: about six months.
const STALE_AFTER_DAYS: i64 = 183;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Vulnerable,
    Malicious,
}

/// An entry of the LOLDrivers dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownDriver<'a> {
    pub category: Category,
    pub id: &'a str,
    pub cves: Vec<&'a str>,
    pub name: &'a str,
}

/// A snapshot of the list, keyed by SHA-256 of the file or of its Authenticode image.
#[derive(Debug)]
pub struct KnownList<'a> {
    /// When the snapshot was taken.
    pub date: Date,
    /// The upstream commit it was taken from.
    pub commit: &'a str,
    drivers: Vec<KnownDriver<'a>>,
    /// Lowercase hex hash and index into `drivers`, sorted.
    hashes: Vec<(&'a str, usize)>,
}

/// The snapshot built into Decruft, `loldrivers.txt`; see `tools/loldrivers.py`.
pub fn embedded() -> Result<&'static KnownList<'static>, String> {
    static LIST: OnceLock<Result<KnownList<'static>, String>> = OnceLock::new();
    LIST.get_or_init(|| KnownList::parse(include_str!("loldrivers.txt")))
        .as_ref()
        .map_err(Clone::clone)
}

impl<'a> KnownList<'a> {
    /// Parses the snapshot format documented in its header. Any malformed line, a driver number
    /// out of range, or hashes out of order reject the whole list.
    pub fn parse(text: &'a str) -> Result<Self, String> {
        let mut list: Option<(Date, &str)> = None;
        let mut drivers = Vec::new();
        let mut hashes: Vec<(&str, usize)> = Vec::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let invalid = || format!("line {}: invalid entry `{line}`", number + 1);
            let fields: Vec<&str> = line.splitn(5, ' ').collect();
            match fields[..] {
                ["list", date, commit] if list.is_none() && !commit.is_empty() => {
                    let date = Date::parse(date, format_description!("[year]-[month]-[day]"))
                        .map_err(|_| invalid())?;
                    list = Some((date, commit));
                }
                ["driver", category, id, cves, name] if list.is_some() && hashes.is_empty() => {
                    let category = match category {
                        "m" => Category::Malicious,
                        "v" => Category::Vulnerable,
                        _ => return Err(invalid()),
                    };
                    let cves: Vec<&str> = match cves {
                        "-" => Vec::new(),
                        cves => cves.split(',').collect(),
                    };
                    if id.is_empty() || name.trim().is_empty() {
                        return Err(invalid());
                    }
                    if !cves.iter().all(|cve| cve.starts_with("CVE-")) {
                        return Err(invalid());
                    }
                    drivers.push(KnownDriver {
                        category,
                        id,
                        cves,
                        name,
                    });
                }
                [hash, "f" | "a", driver] if is_sha256(hash) && list.is_some() => {
                    let driver: usize = driver.parse().map_err(|_| invalid())?;
                    if driver >= drivers.len() {
                        return Err(invalid());
                    }
                    if hashes.last().is_some_and(|last| *last >= (hash, driver)) {
                        return Err(format!("line {}: hashes are not sorted", number + 1));
                    }
                    hashes.push((hash, driver));
                }
                _ => return Err(invalid()),
            }
        }
        let (date, commit) = list.ok_or("no `list` line")?;
        Ok(Self {
            date,
            commit,
            drivers,
            hashes,
        })
    }

    /// The entries listed under `sha256`, lowercase hex.
    pub fn lookup(&self, sha256: &str) -> impl Iterator<Item = &KnownDriver<'a>> {
        let start = self.hashes.partition_point(|(hash, _)| *hash < sha256);
        self.hashes[start..]
            .iter()
            .take_while(move |(hash, _)| *hash == sha256)
            .map(|(_, driver)| &self.drivers[*driver])
    }

    /// The scan result when nothing matched. It never claims the machine has no vulnerable driver.
    pub fn no_match(&self) -> String {
        format!(
            "No match in the LOLDrivers list of vulnerable and malicious drivers dated {}.",
            self.date
        )
    }
}

fn is_sha256(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Bytes of a PE file that its Authenticode hash covers, given its first bytes and its length:
/// everything but the checksum, the certificate table's directory entry and the certificate
/// table. `None` when the file is not a PE image or its headers do not fit in `head`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn authenticode_ranges(head: &[u8], len: u64) -> Option<[Range<u64>; 4]> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(head.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(head.get(at..at + 4)?.try_into().ok()?));
    if head.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(0x3c)? as usize;
    if head.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let optional = pe + 24;
    let directories = match u16_at(optional)? {
        0x10b => optional + 96,
        0x20b => optional + 112,
        _ => return None,
    };
    let security = directories + 4 * 8;
    let optional_end = optional + usize::from(u16_at(pe + 20)?);
    if u32_at(directories - 4)? < 5 || security + 8 > optional_end {
        return None;
    }
    let (table, size) = (
        u64::from(u32_at(security)?),
        u64::from(u32_at(security + 4)?),
    );
    let (checksum, security) = (optional as u64 + 64, security as u64);
    let table = match size {
        0 => len..len,
        _ if table >= security + 8 && table + size <= len => table..table + size,
        _ => return None,
    };
    Some([
        0..checksum,
        checksum + 4..security,
        security + 8..table.start,
        table.end..len,
    ])
}

/// A driver file on this machine, with what registers or ships it.
#[derive(Debug, Clone)]
pub struct DriverFile {
    pub path: String,
    /// Lowercase hex SHA-256 of the file.
    pub sha256: String,
    /// Lowercase hex Authenticode SHA-256, for a PE image.
    pub authenticode: Option<String>,
    /// Driver services whose image is this file.
    pub services: Vec<DriverService>,
    /// The third-party driver-store package the file is part of.
    pub package: Option<Package>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriverService {
    pub name: String,
    pub display_name: String,
    pub start: Start,
    pub running: bool,
}

impl DriverService {
    fn can_run(&self) -> bool {
        self.running || self.start != Start::Disabled
    }
}

/// Whether Windows' own defences against vulnerable drivers are turned on, as configured in the
/// registry; `None` when the setting is absent. Neither changes a finding's severity: Windows
/// enforces its own, different list, so a match here may still load.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Protection {
    pub memory_integrity: Option<bool>,
    pub vulnerable_driver_blocklist: Option<bool>,
}

/// Matches `files` against `list`: one finding per matching file content, naming every copy of it.
/// `package_findings` are the scan's driver package findings, referred to rather than repeated.
/// Adds an info finding saying what was checked against which list, whatever matched, and one
/// when the list is outdated on `today`.
pub fn audit(
    files: &[DriverFile],
    list: &KnownList,
    today: Date,
    protection: Protection,
    package_findings: &[Finding],
) -> Vec<Finding> {
    let mut copies: BTreeMap<&str, Vec<&DriverFile>> = BTreeMap::new();
    for file in files {
        copies.entry(&file.sha256).or_default().push(file);
    }
    let mut findings: Vec<Finding> = copies
        .values()
        .filter_map(|copies| matched(copies, list, protection, package_findings))
        .collect();
    findings.sort_by(|a, b| {
        (b.severity.cmp(&a.severity)).then_with(|| a.subject_id.cmp(&b.subject_id))
    });
    findings.push(checked(list, files.len(), findings.len()));
    findings.extend(outdated(list, today));
    findings
}

/// `copies` are files with the same content. The finding is named after the copy a driver
/// service loads, if any, and identified by the content's SHA-256.
fn matched(
    copies: &[&DriverFile],
    list: &KnownList,
    protection: Protection,
    package_findings: &[Finding],
) -> Option<Finding> {
    let file = copies.first()?;
    let by_file: Vec<_> = list.lookup(&file.sha256).collect();
    let by_image: Vec<_> = (file.authenticode.as_deref())
        .map(|hash| list.lookup(hash).collect())
        .unwrap_or_default();
    let mut entries = by_file.clone();
    entries.extend(by_image.iter().filter(|entry| !by_file.contains(entry)));
    let first = entries.first()?;
    let services: Vec<&DriverService> = copies.iter().flat_map(|copy| &copy.services).collect();
    let mut packages: Vec<&Package> = Vec::new();
    for package in copies.iter().filter_map(|copy| copy.package.as_ref()) {
        if !(packages.iter()).any(|p| {
            p.published_name
                .eq_ignore_ascii_case(&package.published_name)
        }) {
            packages.push(package);
        }
    }
    let shown = (copies.iter())
        .find(|copy| !copy.services.is_empty())
        .unwrap_or(file);
    let malicious = entries.iter().any(|e| e.category == Category::Malicious);
    let can_run = services.iter().any(|service| service.can_run());
    let severity = if malicious || can_run {
        Severity::High
    } else {
        Severity::Medium
    };

    let what = if malicious {
        "a malicious driver"
    } else {
        "a driver with a known vulnerability"
    };
    let mut cves: Vec<&str> = entries
        .iter()
        .flat_map(|e| e.cves.iter().copied())
        .collect();
    cves.sort_unstable();
    cves.dedup();
    let cves = match &cves[..] {
        [] => String::new(),
        cves => format!(" ({})", cves.join(", ")),
    };
    let mut detail = format!(
        "The LOLDrivers list dated {} lists this file as {}, {what}{cves}. ",
        list.date, first.name
    );
    detail += &usage(&services, &packages);
    let elsewhere: Vec<&str> = (copies.iter())
        .filter(|copy| copy.path != shown.path)
        .map(|copy| copy.path.as_str())
        .collect();
    if !elsewhere.is_empty() {
        detail += &format!(" The same file is also at {}.", elsewhere.join("; "));
    }
    let package_findings: Vec<Option<&'static str>> = (packages.iter())
        .map(|package| {
            let finding = package_findings
                .iter()
                .find(|f| f.subject_id.eq_ignore_ascii_case(&package.published_name))?;
            detail += &format!(
                " Its driver package {} is also reported as \"{}\".",
                package.published_name, finding.title
            );
            Some(finding.rule)
        })
        .collect();
    if malicious {
        detail += " A malicious driver is malware rather than a flawed product: have this machine \
                   checked with security software.";
    } else {
        let owners: Vec<String> = (services.iter())
            .map(|service| format!("the driver service {}", service.name))
            .chain((packages.iter()).map(|p| format!("the driver package {}", p.published_name)))
            .collect();
        let owners = match &owners[..] {
            [] => String::new(),
            owners => format!(" ({})", owners.join(" and ")),
        };
        detail += &format!(
            " The risk is that a program with enough rights loads this driver, or talks to it \
             while it is loaded, and uses the flaw to gain kernel access. The fix is to update \
             the software it belongs to{owners}, if a fixed version exists, or to uninstall it."
        );
    }
    detail += " Decruft does not offer to remove it: removing a driver Windows needs can stop \
               Windows from starting.";

    let evidence = json!({
        "paths": copies.iter().map(|copy| &copy.path).collect::<Vec<_>>(),
        "sha256": file.sha256,
        "authenticode_sha256": file.authenticode,
        "matched_by": match (by_file.is_empty(), by_image.is_empty()) {
            (false, false) => "file and authenticode",
            (false, true) => "file",
            _ => "authenticode",
        },
        "entries": entries.iter().map(|e| json!({
            "id": e.id,
            "url": format!("https://www.loldrivers.io/drivers/{}/", e.id),
            "name": e.name,
            "category": e.category,
            "cves": e.cves,
        })).collect::<Vec<_>>(),
        "services": services,
        "packages": packages.iter().zip(package_findings).map(|(p, finding)| json!({
            "published_name": p.published_name,
            "original_name": p.original_name,
            "provider": p.provider,
            "version": p.version,
            "signer": p.signer,
            "finding": finding,
        })).collect::<Vec<_>>(),
        "list": { "source": "LOLDrivers", "date": list.date.to_string(), "commit": list.commit },
        "protection": protection,
    });
    Some(Finding {
        module: Module::Drivers,
        rule: "driver.vulnerable.known",
        severity,
        title: "Driver known to be vulnerable or malicious".into(),
        subject: shown.path.clone(),
        subject_id: file.sha256.clone(),
        detail,
        reclaimable_bytes: None,
        remediation: None,
        evidence,
    })
}

/// What the file belongs to and whether Windows loads it.
fn usage(services: &[&DriverService], packages: &[&Package]) -> String {
    let services: Vec<String> = services
        .iter()
        .map(|service| {
            let start = match service.start {
                Start::Boot | Start::System => "starts with Windows",
                Start::Auto => "starts automatically",
                Start::Demand => "starts on demand",
                Start::Disabled => "is disabled",
            };
            let running = if service.running {
                "is loaded now"
            } else {
                "is not loaded now"
            };
            let name = match &service.display_name {
                display if *display == service.name => service.name.clone(),
                display => format!("{} ({display})", service.name),
            };
            format!("the driver service {name}, which {start} and {running}")
        })
        .collect();
    let registered = match &services[..] {
        [] => "It is not registered as a driver service, so Windows loads it only if something \
               registers it."
            .to_owned(),
        services => format!("It is the image of {}.", services.join("; and of ")),
    };
    let owner = match packages {
        [] => None,
        packages => Some(format!(
            "It is part of the driver package{} {}.",
            if packages.len() > 1 { "s" } else { "" },
            (packages.iter())
                .map(|p| format!(
                    "{} ({} {} {})",
                    p.published_name, p.provider, p.original_name, p.version
                ))
                .collect::<Vec<_>>()
                .join(" and ")
        )),
    };
    [Some(registered), owner]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
}

/// What was compared with which list. It is reported whatever matched, since a result without a
/// match is only as good as the list; its identity and severity never change, so it is no change
/// for a baseline.
fn checked(list: &KnownList, files: usize, matches: usize) -> Finding {
    let result = match matches {
        0 => format!(
            "{} This does not mean that no driver here is vulnerable: only drivers on that list \
             are recognised, by exact hash.",
            list.no_match()
        ),
        matches => format!(
            "{matches} known vulnerable or malicious driver{} found in the LOLDrivers list dated \
             {}, each reported in its own finding. Drivers not on that list are not recognised.",
            if matches > 1 { "s" } else { "" },
            list.date
        ),
    };
    Finding {
        module: Module::Drivers,
        rule: "driver.vulnerable.list-checked",
        severity: Severity::Info,
        title: "Driver files checked against the list of known vulnerable drivers".into(),
        subject: format!("LOLDrivers list dated {}", list.date),
        subject_id: String::new(),
        detail: format!(
            "Checked {files} driver file{} by hash. {result}",
            if files == 1 { "" } else { "s" }
        ),
        reclaimable_bytes: None,
        remediation: None,
        evidence: json!({
            "source": "LOLDrivers",
            "date": list.date.to_string(),
            "commit": list.commit,
            "files_checked": files,
            "matches": matches,
        }),
    }
}

fn outdated(list: &KnownList, today: Date) -> Option<Finding> {
    if (today - list.date).whole_days() <= STALE_AFTER_DAYS {
        return None;
    }
    Some(Finding {
        module: Module::Drivers,
        rule: "driver.vulnerable.list-outdated",
        severity: Severity::Info,
        title: "List of known vulnerable drivers is outdated".into(),
        subject: format!("LOLDrivers list dated {}", list.date),
        subject_id: "loldrivers".into(),
        detail: format!(
            "The list of vulnerable and malicious drivers built into Decruft is dated {}, more \
             than six months ago. Drivers found to be vulnerable since then are not detected; a \
             newer version of Decruft has a newer list.",
            list.date
        ),
        reclaimable_bytes: None,
        remediation: None,
        evidence: json!({
            "source": "LOLDrivers",
            "date": list.date.to_string(),
            "commit": list.commit,
        }),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use time::macros::date;

    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    /// `A` is the file hash of `vuln.sys`, `B` the Authenticode hash of `evil.sys`.
    pub(crate) fn list_text() -> String {
        format!(
            "# test list\n\
             list 2026-01-01 abc123\n\
             driver v 11111111-aaaa CVE-2020-1,CVE-2021-2 vuln.sys\n\
             driver m 22222222-bbbb - evil driver.sys\n\
             {A} f 0\n\
             {B} a 1\n"
        )
    }

    fn list() -> KnownList<'static> {
        KnownList::parse(list_text().leak()).unwrap()
    }

    pub(crate) fn file(path: &str, sha256: &str) -> DriverFile {
        DriverFile {
            path: path.into(),
            sha256: sha256.into(),
            authenticode: None,
            services: Vec::new(),
            package: None,
        }
    }

    pub(crate) fn service(start: Start, running: bool) -> DriverService {
        DriverService {
            name: "vuln".into(),
            display_name: "Vuln Driver".into(),
            start,
            running,
        }
    }

    /// A match on an outdated list, and what was checked.
    pub(crate) fn findings_of_every_rule() -> Vec<Finding> {
        let list = list();
        let today = date!(2027 - 01 - 01);
        audit(
            &[file("x.sys", A)],
            &list,
            today,
            Protection::default(),
            &[],
        )
    }

    #[test]
    fn the_embedded_snapshot_parses_and_is_well_formed() {
        let list = embedded().unwrap();
        assert!(list.drivers.len() > 500, "{}", list.drivers.len());
        assert!(list.hashes.len() > 3000, "{}", list.hashes.len());
        assert!(
            list.drivers
                .iter()
                .any(|d| d.category == Category::Malicious)
        );
        assert_eq!(list.commit.len(), 40);
    }

    #[test]
    fn lookup_finds_every_entry_of_a_hash_and_nothing_else() {
        let text = list_text().replace(&format!("{B} a 1\n"), &format!("{B} f 0\n{B} a 1\n"));
        let list = KnownList::parse(&text).unwrap();
        assert_eq!(list.date, date!(2026 - 01 - 01));
        let names = |hash| list.lookup(hash).map(|d| d.name).collect::<Vec<_>>();
        assert_eq!(names(A), ["vuln.sys"]);
        assert_eq!(names(B), ["vuln.sys", "evil driver.sys"]);
        assert!(names(C).is_empty());
        assert!(names("").is_empty());
        let vuln = list.lookup(A).next().unwrap();
        assert_eq!(vuln.cves, ["CVE-2020-1", "CVE-2021-2"]);
        assert_eq!(vuln.category, Category::Vulnerable);
    }

    #[test]
    fn malformed_lines_and_unsorted_hashes_reject_the_list() {
        let good = list_text();
        for (bad, why) in [
            (good.replace("list 2026-01-01", "list 2026-13-01"), "date"),
            (good.replace("list 2026-01-01 abc123\n", ""), "no list line"),
            (good.replace("driver v", "driver x"), "category"),
            (good.replace("CVE-2020-1", "2020-1"), "cve"),
            (
                good.replace(" 11111111-aaaa CVE-2020-1,CVE-2021-2 vuln.sys", ""),
                "fields",
            ),
            (
                good.replace(&format!("{A} f"), &format!("{} f", &A[1..])),
                "short hash",
            ),
            (good.replace(A, &A.to_uppercase()), "uppercase"),
            (good.replace(&format!("{A} f"), &format!("{A} x")), "kind"),
            (
                good.replace(&format!("{B} a 1"), &format!("{B} a 2")),
                "driver range",
            ),
            (good.replace(A, C), "order"),
            (
                good.replace(&format!("{B} a 1"), &format!("{A} f 0")),
                "duplicate",
            ),
            (
                format!("{good}driver v 3 - late.sys\n"),
                "driver after hashes",
            ),
            (format!("{good}list 2026-02-01 def\n"), "second list"),
        ] {
            assert!(KnownList::parse(&bad).is_err(), "{why}");
        }
        assert!(KnownList::parse(&good.replace('\n', "\r\n")).is_ok());
    }

    #[test]
    fn severity_follows_category_and_whether_the_driver_can_load() {
        let list = list();
        let today = date!(2026 - 02 - 01);
        let with = |services: Vec<DriverService>, sha256: &str| DriverFile {
            services,
            ..file(r"C:\Windows\System32\drivers\x.sys", sha256)
        };
        let evil = DriverFile {
            authenticode: Some(B.into()),
            ..file(r"C:\x\evil.sys", C)
        };
        for (file, expected) in [
            (with(vec![], A), Severity::Medium),
            (
                with(vec![service(Start::Disabled, false)], A),
                Severity::Medium,
            ),
            (
                with(vec![service(Start::Disabled, true)], A),
                Severity::High,
            ),
            (with(vec![service(Start::Demand, false)], A), Severity::High),
            (with(vec![service(Start::Boot, true)], A), Severity::High),
            (evil, Severity::High),
        ] {
            let findings = audit(
                std::slice::from_ref(&file),
                &list,
                today,
                Protection::default(),
                &[],
            );
            assert_eq!(findings.len(), 2, "{file:?}");
            assert_eq!(findings[0].severity, expected, "{file:?}");
            assert_eq!(findings[0].remediation, None);
        }
        let clean = audit(&[with(vec![], C)], &list, today, Protection::default(), &[]);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean[0].rule, "driver.vulnerable.list-checked");
    }

    #[test]
    fn copies_of_one_file_are_one_finding_rated_by_the_copy_that_can_load() {
        let list = list();
        let package = super::super::tests::package("oem7.inf", "1.0", "01/01/2020");
        let store = DriverFile {
            package: Some(package.clone()),
            ..file(r"C:\Windows\System32\DriverStore\x\vuln.sys", A)
        };
        let installed = DriverFile {
            services: vec![service(Start::Demand, true)],
            package: Some(package),
            ..file(r"C:\Windows\System32\drivers\vuln.sys", A)
        };
        let other = file(r"C:\x\other.sys", B);
        let findings = audit(
            &[store, installed, other],
            &list,
            date!(2026 - 02 - 01),
            Protection::default(),
            &[],
        );
        let rules: Vec<_> = findings.iter().map(|f| (f.rule, &*f.subject_id)).collect();
        assert_eq!(
            rules,
            [
                ("driver.vulnerable.known", A),
                ("driver.vulnerable.known", B),
                ("driver.vulnerable.list-checked", ""),
            ]
        );
        let vuln = &findings[0];
        assert_eq!(vuln.severity, Severity::High);
        assert_eq!(vuln.subject, r"C:\Windows\System32\drivers\vuln.sys");
        assert_eq!(
            vuln.evidence["paths"],
            json!([
                r"C:\Windows\System32\DriverStore\x\vuln.sys",
                r"C:\Windows\System32\drivers\vuln.sys"
            ])
        );
        assert_eq!(vuln.evidence["packages"].as_array().unwrap().len(), 1);
        for text in [
            "starts on demand and is loaded now. It is part of the driver package oem7.inf",
            r"The same file is also at C:\Windows\System32\DriverStore\x\vuln.sys.",
            "a program with enough rights loads this driver, or talks to it while it is loaded, \
             and uses the flaw to gain kernel access",
            "update the software it belongs to (the driver service vuln and the driver package \
             oem7.inf), if a fixed version exists, or to uninstall it.",
        ] {
            assert!(vuln.detail.contains(text), "{text}: {}", vuln.detail);
        }
        assert!(findings[1].detail.contains("have this machine checked"));
        assert_eq!(
            findings[2].detail,
            "Checked 3 driver files by hash. 2 known vulnerable or malicious drivers found \
             in the LOLDrivers list dated 2026-01-01, each reported in its own finding. Drivers \
             not on that list are not recognised."
        );
        assert_eq!(findings[2].evidence["matches"], 2);
    }

    #[test]
    fn a_match_names_the_entry_the_list_date_and_the_owner() {
        let list = list();
        let package = super::super::tests::package("oem7.inf", "1.0", "01/01/2020");
        let unused =
            super::super::audit(std::slice::from_ref(&package), &Default::default()).remove(0);
        let file = DriverFile {
            authenticode: Some(A.into()),
            services: vec![service(Start::Auto, true)],
            package: Some(package),
            ..file(r"C:\Windows\System32\DriverStore\x\Vuln.sys", A)
        };
        let protection = Protection {
            memory_integrity: Some(false),
            vulnerable_driver_blocklist: None,
        };
        let findings = audit(&[file], &list, date!(2026 - 02 - 01), protection, &[unused]);
        let finding = &findings[0];
        assert_eq!(finding.rule, "driver.vulnerable.known");
        assert_eq!(finding.subject_id, A);
        assert_eq!(
            finding.subject,
            r"C:\Windows\System32\DriverStore\x\Vuln.sys"
        );
        for text in [
            "LOLDrivers list dated 2026-01-01 lists this file as vuln.sys, a driver with a known \
             vulnerability (CVE-2020-1, CVE-2021-2).",
            "driver service vuln (Vuln Driver), which starts automatically and is loaded now",
            "driver package oem7.inf (Fabrikam fabrikam.inf 1.0)",
            "also reported as \"Driver package not used by any device\"",
            "update the software it belongs to",
        ] {
            assert!(finding.detail.contains(text), "{text}: {}", finding.detail);
        }
        let evidence = &finding.evidence;
        assert_eq!(evidence["matched_by"], "file and authenticode");
        assert_eq!(evidence["entries"].as_array().unwrap().len(), 1);
        assert_eq!(evidence["entries"][0]["cves"][1], "CVE-2021-2");
        assert_eq!(evidence["packages"][0]["finding"], "driver.package.unused");
        assert_eq!(evidence["services"][0]["start"], "auto");
        assert_eq!(evidence["protection"]["memory_integrity"], false);
        assert_eq!(evidence["list"]["date"], "2026-01-01");
    }

    #[test]
    fn the_list_is_outdated_after_six_months_and_a_clean_result_names_its_date() {
        let list = list();
        let rules = |today| -> Vec<_> {
            audit(&[], &list, today, Protection::default(), &[])
                .into_iter()
                .map(|f| (f.rule, f.severity))
                .collect()
        };
        let checked = ("driver.vulnerable.list-checked", Severity::Info);
        assert_eq!(rules(date!(2026 - 07 - 03)), [checked]);
        assert_eq!(
            rules(date!(2026 - 07 - 04)),
            [checked, ("driver.vulnerable.list-outdated", Severity::Info)]
        );
        let clean = audit(
            &[file("x.sys", C)],
            &list,
            date!(2026 - 02 - 01),
            Protection::default(),
            &[],
        );
        assert_eq!(
            clean[0].detail,
            "Checked 1 driver file by hash. No match in the LOLDrivers list of vulnerable \
             and malicious drivers dated 2026-01-01. This does not mean that no driver here is \
             vulnerable: only drivers on that list are recognised, by exact hash."
        );
    }

    #[test]
    fn authenticode_skips_the_checksum_the_certificate_entry_and_the_table() {
        for (magic, directories) in [(0x10b_u16, 0x98 + 96), (0x20b, 0x98 + 112)] {
            let mut head = vec![0u8; 0x400];
            head[..2].copy_from_slice(b"MZ");
            head[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
            head[0x80..0x84].copy_from_slice(b"PE\0\0");
            head[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
            head[0x98..0x9a].copy_from_slice(&magic.to_le_bytes());
            head[directories - 4..directories].copy_from_slice(&16u32.to_le_bytes());
            let security = directories + 32;
            let ranges = authenticode_ranges(&head, 0x2000).unwrap();
            let s = security as u64;
            assert_eq!(
                ranges,
                [0..0xd8, 0xdc..s, s + 8..0x2000, 0x2000..0x2000],
                "{magic:x}"
            );
            head[security..security + 4].copy_from_slice(&0x1800u32.to_le_bytes());
            head[security + 4..security + 8].copy_from_slice(&0x700u32.to_le_bytes());
            let ranges = authenticode_ranges(&head, 0x2000).unwrap();
            assert_eq!(ranges[2..], [s + 8..0x1800, 0x1f00..0x2000]);
            assert_eq!(
                authenticode_ranges(&head, 0x1e00),
                None,
                "table past the end"
            );
            assert_eq!(
                authenticode_ranges(&head[..security], 0x2000),
                None,
                "short head"
            );
            head[directories - 4] = 4;
            assert_eq!(
                authenticode_ranges(&head, 0x2000),
                None,
                "no security entry"
            );
        }
        assert_eq!(authenticode_ranges(b"MZ", 2), None);
        assert_eq!(authenticode_ranges(&[0; 0x400], 0x400), None);
    }
}
