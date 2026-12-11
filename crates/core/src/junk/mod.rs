//! Temporary files and caches.
// Only `scan` needs Windows; everything else is portable so it is tested on any platform.
#![cfg_attr(not(windows), allow(dead_code))]

use std::cmp::Reverse;
use std::fs::{self, Metadata};
#[cfg(windows)]
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::json;

#[cfg(windows)]
use crate::Scope;
use crate::{Finding, Module, Remediation, Severity, remediate};
use rules::{Category, Folders, Pattern, Rule};

pub(crate) mod rules;
#[cfg(windows)]
pub(crate) mod windows;

/// Measures the junk locations in `rules.toml`, largest first: for the current user and the
/// machine, or with [`Scope::Machine`] only the machine-wide ones, without resolving any user
/// folder. Locations that are missing, empty, protected or reached through a link are not
/// reported, nor are per-user locations that resolve into a machine-wide folder.
#[cfg(windows)]
pub(crate) fn scan(scope: Scope) -> io::Result<Vec<Finding>> {
    let rules = rules::embedded().map_err(io::Error::other)?;
    Ok(audit(rules, &folders(scope), SystemTime::now()))
}

/// The junk location with this subject id as it is right now, measured afresh.
#[cfg(windows)]
pub(crate) fn locate(
    subject_id: &str,
    scope: Scope,
) -> io::Result<Option<(Finding, Location<'static>)>> {
    let rules = rules::embedded().map_err(io::Error::other)?;
    Ok(find(rules, folders(scope), subject_id, SystemTime::now()))
}

#[cfg(windows)]
fn folders(scope: Scope) -> Folders {
    match scope {
        Scope::User => windows::known_folders(),
        Scope::Machine => windows::machine_folders(),
    }
}

fn audit(rules: &'static [Rule], folders: &Folders, now: SystemTime) -> Vec<Finding> {
    let mut findings: Vec<Finding> = locations(rules, folders)
        .iter()
        .filter_map(|spot| measure(spot, folders, now))
        .collect();
    findings.sort_by_key(|finding| Reverse(finding.reclaimable_bytes));
    findings
}

pub(crate) fn find(
    rules: &'static [Rule],
    folders: Folders,
    subject_id: &str,
    now: SystemTime,
) -> Option<(Finding, Location<'static>)> {
    let spot = locations(rules, &folders)
        .into_iter()
        .find(|spot| spot.key.join("\\") == subject_id)?;
    let finding = measure(&spot, &folders, now)?;
    Some((finding, spot.location(folders)))
}

/// A location resolved from one of a rule's patterns.
struct Spot<'a> {
    rule: &'a Rule,
    path: PathBuf,
    key: Vec<String>,
    /// Inside a machine-wide folder, where deleting needs administrator rights.
    machine: bool,
}

impl<'a> Spot<'a> {
    fn location(&self, folders: Folders) -> Location<'a> {
        Location {
            rule: self.rule,
            path: self.path.clone(),
            machine: self.machine,
            folders,
        }
    }
}

/// Every existing, unprotected location reached without links, leaving out those inside another.
/// A per-user rule never reports a location in a machine-wide folder, where deleting is not the
/// user's to decide: only a machine-wide rule covering it does.
fn locations<'a>(rules: &'a [Rule], folders: &Folders) -> Vec<Spot<'a>> {
    let protected = rules::protected(folders);
    let machine_wide = rules::machine_wide(folders);
    let mut locations = Vec::new();
    for rule in rules {
        for pattern in &rule.paths {
            let machine = pattern.base.is_machine_wide();
            for path in expand(pattern, folders) {
                let Some(path) = real_path(&path) else {
                    continue;
                };
                let key = rules::key(&path);
                let claimed =
                    !machine && machine_wide.iter().any(|base| rules::is_prefix(base, &key));
                if !claimed && !rules::is_protected(&key, &protected) {
                    locations.push(Spot {
                        rule,
                        path,
                        key,
                        machine,
                    });
                }
            }
        }
    }
    // A location inside another is already counted by the outer one.
    let keys: Vec<Vec<String>> = locations.iter().map(|spot| spot.key.clone()).collect();
    locations
        .into_iter()
        .enumerate()
        .filter(|(i, spot)| {
            !keys.iter().enumerate().any(|(j, other)| {
                rules::is_prefix(other, &spot.key) && (other.len() < spot.key.len() || j < *i)
            })
        })
        .map(|(_, location)| location)
        .collect()
}

fn measure(spot: &Spot<'static>, folders: &Folders, now: SystemTime) -> Option<Finding> {
    let tally = walk(&spot.path, &spot.rule.files, min_age(spot.rule), now);
    (tally.files > 0 || tally.unreadable > 0).then(|| finding(spot, folders, &tally))
}

fn min_age(rule: &Rule) -> Duration {
    Duration::from_secs(rule.min_age_hours * 3600)
}

fn finding(spot: &Spot<'static>, folders: &Folders, tally: &Tally) -> Finding {
    let rule = spot.rule;
    let mut detail = rule.description.clone();
    if tally.recent > 0 {
        detail += &format!(
            " {} file(s) changed in the last {} hours are not counted because they may be in use.",
            tally.recent, rule.min_age_hours
        );
    }
    if tally.unreadable > 0 {
        detail += " Some items could not be read, so the size is a lower bound; \
                   measuring it fully needs administrator rights.";
    }
    let subject = rules::display(&spot.path);
    let mut finding = Finding {
        module: Module::Junk,
        rule: &rule.key,
        severity: if rule.recreated || rule.category == Category::Developer {
            Severity::Info
        } else {
            Severity::Low
        },
        title: rule.title.clone(),
        subject_id: spot.key.join("\\"),
        detail,
        reclaimable_bytes: Some(tally.bytes),
        remediation: Some(Remediation {
            summary: format!(
                "Permanently delete the {} counted file(s) in this folder; this cannot be undone.",
                tally.files
            ),
            requires_elevation: spot.machine || tally.unreadable > 0,
            available: false,
            reversible: false,
        }),
        evidence: json!({
            "path": subject,
            "category": rule.category,
            "files": tally.files,
            "bytes": tally.bytes,
            "file_names": rule.files,
            "min_age_hours": rule.min_age_hours,
            "recent_files_skipped": tally.recent,
            "unreadable_entries": tally.unreadable,
            "needs_elevation": tally.unreadable > 0,
            "reparse_points_skipped": tally.reparse_points,
        }),
        subject,
    };
    remediate::set_available(&mut finding, Some(spot.location(folders.clone())));
    finding
}

/// Concrete paths for a pattern; `*` only matches real folders, never links.
fn expand(pattern: &Pattern, folders: &Folders) -> Vec<PathBuf> {
    let Some(base) = folders.get(&pattern.base) else {
        return Vec::new();
    };
    let mut paths = vec![base.clone()];
    for segment in &pattern.segments {
        paths = if segment == "*" {
            paths
                .iter()
                .filter_map(|dir| fs::read_dir(dir).ok())
                .flatten()
                .flatten()
                .filter(|entry| {
                    entry
                        .metadata()
                        .is_ok_and(|meta| meta.is_dir() && !is_reparse(&meta))
                })
                .map(|entry| entry.path())
                .collect()
        } else {
            paths.into_iter().map(|path| path.join(segment)).collect()
        };
    }
    paths
}

/// The folder's canonical path (long names, real case), or `None` if it does not exist or any
/// component is a link. Checking every component stops a planted junction from redirecting a
/// location, and with no links on the way the canonical path is the same folder.
fn real_path(path: &Path) -> Option<PathBuf> {
    for ancestor in path.ancestors() {
        if is_reparse(&fs::symlink_metadata(ancestor).ok()?) {
            return None;
        }
    }
    fs::metadata(path).ok().filter(Metadata::is_dir)?;
    fs::canonicalize(path).ok()
}

#[derive(Default)]
struct Tally {
    files: u64,
    bytes: u64,
    recent: u64,
    unreadable: u64,
    reparse_points: u64,
}

/// Counts the files under `root` without following links. With name patterns, only files directly
/// in `root` whose names match are counted.
fn walk(root: &Path, names: &[String], min_age: Duration, now: SystemTime) -> Tally {
    let mut tally = Tally::default();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            tally.unreadable += 1;
            continue;
        };
        for entry in entries {
            let Ok((meta, entry)) = entry.and_then(|entry| Ok((entry.metadata()?, entry))) else {
                tally.unreadable += 1;
                continue;
            };
            if is_reparse(&meta) {
                tally.reparse_points += 1;
            } else if meta.is_dir() {
                if names.is_empty() {
                    dirs.push(entry.path());
                }
            } else if rules::name_matches(names, &entry.file_name().to_string_lossy()) {
                if is_recent(times(&meta), min_age, now) {
                    tally.recent += 1;
                } else {
                    tally.files += 1;
                    tally.bytes += meta.len();
                }
            }
        }
    }
    tally
}

/// A junk location resolved for removal.
pub(crate) struct Location<'a> {
    pub(crate) rule: &'a Rule,
    /// Canonical path, as [`real_path`] returns it.
    pub(crate) path: PathBuf,
    /// Inside a machine-wide folder, where deleting needs administrator rights.
    pub(crate) machine: bool,
    /// Folders the protected list is resolved against.
    pub(crate) folders: Folders,
}

#[derive(Debug, Default)]
pub(crate) struct Purged {
    pub(crate) files: u64,
    pub(crate) bytes: u64,
    /// One line per file or folder that could not be deleted or read.
    pub(crate) errors: Vec<String>,
}

/// Permanently deletes the files `walk` counts in the location, then the subfolders this
/// emptied; never the location itself and never anything through a link. Refuses, deleting
/// nothing, when the location is protected or is no longer a real folder at its path.
///
/// Safe for an elevated caller on folders anyone can write: every entry is opened relative to
/// its parent's handle without following links, checked through its own handle and deleted
/// through it, so swapping a folder for a junction cannot steer a deletion elsewhere.
#[cfg(windows)]
pub(crate) fn purge(location: &Location, now: SystemTime) -> io::Result<Purged> {
    purge_with(location, now, &mut |_| {})
}

/// [`purge`], calling `before_open` with each entry's path between listing and opening it.
#[cfg(windows)]
fn purge_with(
    location: &Location,
    now: SystemTime,
    before_open: &mut dyn FnMut(&Path),
) -> io::Result<Purged> {
    let root = &location.path;
    if rules::is_protected(&rules::key(root), &rules::protected(&location.folders)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is protected; nothing was deleted", rules::display(root)),
        ));
    }
    let dir = windows::Handle::open_root(root).map_err(|error| {
        io::Error::other(format!(
            "{} is gone or is now reached through a link ({error}); nothing was deleted",
            rules::display(root)
        ))
    })?;
    let mut walk = Purge {
        names: &location.rule.files,
        min_age: min_age(location.rule),
        now,
        purged: Purged::default(),
        before_open,
    };
    walk.dir(&dir, root, 0);
    Ok(walk.purged)
}

/// Folders nested deeper below a location are left alone, so a deep chain cannot exhaust the
/// stack of the recursive walk.
#[cfg(windows)]
const MAX_DEPTH: usize = 64;

#[cfg(windows)]
struct Purge<'a> {
    names: &'a [String],
    min_age: Duration,
    now: SystemTime,
    purged: Purged,
    before_open: &'a mut dyn FnMut(&Path),
}

#[cfg(windows)]
impl Purge<'_> {
    /// Returns whether anything below `dir`, `depth` folders below the root, was deleted.
    /// `path` only names entries in errors.
    fn dir(&mut self, dir: &windows::Handle, path: &Path, depth: usize) -> bool {
        let entries = match dir.list() {
            Ok(entries) => entries,
            Err(error) => return self.failed(path, error),
        };
        let mut deleted = false;
        for (name, listed_as_dir) in entries {
            let path = path.join(&name);
            if listed_as_dir && !self.names.is_empty() {
                continue;
            }
            (self.before_open)(&path);
            let opened = dir
                .open_child(&name, listed_as_dir)
                .and_then(|entry| Ok((entry.info()?, entry)));
            let (info, entry) = match opened {
                Ok(opened) => opened,
                Err(error) => {
                    self.failed(&path, error);
                    continue;
                }
            };
            if info.reparse {
                continue;
            }
            if info.dir && depth == MAX_DEPTH {
                let error = io::Error::other(format!(
                    "more than {MAX_DEPTH} folders deep; nothing in it was removed"
                ));
                self.failed(&path, error);
            } else if info.dir {
                if self.dir(&entry, &path, depth + 1) {
                    deleted = true;
                    match entry.delete() {
                        Err(error) if error.kind() != io::ErrorKind::DirectoryNotEmpty => {
                            self.failed(&path, error);
                        }
                        _ => {}
                    }
                }
            } else if rules::name_matches(self.names, &name.to_string_lossy())
                && !is_recent([info.modified, info.created], self.min_age, self.now)
            {
                match entry.delete() {
                    Ok(()) => {
                        self.purged.files += 1;
                        self.purged.bytes += info.len;
                        deleted = true;
                    }
                    Err(error) => {
                        self.failed(&path, error);
                    }
                }
            }
        }
        deleted
    }

    fn failed(&mut self, path: &Path, error: io::Error) -> bool {
        (self.purged.errors).push(format!("{}: {error}", rules::display(path)));
        false
    }
}

/// Whether a file changed less than `min_age` ago, by the later of its modification and creation
/// times: extracted and copied files keep their old modification time, creation shows arrival.
fn is_recent(times: [Option<SystemTime>; 2], min_age: Duration, now: SystemTime) -> bool {
    if min_age.is_zero() {
        return false;
    }
    let changed = times.into_iter().max().flatten();
    changed.is_none_or(|time| !now.duration_since(time).is_ok_and(|age| age >= min_age))
}

fn times(meta: &Metadata) -> [Option<SystemTime>; 2] {
    #[cfg(windows)]
    let created = meta.created().ok();
    #[cfg(not(windows))]
    let created = None;
    [meta.modified().ok(), created]
}

/// Junctions, symbolic links, mount points and any other reparse point.
fn is_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    meta.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use std::fs::{File, FileTimes};

    use super::rules::{Folder, layout};
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("decruft-junk-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Fixture(fs::canonicalize(root).unwrap())
        }

        fn file(&self, path: &str, len: u64, age: Duration) -> PathBuf {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let file = File::create(&path).unwrap();
            file.set_len(len).unwrap();
            let time = SystemTime::now() - age;
            let times = FileTimes::new().set_modified(time);
            #[cfg(windows)]
            let times = std::os::windows::fs::FileTimesExt::set_created(times, time);
            file.set_times(times).unwrap();
            path
        }

        fn dir(&self, path: &str) -> PathBuf {
            let path = self.0.join(path);
            fs::create_dir_all(&path).unwrap();
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn link_dir(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // Junctions, unlike symbolic links, need no privilege or developer mode.
            let status = std::process::Command::new("cmd")
                .raw_arg(format!(
                    r#"/C mklink /J "{}" "{}" >NUL"#,
                    link.display(),
                    target.display()
                ))
                .status()
                .unwrap();
            assert!(status.success());
        }
    }

    fn summary(findings: &[Finding]) -> Vec<(&str, u64)> {
        findings
            .iter()
            .map(|f| (f.rule, f.reclaimable_bytes.unwrap()))
            .collect()
    }

    #[test]
    fn links_inside_a_location_are_neither_followed_nor_counted() {
        let fx = Fixture::new("links");
        let location = fx.dir("location");
        fx.file("location/own.bin", 10, Duration::ZERO);
        fx.file("outside/other.bin", 1000, Duration::ZERO);
        link_dir(&fx.0.join("outside"), &location.join("link"));
        #[cfg(unix)]
        std::os::unix::fs::symlink(fx.0.join("outside/other.bin"), location.join("file-link"))
            .unwrap();

        let tally = walk(&location, &[], Duration::ZERO, SystemTime::now());
        assert_eq!((tally.files, tally.bytes), (1, 10));
        assert!(tally.reparse_points >= 1);
    }

    #[test]
    fn locations_that_are_or_sit_below_a_link_are_not_resolved() {
        let fx = Fixture::new("link-roots");
        fx.file("outside/sub/other.bin", 1000, Duration::ZERO);
        link_dir(&fx.0.join("outside"), &fx.0.join("link"));
        assert!(real_path(&fx.0.join("outside/sub")).is_some());
        assert_eq!(real_path(&fx.0.join("link")), None);
        assert_eq!(real_path(&fx.0.join("link").join("sub")), None);
    }

    #[test]
    fn files_younger_than_the_minimum_age_are_skipped() {
        let fx = Fixture::new("age");
        fx.file("location/old.bin", 100, 48 * HOUR);
        fx.file("location/deep/new.bin", 50, Duration::ZERO);
        let location = fx.0.join("location");
        let now = SystemTime::now();
        let filtered = walk(&location, &[], 24 * HOUR, now);
        assert_eq!(
            (filtered.files, filtered.bytes, filtered.recent),
            (1, 100, 1)
        );
        let all = walk(&location, &[], Duration::ZERO, now);
        assert_eq!((all.files, all.bytes, all.recent), (2, 150, 0));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_folders_are_recorded_and_the_rest_is_counted() {
        use std::os::unix::fs::PermissionsExt;
        let fx = Fixture::new("unreadable");
        fx.file("location/ok.bin", 10, Duration::ZERO);
        let locked = fx.dir("location/locked");
        fx.file("location/locked/hidden.bin", 1000, Duration::ZERO);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let readable_anyway = fs::read_dir(&locked).is_ok();
        let tally = walk(
            &fx.0.join("location"),
            &[],
            Duration::ZERO,
            SystemTime::now(),
        );
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        if readable_anyway {
            return; // Running as root.
        }
        assert_eq!((tally.files, tally.bytes, tally.unreadable), (1, 10, 1));
    }

    #[test]
    fn audit_reports_each_existing_location_largest_first() {
        let fx = Fixture::new("audit");
        let local = "Users/test/AppData/Local";
        let file = |path: &str, len, age| fx.file(&format!("{local}/{path}"), len, age);
        file("Temp/old.bin", 100, 200 * HOUR);
        file("Temp/new.bin", 10, Duration::ZERO);
        file("uv/cache/wheels/a.whl", 1000, Duration::ZERO);
        file(
            "Google/Chrome/User Data/Default/Cache/Cache_Data/f",
            500,
            Duration::ZERO,
        );
        file(
            "Google/Chrome/User Data/Default/Cookies",
            9999,
            Duration::ZERO,
        );
        file(
            "Google/Chrome/User Data/Profile 1/Cache/f",
            50,
            Duration::ZERO,
        );
        file(
            "Microsoft/Windows/Explorer/thumbcache_256.db",
            300,
            Duration::ZERO,
        );
        file(
            "Microsoft/Windows/Explorer/ExplorerStartupLog.etl",
            5000,
            Duration::ZERO,
        );
        file(
            "Microsoft/Windows/Explorer/NotifyIcon/thumbcache_1.db",
            5000,
            Duration::ZERO,
        );
        fx.dir(&format!("{local}/pip/cache"));

        let findings = audit(
            rules::embedded().unwrap(),
            &layout(&fx.0),
            SystemTime::now(),
        );
        assert_eq!(
            summary(&findings),
            [
                ("junk.uv-cache", 1000),
                ("junk.chrome-cache", 500),
                ("junk.thumbnail-cache", 300),
                ("junk.user-temp", 100),
                ("junk.chrome-cache", 50),
            ]
        );
        let uv = &findings[0];
        assert_eq!(uv.severity, Severity::Info);
        assert_eq!(
            uv.subject_id,
            rules::key(&fx.0.join(local).join("uv/cache")).join("\\")
        );
        let temp = &findings[3];
        assert_eq!(temp.severity, Severity::Low);
        assert_eq!(temp.evidence["recent_files_skipped"], 1);
        assert!(
            temp.detail
                .contains("1 file(s) changed in the last 168 hours")
        );
    }

    #[test]
    fn nested_and_protected_locations_are_not_reported() {
        let fx = Fixture::new("nested");
        let mut folders = layout(&fx.0);
        let local = folders[&Folder::LocalAppData].clone();
        fx.file("Users/test/AppData/Local/uv/cache/a.whl", 1000, 200 * HOUR);

        folders.insert(Folder::Temp, local.join("uv"));
        let findings = audit(rules::embedded().unwrap(), &folders, SystemTime::now());
        assert_eq!(summary(&findings), [("junk.user-temp", 1000)]);

        folders.insert(Folder::Temp, local);
        let findings = audit(rules::embedded().unwrap(), &folders, SystemTime::now());
        assert_eq!(summary(&findings), [("junk.uv-cache", 1000)]);
    }

    #[cfg(windows)]
    #[test]
    fn short_names_cannot_bypass_protection() {
        use std::os::windows::process::CommandExt;
        let fx = Fixture::new("short-names");
        let long = fx.dir("Protected Long Name");
        fx.file("Protected Long Name/inner/old.bin", 10, 200 * HOUR);
        let output = std::process::Command::new("cmd")
            .raw_arg(format!(
                r#"/C for %I in ("{}") do @echo %~sI"#,
                rules::display(&long)
            ))
            .output()
            .unwrap();
        let short = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
        if short.file_name() == long.file_name() {
            return; // 8.3 names are disabled on this volume.
        }
        let mut folders = layout(&fx.0);
        folders.insert(Folder::Temp, short.join("inner"));
        let rules = rules::embedded().unwrap();
        assert_eq!(audit(rules, &folders, SystemTime::now()).len(), 1);
        folders.insert(Folder::Documents, long);
        assert_eq!(summary(&audit(rules, &folders, SystemTime::now())), []);
    }

    #[cfg(windows)]
    fn test_rule(extra: &str) -> Rule {
        let toml = format!(
            "[[rule]]\nid = 't'\ntitle = 't'\ndescription = 'd'\ncategory = 'user'\n\
             paths = ['{{temp}}']\n{extra}"
        );
        rules::load(&toml).unwrap().remove(0)
    }

    #[cfg(windows)]
    fn location<'a>(fx: &Fixture, rule: &'a Rule, path: &Path) -> Location<'a> {
        Location {
            rule,
            path: path.to_path_buf(),
            machine: false,
            folders: layout(&fx.0),
        }
    }

    #[cfg(windows)]
    #[test]
    fn purge_deletes_old_files_and_emptied_folders_but_keeps_the_rest_and_the_root() {
        let fx = Fixture::new("purge");
        let root = fx.dir("location");
        let old = |path: &str| fx.file(&format!("location/{path}"), 10, 48 * HOUR);
        let new = |path: &str| fx.file(&format!("location/{path}"), 10, Duration::ZERO);
        let gone = [old("a.bin"), old("sub/b.bin"), old("sub/deeper/c.bin")];
        let kept = [new("d.bin"), new("mixed/e.bin")];
        old("mixed/f.bin");
        fx.dir("location/already-empty");

        let rule = test_rule("min_age_hours = 24");
        let purged = purge(&location(&fx, &rule, &root), SystemTime::now()).unwrap();
        assert_eq!((purged.files, purged.bytes), (4, 40));
        assert!(purged.errors.is_empty(), "{:?}", purged.errors);
        assert!(gone.iter().all(|path| !path.exists()));
        assert!(kept.iter().all(|path| path.exists()));
        assert!(!root.join("sub").exists());
        assert!(root.join("already-empty").exists());
        assert!(root.exists());

        // The emptied root stays.
        let rule = test_rule("");
        purge(&location(&fx, &rule, &root), SystemTime::now()).unwrap();
        assert!(root.exists() && !root.join("mixed").exists());
    }

    #[cfg(windows)]
    #[test]
    fn purge_with_name_patterns_only_deletes_matching_files_directly_in_the_folder() {
        let fx = Fixture::new("purge-names");
        let root = fx.dir("location");
        let file = |path: &str, age| fx.file(&format!("location/{path}"), 10, age);
        let gone = file("thumbcache_32.db", 48 * HOUR);
        let kept = [
            file("thumbcache_64.db", Duration::ZERO),
            file("other.db", 48 * HOUR),
            file("sub/thumbcache_16.db", 48 * HOUR),
        ];
        let rule = test_rule("files = ['thumbcache_*.db']\nmin_age_hours = 24");
        let purged = purge(&location(&fx, &rule, &root), SystemTime::now()).unwrap();
        assert_eq!(purged.files, 1);
        assert!(!gone.exists());
        assert!(kept.iter().all(|path| path.exists()));
    }

    #[cfg(windows)]
    #[test]
    fn purge_neither_follows_nor_deletes_links_inside_the_location() {
        let fx = Fixture::new("purge-links");
        let root = fx.dir("location");
        fx.file("location/own.bin", 10, Duration::ZERO);
        let target = fx.file("outside/precious.bin", 1000, Duration::ZERO);
        let link = root.join("link");
        link_dir(&fx.0.join("outside"), &link);

        let rule = test_rule("");
        let purged = purge(&location(&fx, &rule, &root), SystemTime::now()).unwrap();
        assert_eq!((purged.files, purged.bytes), (1, 10));
        assert!(target.exists());
        assert!(fs::symlink_metadata(&link).is_ok_and(|meta| is_reparse(&meta)));
    }

    #[cfg(windows)]
    #[test]
    fn purge_refuses_a_location_reached_through_a_link_and_deletes_nothing() {
        let fx = Fixture::new("purge-link-root");
        let target = fx.file("outside/sub/precious.bin", 10, 48 * HOUR);
        link_dir(&fx.0.join("outside"), &fx.0.join("link"));
        let rule = test_rule("");
        for path in [fx.0.join("link"), fx.0.join("link").join("sub")] {
            assert!(purge(&location(&fx, &rule, &path), SystemTime::now()).is_err());
        }
        assert!(target.exists());
    }

    #[cfg(windows)]
    #[test]
    fn purge_refuses_protected_folders_even_when_asked_directly() {
        let fx = Fixture::new("purge-protected");
        let rule = test_rule("");
        for folder in [
            "Users/test/Documents",
            "Users/test/Documents/notes",
            "Users/test/AppData/Local",
            "Users",
            "Windows",
            "Program Files/App",
        ] {
            let file = fx.file(&format!("{folder}/old.bin"), 10, 48 * HOUR);
            let dir = fs::canonicalize(file.parent().unwrap()).unwrap();
            let error = purge(&location(&fx, &rule, &dir), SystemTime::now()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{folder}");
            assert!(file.exists(), "{folder}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_swapped_for_a_junction_mid_walk_is_neither_followed_nor_deleted() {
        let fx = Fixture::new("purge-swap-dir");
        let root = fx.dir("location");
        let sub = root.join("sub");
        fx.file("location/sub/old.bin", 10, Duration::ZERO);
        let precious = fx.file("outside/precious.bin", 10, Duration::ZERO);
        let moved = fx.0.join("moved");
        let rule = test_rule("");
        let mut swapped = false;
        let purged = purge_with(
            &location(&fx, &rule, &root),
            SystemTime::now(),
            &mut |path| {
                if path == sub {
                    fs::rename(&sub, &moved).unwrap();
                    link_dir(&fx.0.join("outside"), &sub);
                    swapped = true;
                }
            },
        )
        .unwrap();
        assert!(swapped);
        assert_eq!(purged.files, 0, "{:?}", purged.errors);
        assert!(precious.exists());
        assert!(moved.join("old.bin").exists());
        assert!(fs::symlink_metadata(&sub).is_ok_and(|meta| is_reparse(&meta)));
    }

    #[cfg(windows)]
    #[test]
    fn a_file_swapped_for_a_junction_mid_walk_is_refused() {
        let fx = Fixture::new("purge-swap-file");
        let root = fx.dir("location");
        let file = fx.file("location/old.bin", 10, Duration::ZERO);
        let precious = fx.file("outside/precious.bin", 10, Duration::ZERO);
        let rule = test_rule("");
        let purged = purge_with(
            &location(&fx, &rule, &root),
            SystemTime::now(),
            &mut |path| {
                if path == file {
                    fs::remove_file(&file).unwrap();
                    link_dir(&fx.0.join("outside"), &file);
                }
            },
        )
        .unwrap();
        assert_eq!(purged.files, 0);
        assert_eq!(purged.errors.len(), 1, "{:?}", purged.errors);
        assert!(precious.exists());
        assert!(fs::symlink_metadata(&file).is_ok_and(|meta| is_reparse(&meta)));
    }

    #[cfg(windows)]
    #[test]
    fn folders_being_walked_cannot_be_moved_away() {
        let fx = Fixture::new("purge-held");
        let root = fx.dir("location");
        let sub = root.join("sub");
        let inner = fx.file("location/sub/inner.bin", 10, Duration::ZERO);
        let rule = test_rule("");
        let mut renames = Vec::new();
        let purged = purge_with(
            &location(&fx, &rule, &root),
            SystemTime::now(),
            &mut |path| {
                if path == inner {
                    renames.push(fs::rename(&sub, fx.0.join("moved-sub")));
                    renames.push(fs::rename(&root, fx.0.join("moved-root")));
                }
            },
        )
        .unwrap();
        assert_eq!(renames.len(), 2);
        assert!(renames.iter().all(Result::is_err), "{renames:?}");
        assert_eq!(purged.files, 1);
        assert!(!sub.exists() && root.exists());
    }

    #[cfg(windows)]
    #[test]
    fn folders_nested_too_deep_are_reported_and_left_alone() {
        let fx = Fixture::new("purge-deep");
        let root = fx.dir("location");
        let deep = "d/".repeat(MAX_DEPTH + 2);
        let kept = fx.file(&format!("location/{deep}old.bin"), 10, Duration::ZERO);
        let gone = fx.file("location/d/old.bin", 10, Duration::ZERO);
        let rule = test_rule("");
        let purged = purge(&location(&fx, &rule, &root), SystemTime::now()).unwrap();
        assert!(!gone.exists() && kept.exists());
        assert_eq!(purged.errors.len(), 1, "{:?}", purged.errors);
        assert!(purged.errors[0].contains("folders deep"));
    }

    /// A user's `TEMP` may be `C:\Windows\Temp`; in either scope it is only ever the system's.
    #[test]
    fn a_user_temp_in_the_windows_folder_is_reported_only_as_system_temp() {
        let fx = Fixture::new("system-temp");
        fx.file("Windows/Temp/old.log", 10, 200 * HOUR);
        let temp = fx.0.join("Windows").join("Temp");
        let mut folders = layout(&fx.0);
        folders.insert(Folder::Temp, temp.clone());
        let rules = rules::embedded().unwrap();
        let user = audit(rules, &folders, SystemTime::now());
        let id = rules::key(&temp).join("\\");
        let (_, location) = find(rules, folders.clone(), &id, SystemTime::now()).unwrap();
        assert!(location.machine && location.rule.key == "junk.windows-temp");
        folders.retain(|folder, _| folder.is_machine_wide());
        let machine = audit(rules, &folders, SystemTime::now());
        for findings in [user, machine] {
            assert_eq!(summary(&findings), [("junk.windows-temp", 10)]);
            assert!(findings[0].remediation.as_ref().unwrap().requires_elevation);
        }
    }

    #[test]
    fn user_rules_resolving_inside_a_machine_wide_folder_are_not_reported() {
        let fx = Fixture::new("user-in-machine");
        fx.file("ProgramData/UserTemp/old.log", 10, 200 * HOUR);
        fx.file("Windows/Profiles/test/CrashDumps/a.dmp", 10, Duration::ZERO);
        let mut folders = layout(&fx.0);
        folders.insert(Folder::Temp, fx.0.join("ProgramData").join("UserTemp"));
        let profile = fx.0.join("Windows").join("Profiles").join("test");
        folders.insert(Folder::LocalAppData, profile);
        assert_eq!(
            summary(&audit(
                rules::embedded().unwrap(),
                &folders,
                SystemTime::now()
            )),
            []
        );
    }

    #[cfg(windows)]
    #[test]
    fn purge_reports_a_file_in_use_and_deletes_the_rest() {
        use std::os::windows::fs::OpenOptionsExt;
        let fx = Fixture::new("purge-locked");
        let root = fx.dir("location");
        let locked = fx.file("location/locked.bin", 10, Duration::ZERO);
        let free = fx.file("location/sub/free.bin", 10, Duration::ZERO);
        let handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();
        let rule = test_rule("");
        let purged = purge(&location(&fx, &rule, &root), SystemTime::now()).unwrap();
        drop(handle);
        assert_eq!(purged.files, 1);
        assert_eq!(purged.errors.len(), 1);
        assert!(
            purged.errors[0].contains("locked.bin"),
            "{:?}",
            purged.errors
        );
        assert!(locked.exists() && !free.exists());
    }

    #[test]
    fn junk_is_removable_permanently_and_machine_wide_locations_need_admin_rights() {
        let fx = Fixture::new("remediation");
        fx.file(
            "Users/test/AppData/Local/CrashDumps/a.dmp",
            10,
            Duration::ZERO,
        );
        fx.file("Windows/Temp/old.log", 10, 200 * HOUR);
        let findings = audit(
            rules::embedded().unwrap(),
            &layout(&fx.0),
            SystemTime::now(),
        );
        let remediation = |finding: &Finding| {
            let r = finding.remediation.clone().unwrap();
            (r.requires_elevation, r.available, r.reversible)
        };
        let of = |rule: &str| remediation(findings.iter().find(|f| f.rule == rule).unwrap());
        assert_eq!(of("junk.crash-dumps"), (false, true, false));
        assert_eq!(of("junk.windows-temp"), (true, true, false));

        // A user's folder not fully readable needs administrator rights, but the elevated helper
        // never removes from user folders.
        let folders = layout(&fx.0);
        let spot = (locations(rules::embedded().unwrap(), &folders).into_iter())
            .find(|spot| spot.rule.key == "junk.crash-dumps")
            .unwrap();
        let tally = Tally {
            files: 1,
            unreadable: 1,
            ..Tally::default()
        };
        assert_eq!(
            remediation(&finding(&spot, &folders, &tally)),
            (true, false, false)
        );
    }
}
