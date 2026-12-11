//! Application-data folders left behind by software that is no longer on the machine.
//!
//! A folder is reported only when every signal agrees: nothing on the machine points into it,
//! no software and no folder on a local drive has a name or vendor like it, it holds no program,
//! no game engine log in it names an install that is still there, nothing in it has changed for a
//! year, and something shows its software was removed: a log or registration naming a program or
//! folder that is gone. Without that last trace, software that runs without being installed, from
//! a share or a removable drive, cannot be told from software that is gone.
// Only the collection needs Windows; the decisions are portable so they are tested anywhere.
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::Serialize;
use serde_json::json;

use super::command::{self, Host, Target, strip_prefix_ci};
use super::{Launch, finding, launch_target};
use crate::{Finding, Severity};
use names::{Index, Phrases};
pub use tree::Tree;
#[cfg(windows)]
use tree::measure;

mod names;
mod tree;
#[cfg(windows)]
pub(crate) mod windows;

/// A folder unchanged for this long is no longer used: a year covers software used once a year,
/// such as tax software or a seasonal game, and anything updated at least yearly.
pub const UNUSED_FOR: Duration = Duration::from_secs(365 * 24 * 3600);

/// A folder whose top-level folders each hold the data of one program or vendor.
#[derive(Debug, Clone)]
pub struct Root {
    pub path: String,
    /// How users know it, such as `%APPDATA%`.
    pub label: &'static str,
}

/// A top-level folder of a [`Root`].
#[derive(Debug, Clone, Default)]
pub struct Folder {
    /// Index of its root.
    pub root: usize,
    pub name: String,
    /// A junction, symbolic link or other reparse point.
    pub reparse: bool,
    /// Names of the folders in it: the products of a vendor's folder.
    pub children: Vec<String>,
}

/// Something on the machine that stands for software or points to a program or folder.
#[derive(Debug, Clone)]
pub struct Reference {
    pub source: Source,
    /// Names of the software, such as a display name, publisher or shortcut name.
    pub names: Vec<String>,
    /// What it runs or points to; `None` when it stands for installed software by itself.
    pub target: Option<Launch>,
}

impl Reference {
    pub fn named(source: Source, names: Vec<String>) -> Self {
        Reference {
            source,
            names,
            target: None,
        }
    }

    pub fn to(source: Source, names: Vec<String>, target: Launch) -> Self {
        Reference {
            source,
            names,
            target: Some(target),
        }
    }
}

/// Where the scanner looks for the software a folder belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    UninstallEntries,
    PackagedApps,
    Services,
    ScheduledTasks,
    StartupEntries,
    Shortcuts,
    AppPaths,
    Path,
    FirewallRules,
    ShellExtensions,
    /// Programs Windows recorded as run. Only their names count: running a program from a
    /// folder does not make the folder its data, and running an installer installs nothing.
    ProgramsRun,
    /// A game engine's log in the folder, naming where the game ran from.
    GameLog,
    /// Folders on the local fixed drives, where software that runs without being installed is.
    LocalFolders,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Source::UninstallEntries => "installed app",
            Source::PackagedApps => "packaged app",
            Source::Services => "service",
            Source::ScheduledTasks => "scheduled task",
            Source::StartupEntries => "startup entry",
            Source::Shortcuts => "shortcut",
            Source::AppPaths => "App Paths entry",
            Source::Path => "PATH entry",
            Source::FirewallRules => "firewall rule",
            Source::ShellExtensions => "shell extension",
            Source::ProgramsRun => "program run",
            Source::GameLog => "game folder named by its log",
            Source::LocalFolders => "folder on a local drive",
        }
    }
}

/// The reference that decided, as shown to the user.
#[derive(Debug, Clone, PartialEq)]
pub struct Witness {
    pub source: Source,
    pub what: String,
}

impl std::fmt::Display for Witness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.source.label(), self.what)
    }
}

/// Why a folder is or is not reported.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Windows', Microsoft's or shared by many programs.
    Shared,
    Link,
    /// Its name does not identify any software.
    Unnamed,
    /// Something on the machine points into it.
    Referenced(Witness),
    /// Software or a folder on a local drive has a name or vendor like it.
    Named(Witness),
    Recent(SystemTime),
    /// The walk hit a bound or an unreadable folder, so its age is not known.
    Unmeasured,
    Empty,
    /// It holds a program, so it is an installed program rather than the data of a removed one.
    Program(String),
    /// A game engine log in it names a game folder that exists or cannot be checked.
    Installed(String),
    /// Nothing shows that its software was removed rather than kept somewhere unseen.
    Untraced,
    Orphaned {
        tree: Tree,
        /// References to programs or folders of that name that no longer exist.
        traces: Vec<Witness>,
    },
}

/// Folders that are Windows', Microsoft's or shared by many programs, by lowercase name.
const SHARED: [&str; 38] = [
    "apps",
    "assembly",
    "boost_interprocess",
    "cef",
    "comms",
    "connecteddevicesplatform",
    "crashdumps",
    "d3dscache",
    "diagnostics",
    "downloaded installations",
    "ebwebview",
    "elevateddiagnostics",
    "gamedvr",
    "history",
    "identitynexusintegration",
    "inetcache",
    "isolatedstorage",
    "npm-cache",
    "nuget",
    "onedrive",
    "package cache",
    "packagemanagement",
    "packages",
    "peerdistrepub",
    "pip",
    "placeholdertilelogofolder",
    "publishers",
    "servicehub",
    "softwaredistribution",
    "squirreltemp",
    "ssh",
    "temp",
    "toastnotificationmanagercompat",
    "usoprivate",
    "usoshared",
    "uv",
    "virtualstore",
    "windows",
];

/// Decides each folder, measuring with `measure` only those no reference accounts for.
pub fn assess<'a>(
    roots: &[Root],
    folders: &'a [Folder],
    references: &[Reference],
    host: &dyn Host,
    measure: &dyn Fn(&Path, SystemTime) -> Tree,
    now: SystemTime,
) -> Vec<(&'a Folder, Verdict)> {
    let owners = Owners::new(references, roots, host);
    let cutoff = now - UNUSED_FOR;
    (folders.iter())
        .map(|folder| {
            let path = path(roots, folder);
            (
                folder,
                owners.verdict(folder, &path, roots, host, measure, cutoff),
            )
        })
        .collect()
}

/// One finding per folder that belongs to software no longer on the machine.
pub fn audit(
    roots: &[Root],
    folders: &[Folder],
    references: &[Reference],
    host: &dyn Host,
    measure: &dyn Fn(&Path, SystemTime) -> Tree,
    now: SystemTime,
) -> Vec<Finding> {
    let checked = checked(references);
    assess(roots, folders, references, host, measure, now)
        .into_iter()
        .filter_map(|(folder, verdict)| match verdict {
            Verdict::Orphaned { tree, traces } => {
                Some(orphaned(roots, folder, &tree, &traces, &checked))
            }
            _ => None,
        })
        .collect()
}

fn path(roots: &[Root], folder: &Folder) -> String {
    format!(r"{}\{}", roots[folder.root].path, folder.name)
}

/// What the references say: names of software that is on the machine, of folders on local
/// drives and of software that is gone, and the paths registrations point to.
struct Owners {
    live: Index<Witness>,
    /// Matched by all words: a drive holds too many folders for any shared word to count.
    folders: Phrases<Witness>,
    /// Matched by all words, as evidence of removal must be specific.
    gone: Phrases<Witness>,
    /// Lowercase text of each registration that points somewhere, with whether its target exists
    /// or cannot be checked.
    pointers: Vec<(String, Witness, bool)>,
}

impl Owners {
    fn new(references: &[Reference], roots: &[Root], host: &dyn Host) -> Self {
        let windows = host.var("SystemRoot").map(|root| format!(r"{root}\"));
        let prefixes = prefixes(roots, host);
        let mut owners = Owners {
            live: Index::new(),
            folders: Phrases::new(),
            gone: Phrases::new(),
            pointers: Vec::new(),
        };
        for reference in references {
            if reference.source == Source::LocalFolders {
                for path in &reference.names {
                    let witness = Witness {
                        source: Source::LocalFolders,
                        what: path.clone(),
                    };
                    owners.folders.add(command::file_name(path), witness);
                }
                continue;
            }
            let (live, path, text) = match &reference.target {
                None => (true, None, None),
                Some(launch) => {
                    let (live, path) = match launch_target(launch, host) {
                        Target::Missing(path) => (false, Some(path)),
                        Target::Present(path) | Target::DriveAbsent(path) => (true, Some(path)),
                        // A share is never probed, so an offline server cannot stall the scan.
                        Target::Unknown => (true, unc(launch)),
                    };
                    (live, path, Some(launch_text(launch, host)))
                }
            };
            let in_windows = (path.as_deref())
                .zip(windows.as_deref())
                .is_some_and(|(path, windows)| strip_prefix_ci(path, windows).is_some());
            if in_windows
                || (reference.source == Source::ProgramsRun
                    && !path
                        .as_deref()
                        .is_some_and(|p| tree::is_program(command::file_name(p))))
            {
                continue;
            }
            let witness = Witness {
                source: reference.source,
                what: (path.clone())
                    .or_else(|| reference.names.first().cloned())
                    .unwrap_or_default(),
            };
            let path_names = path.as_deref().map(|p| path_names(p, &prefixes));
            for name in
                (reference.names.iter().map(String::as_str)).chain(path_names.into_iter().flatten())
            {
                match live {
                    true => owners.live.add(name, &witness),
                    false => owners.gone.add(name, witness.clone()),
                }
            }
            if let Some(text) = text
                && reference.source != Source::ProgramsRun
            {
                owners.pointers.push((text, witness, live));
            }
        }
        owners
    }

    fn verdict(
        &self,
        folder: &Folder,
        path: &str,
        roots: &[Root],
        host: &dyn Host,
        measure: &dyn Fn(&Path, SystemTime) -> Tree,
        cutoff: SystemTime,
    ) -> Verdict {
        if is_shared(folder, path, roots) {
            return Verdict::Shared;
        }
        if folder.reparse {
            return Verdict::Link;
        }
        if names::words(&folder.name).is_empty() {
            return Verdict::Unnamed;
        }
        let lowercase = &path.to_lowercase();
        let pointing = |live: bool| {
            (self.pointers.iter())
                .filter(move |(text, _, alive)| *alive == live && mentions(text, lowercase))
                .map(|(_, witness, _)| witness)
        };
        if let Some(witness) = pointing(true).next() {
            return Verdict::Referenced(witness.clone());
        }
        let names = || std::iter::once(&folder.name).chain(&folder.children);
        // Only the folder's own name is matched by prefix: the folders in it are often named for
        // what they hold, such as `profiles`, which would match too much.
        let named = (self.live.find(&folder.name, true))
            .or_else(|| (folder.children.iter()).find_map(|child| self.live.find(child, false)))
            .or_else(|| names().find_map(|name| self.folders.having(name)));
        if let Some(witness) = named {
            return Verdict::Named(witness.clone());
        }
        let tree = measure(Path::new(path), cutoff);
        match tree.newest {
            Some(newest) if newest >= cutoff => return Verdict::Recent(newest),
            _ if !tree.complete => return Verdict::Unmeasured,
            _ if tree.files == 0 => return Verdict::Empty,
            _ => {}
        }
        if let Some(program) = tree.programs.first() {
            return Verdict::Program(program.clone());
        }
        let mut traces: Vec<Witness> = Vec::new();
        for install in &tree.installs {
            match command::path(install, host) {
                Target::Missing(gone) => traces.push(Witness {
                    source: Source::GameLog,
                    what: gone,
                }),
                _ => return Verdict::Installed(install.clone()),
            }
        }
        let gone = (names().filter_map(|name| self.gone.same(name))).chain(pointing(false));
        for witness in gone {
            if !traces.contains(witness) {
                traces.push(witness.clone());
            }
        }
        match traces.is_empty() {
            true => Verdict::Untraced,
            false => Verdict::Orphaned { tree, traces },
        }
    }
}

fn is_shared(folder: &Folder, path: &str, roots: &[Root]) -> bool {
    let name = folder.name.to_lowercase();
    // A root inside another, such as `%LOCALAPPDATA%\Programs`, is never one folder's data.
    let holds_root = (roots.iter()).any(|root| {
        strip_prefix_ci(&root.path, path)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
    });
    holds_root
        || name.starts_with('.')
        || name.starts_with("microsoft")
        || name.starts_with("regid.")
        || SHARED.contains(&name.as_str())
}

/// Folders whose names say nothing about the software below them: the roots, the user's
/// profile and the program and Windows folders.
fn prefixes(roots: &[Root], host: &dyn Host) -> Vec<String> {
    let vars = [
        "USERPROFILE",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
    ];
    (roots.iter().map(|root| root.path.clone()))
        .chain(vars.iter().filter_map(|name| host.var(name)))
        .map(|prefix| format!(r"{}\", prefix.trim_end_matches('\\')))
        .collect()
}

/// The folder and file names of `path` below the longest of `prefixes` it starts with.
fn path_names<'a>(path: &'a str, prefixes: &[String]) -> Vec<&'a str> {
    let rest = (prefixes.iter())
        .filter_map(|prefix| strip_prefix_ci(path, prefix))
        .min_by_key(|rest| rest.len())
        .unwrap_or(path);
    (rest.split('\\'))
        .filter(|part| !part.is_empty() && !part.ends_with(':'))
        .collect()
}

/// A share path, which is never probed.
fn unc(launch: &Launch) -> Option<String> {
    let program = match launch {
        Launch::Program { path, .. } => path.trim().trim_matches('"'),
        Launch::CommandLine(line) => line.trim().trim_start_matches('"'),
    };
    let program = program.split('"').next().unwrap_or_default();
    program.starts_with(r"\\").then(|| program.to_string())
}

/// The whole entry, variables expanded, lowercase and with `\` separators.
fn launch_text(launch: &Launch, host: &dyn Host) -> String {
    let raw = match launch {
        Launch::CommandLine(line) => line.clone(),
        Launch::Program { path, args } => format!("{path} {args}"),
    };
    command::expand(&raw, host)
        .unwrap_or(raw)
        .replace('/', r"\")
        .to_lowercase()
}

/// Whether `text` names the folder `path` (both lowercase) or something in it.
fn mentions(text: &str, path: &str) -> bool {
    text.match_indices(path).any(|(at, _)| {
        let next = text[at + path.len()..].chars().next();
        next.is_none_or(|c| matches!(c, '\\' | '"' | '\'' | ';' | ',' | ' '))
    })
}

fn checked(references: &[Reference]) -> BTreeMap<Source, usize> {
    let mut checked = BTreeMap::new();
    for reference in references {
        *checked.entry(reference.source).or_insert(0) += 1;
    }
    checked
}

fn date(time: Option<SystemTime>) -> String {
    time.map_or_else(String::new, |time| {
        time::OffsetDateTime::from(time).date().to_string()
    })
}

fn orphaned(
    roots: &[Root],
    folder: &Folder,
    tree: &Tree,
    traces: &[Witness],
    checked: &BTreeMap<Source, usize>,
) -> Finding {
    let path = path(roots, folder);
    let newest = date(tree.newest);
    let trace = match traces.first() {
        Some(trace) => format!("{} ({})", trace.what, trace.source.label()),
        None => String::new(),
    };
    let detail = format!(
        "No installed app, packaged app, service, scheduled task, startup entry, shortcut, firewall \
         rule, program Windows recorded as run or folder on a local drive has this folder's name or \
         points into it, it holds no program, and nothing in it has changed since {newest}. \
         {trace} no longer exists, so its software was most likely uninstalled or deleted. It may \
         still hold saved games, licences or settings: look inside before you delete it yourself. \
         Decruft does not remove it.",
    );
    Finding {
        reclaimable_bytes: Some(tree.bytes),
        ..finding(
            "leftover.app-data.orphaned",
            Severity::Info,
            "Application data of software that is no longer installed",
            &path,
            &path.to_lowercase(),
            detail,
            json!({
                "source": "app_data",
                "path": path,
                "location": roots[folder.root].label,
                "bytes": tree.bytes,
                "files": tree.files,
                "newest_change": newest,
                "oldest_change": date(tree.oldest),
                "not_found_in": checked.iter().map(|(source, entries)| json!({
                    "source": source,
                    "entries": entries,
                })).collect::<Vec<_>>(),
                "traces": traces.iter().map(|trace| json!({
                    "source": trace.source,
                    "gone": trace.what,
                })).collect::<Vec<_>>(),
            }),
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::command::tests::FakeHost;
    use super::*;

    const DAY: Duration = Duration::from_secs(24 * 3600);
    const ROAMING: &str = r"C:\Users\me\AppData\Roaming";
    /// A deleted program whose name is the test folder's.
    const GONE: &str = r"C:\Program Files\Contoso\Contoso.exe";
    const PORTABLE: &str = r"D:\Portable\Contoso\contoso.exe";

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + 20_000 * DAY
    }

    fn roots() -> Vec<Root> {
        [
            (ROAMING, "%APPDATA%"),
            (r"C:\Users\me\AppData\Local", "%LOCALAPPDATA%"),
            (
                r"C:\Users\me\AppData\Local\Programs",
                r"%LOCALAPPDATA%\Programs",
            ),
        ]
        .map(|(path, label)| Root {
            path: path.into(),
            label,
        })
        .into()
    }

    fn folder(name: &str, children: &[&str]) -> Folder {
        Folder {
            name: name.into(),
            children: children.iter().map(|child| child.to_string()).collect(),
            ..Folder::default()
        }
    }

    /// Unchanged for two years.
    fn stale() -> Tree {
        Tree {
            files: 3,
            bytes: 300,
            newest: Some(now() - 730 * DAY),
            oldest: Some(now() - 1000 * DAY),
            complete: true,
            ..Tree::default()
        }
    }

    fn program(path: &str) -> Launch {
        Launch::Program {
            path: path.into(),
            args: String::new(),
        }
    }

    fn ran(path: &str) -> Reference {
        Reference::to(Source::ProgramsRun, Vec::new(), program(path))
    }

    fn host() -> FakeHost {
        FakeHost::new(&[
            PORTABLE,
            r"D:\Portable\Contoso\shell.dll",
            r"D:\Games\Kept\Game_Data\x",
        ])
    }

    fn verdict_on(
        host: &FakeHost,
        folder: Folder,
        references: &[Reference],
        tree: Tree,
    ) -> Verdict {
        let measure = |_: &Path, _| tree.clone();
        let folders = [folder];
        let verdicts = assess(&roots(), &folders, references, host, &measure, now());
        verdicts.into_iter().next().unwrap().1
    }

    fn verdict_with(folder: Folder, references: &[Reference], tree: Tree) -> Verdict {
        verdict_on(&host(), folder, references, tree)
    }

    fn verdict(folder: Folder, references: &[Reference]) -> Verdict {
        verdict_with(folder, references, stale())
    }

    /// One finding of every rule, for the removability table: Tailspin's folder after it was
    /// uninstalled, with .NET still installed.
    pub(crate) fn findings_of_every_rule() -> Vec<Finding> {
        let references = [
            Reference::named(
                Source::UninstallEntries,
                vec![".NET Runtime".into(), "Microsoft Corporation".into()],
            ),
            ran(r"C:\Program Files (x86)\Tailspin\Tailspin Launcher.exe"),
        ];
        let measure = |_: &Path, _| stale();
        audit(
            &roots(),
            &[folder("Tailspin", &[])],
            &references,
            &host(),
            &measure,
            now(),
        )
    }

    #[test]
    fn a_stale_folder_of_a_deleted_program_is_reported() {
        let findings = findings_of_every_rule();
        let [finding] = &findings[..] else {
            panic!("{findings:?}")
        };
        let path = format!(r"{ROAMING}\Tailspin");
        assert_eq!(finding.rule, "leftover.app-data.orphaned");
        assert_eq!(finding.severity, Severity::Info);
        assert_eq!(finding.subject_id, path.to_lowercase());
        assert_eq!(finding.reclaimable_bytes, Some(300));
        assert_eq!(finding.remediation, None);
        let evidence = &finding.evidence;
        assert_eq!(evidence["path"], path);
        assert_eq!(evidence["files"], 3);
        assert_eq!(evidence["traces"][0]["source"], "programs_run");
        assert_eq!(evidence["not_found_in"][0]["source"], "uninstall_entries");
        assert!(evidence.get("missing").is_none(), "read by remediation");
    }

    #[test]
    fn every_kind_of_owner_keeps_the_folder() {
        assert!(matches!(
            verdict(folder("Contoso", &[]), &[ran(GONE)]),
            Verdict::Orphaned { .. }
        ));
        let owners = [
            Reference::named(
                Source::UninstallEntries,
                vec!["Writer 2024".into(), "Contoso Ltd.".into()],
            ),
            Reference::named(Source::PackagedApps, vec!["ContosoLtd.Writer".into()]),
            Reference::to(
                Source::Services,
                vec!["Writer Updates".into()],
                Launch::CommandLine(format!(r#""{PORTABLE}" --service"#)),
            ),
            Reference::named(Source::ScheduledTasks, vec!["Contoso".into()]),
            Reference::to(
                Source::StartupEntries,
                vec!["Writer".into()],
                program(PORTABLE),
            ),
            Reference::to(Source::Shortcuts, vec!["Contoso".into()], program(PORTABLE)),
            Reference::named(Source::AppPaths, vec!["contoso".into()]),
            Reference::to(Source::Path, Vec::new(), program(r"D:\Portable\Contoso")),
            Reference::to(
                Source::FirewallRules,
                vec!["Writer".into()],
                program(PORTABLE),
            ),
            Reference::to(
                Source::ShellExtensions,
                Vec::new(),
                program(r"D:\Portable\Contoso\shell.dll"),
            ),
            ran(PORTABLE),
            Reference::named(
                Source::LocalFolders,
                vec![r"D:\Downloads\contoso-writer-2.1".into()],
            ),
        ];
        for owner in owners {
            let source = owner.source;
            match verdict(folder("Contoso", &[]), &[ran(GONE), owner]) {
                Verdict::Named(witness) if witness.source == source => {}
                other => panic!("{source:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_registration_into_the_folder_keeps_it_unless_its_target_is_gone() {
        let pointer =
            |path: &str| Reference::to(Source::StartupEntries, vec!["Sync".into()], program(path));
        let kept = pointer(&format!(r"{ROAMING}\Contoso\bin\contoso.exe"));
        let host = FakeHost::new(&[&format!(r"{ROAMING}\Contoso\bin\contoso.exe")]);
        assert!(matches!(
            verdict_on(&host, folder("Contoso", &[]), &[kept], stale()),
            Verdict::Referenced(_)
        ));

        let gone = pointer(&format!(r"{ROAMING}\Contoso\bin\contoso.exe"));
        match verdict(folder("Contoso", &[]), &[gone]) {
            Verdict::Orphaned { traces, .. } => {
                assert_eq!(traces[0].source, Source::StartupEntries)
            }
            other => panic!("{other:?}"),
        }
        let folder = r"c:\users\me\appdata\roaming\contoso";
        assert!(mentions(
            r#""c:\users\me\appdata\roaming\contoso\a.exe" -x"#,
            folder
        ));
        assert!(mentions(r"c:\users\me\appdata\roaming\contoso", folder));
        assert!(!mentions(
            r"c:\users\me\appdata\roaming\contoso2\a.exe",
            folder
        ));
    }

    #[test]
    fn vendor_folders_and_partial_names_count_as_owned() {
        let owner = |name: &str| Reference::named(Source::UninstallEntries, vec![name.into()]);
        let cases = [
            (
                folder("Contoso", &["Writer", "Painter"]),
                owner("Painter 2024"),
            ),
            (folder("Contoso Writer", &[]), owner("Contoso Paint")),
            (folder("CONTOSOWRITERTEMP", &[]), owner("ContosoWriter")),
            (folder("contoso-writer", &[]), owner("Contoso Writer")),
        ];
        for (folder, owner) in cases {
            let name = folder.name.clone();
            assert!(
                matches!(verdict(folder, &[ran(GONE), owner]), Verdict::Named(_)),
                "{name}"
            );
        }
    }

    #[test]
    fn removal_is_shown_only_by_a_specific_trace() {
        assert_eq!(verdict(folder("Contoso", &[]), &[]), Verdict::Untraced);
        let unrelated = ran(r"C:\Program Files\Contoso Mail\Mail.exe");
        assert_eq!(
            verdict(folder("Contoso", &[]), &[unrelated]),
            Verdict::Untraced
        );
        let product = ran(r"C:\Games\Old\SkyPet.exe");
        assert!(matches!(
            verdict(folder("Wingtip", &["SkyPet"]), &[product]),
            Verdict::Orphaned { .. }
        ));
        let installer = ran(r"C:\Users\me\Downloads\Contoso\Setup.exe");
        assert_eq!(
            verdict(folder("Contoso", &[]), &[installer]),
            Verdict::Untraced
        );
    }

    #[test]
    fn a_game_log_decides_by_whether_its_game_folder_is_there() {
        let game = |install: &str| Tree {
            installs: vec![install.into()],
            ..stale()
        };
        let studio = || folder("Proseware", &["Game"]);
        assert_eq!(
            verdict_with(studio(), &[], game(r"D:\Games\Kept\Game_Data")),
            Verdict::Installed(r"D:\Games\Kept\Game_Data".into())
        );
        assert!(matches!(
            verdict_with(studio(), &[], game(r"E:\Games\Game_Data")),
            Verdict::Installed(_)
        ));
        match verdict_with(studio(), &[], game(r"D:\Games\Gone\Game_Data")) {
            Verdict::Orphaned { traces, .. } => assert_eq!(traces[0].source, Source::GameLog),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_folders_unchanged_for_a_year_are_candidates() {
        let changed = |at: SystemTime| Tree {
            newest: Some(at),
            ..stale()
        };
        let cutoff = now() - UNUSED_FOR;
        assert_eq!(
            verdict_with(folder("Contoso", &[]), &[ran(GONE)], changed(cutoff)),
            Verdict::Recent(cutoff)
        );
        let before = cutoff - Duration::from_secs(1);
        assert!(matches!(
            verdict_with(folder("Contoso", &[]), &[ran(GONE)], changed(before)),
            Verdict::Orphaned { .. }
        ));
        let unmeasured = Tree {
            complete: false,
            ..stale()
        };
        assert_eq!(
            verdict_with(folder("Contoso", &[]), &[ran(GONE)], unmeasured),
            Verdict::Unmeasured
        );
    }

    #[test]
    fn shared_linked_unnamed_empty_and_program_folders_are_never_candidates() {
        let trace = [ran(GONE)];
        for name in [
            "Microsoft",
            "MicrosoftEdge",
            "Packages",
            ".contoso",
            "NuGet",
        ] {
            assert_eq!(
                verdict(folder(name, &[]), &trace),
                Verdict::Shared,
                "{name}"
            );
        }
        let programs = Folder {
            root: 1,
            ..folder("Programs", &[])
        };
        assert_eq!(verdict(programs, &trace), Verdict::Shared);
        for name in ["User Data", "b1", "Games", "da7596"] {
            assert_eq!(
                verdict(folder(name, &[]), &trace),
                Verdict::Unnamed,
                "{name}"
            );
        }
        let link = Folder {
            reparse: true,
            ..folder("Contoso", &[])
        };
        assert_eq!(verdict(link, &trace), Verdict::Link);
        let empty = Tree {
            files: 0,
            bytes: 0,
            newest: None,
            oldest: None,
            ..stale()
        };
        assert_eq!(
            verdict_with(folder("Contoso", &[]), &trace, empty),
            Verdict::Empty
        );
        let program = Tree {
            programs: vec![r"bin\contoso.exe".into()],
            ..stale()
        };
        assert_eq!(
            verdict_with(folder("Contoso", &[]), &trace, program),
            Verdict::Program(r"bin\contoso.exe".into())
        );
    }
}
