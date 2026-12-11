//! Removal of what the scanners report.
//!
//! A request names only a module and a subject id. Everything to remove is derived again from
//! the live system by the scanner's own logic, and every safety check is applied again when the
//! removal runs, so nothing the caller passes is trusted as a path, key or command.
//!
//! Removals come in two kinds that never mix: those the user's own process carries out
//! ([`apply`]), and those that need administrator rights, which only Decruft's elevated helper
//! carries out ([`Elevated`]). Each kind refuses the other's subjects and keeps its own history.
// Planning and removal need Windows; the types, history and pure logic are portable.
#![cfg_attr(not(windows), allow(dead_code))]

use std::io;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::certs::{self, Origin};
#[cfg(windows)]
use crate::junk;
use crate::junk::Location;
use crate::{Finding, Module, Remediation, Scope, drivers, human_bytes, leftovers};

#[cfg(windows)]
mod elevated;
mod history;
mod path_value;
#[cfg(windows)]
mod registry;

#[cfg(windows)]
pub use elevated::{Elevated, is_elevated};

/// What removing a subject would do right now. Producing it changes nothing.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub module: Module,
    pub subject: String,
    pub subject_id: String,
    pub summary: String,
    /// Concrete actions in order, one line each.
    pub steps: Vec<String>,
    pub reclaimable_bytes: Option<u64>,
    /// Applying needs administrator rights: `apply` refuses, and only the elevated helper can
    /// carry it out, when `available`.
    pub requires_elevation: bool,
    /// The finding's [`Remediation::available`].
    pub available: bool,
    pub reversible: bool,
}

/// Result of an applied removal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    /// Id of the history record.
    pub id: String,
    /// What was done, in the past tense.
    pub summary: String,
    pub freed_bytes: Option<u64>,
    pub reversible: bool,
    /// Items that could not be removed, and a note when the history record could not be
    /// updated; everything else was removed.
    pub errors: Vec<String>,
}

/// Why one subject of a batch was not removed.
#[derive(Debug)]
pub struct Failure {
    pub error: io::Error,
    /// The history record written before the removal began, when it got that far: the removal
    /// may have changed something.
    pub record: Option<String>,
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Failure {
            error,
            record: None,
        }
    }
}

/// One applied removal, as kept in the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Sorts by time; unique.
    pub id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub module: Module,
    pub subject: String,
    pub subject_id: String,
    /// What was done, in the past tense.
    pub summary: String,
    pub freed_bytes: Option<u64>,
    pub reversible: bool,
    pub undone: bool,
    /// What failed. A record whose removal never finished keeps the note written before it began.
    pub errors: Vec<String>,
}

/// A history file: the record and, for reversible removals, the data needed to undo it.
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    #[serde(flatten)]
    record: Record,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    undo: Option<Undo>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Hive {
    /// Records written before machine-wide removals existed carry no hive: they are all HKCU.
    #[default]
    CurrentUser,
    LocalMachine,
    /// The user's own classes, which `HKCU\SOFTWARE\Classes` is a registry link to.
    UserClasses,
}

impl Hive {
    /// How the root of the hive is shown, as regedit shows it.
    fn name(self) -> &'static str {
        match self {
            Hive::CurrentUser => "HKCU",
            Hive::LocalMachine => "HKLM",
            Hive::UserClasses => r"HKCU\SOFTWARE\Classes",
        }
    }

    /// Changing it needs administrator rights, so only the elevated helper does.
    fn machine(self) -> bool {
        self == Hive::LocalMachine
    }
}

/// What was saved before deleting, to put it back exactly. Registry paths are below `hive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Undo {
    Key {
        #[serde(default)]
        hive: Hive,
        path: String,
        key: KeyData,
    },
    Value {
        #[serde(default)]
        hive: Hive,
        path: String,
        value: ValueData,
    },
    /// A root of the local machine's physical store `origin`, serialized with its properties.
    Cert {
        origin: Origin,
        sha256: String,
        element: Vec<u8>,
    },
    /// One entry of the `PATH` value of `hive`'s environment and its 0-based position. Undo puts
    /// back only this entry, never an old copy of the whole value.
    PathEntry {
        hive: Hive,
        entry: String,
        index: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct KeyData {
    name: String,
    values: Vec<ValueData>,
    subkeys: Vec<KeyData>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ValueData {
    /// Empty for the key's default value.
    name: String,
    /// The `REG_*` type number.
    kind: u32,
    data: Vec<u8>,
}

/// What a removal deletes, derived from the live system.
enum Removal<'a> {
    Junk(Location<'a>),
    Key {
        hive: Hive,
        path: String,
    },
    Value {
        hive: Hive,
        key: String,
        name: String,
    },
    /// A root in the local machine's physical store `origin`, by the SHA-256 of its encoding.
    Cert {
        origin: Origin,
        sha256: String,
    },
    /// A driver package by its published name.
    Driver(String),
    /// One entry, by its exact text, of the `PATH` value of `hive`'s environment.
    PathEntry {
        hive: Hive,
        entry: String,
    },
}

impl Removal<'_> {
    /// Needs administrator rights, so only the elevated helper carries it out.
    fn elevated(&self) -> bool {
        match self {
            Removal::Junk(location) => location.machine,
            Removal::Key { hive, .. }
            | Removal::Value { hive, .. }
            | Removal::PathEntry { hive, .. } => hive.machine(),
            Removal::Cert { .. } | Removal::Driver(_) => true,
        }
    }
}

/// The registry roots and certificate stores removals act on, and how running programs learn
/// that the environment changed: the real ones, or fixtures in tests.
#[cfg(windows)]
struct Roots<'a> {
    user: &'a windows_registry::Key,
    machine: &'a windows_registry::Key,
    user_classes: &'a dyn Fn() -> io::Result<windows_registry::Key>,
    cert_store: &'a dyn Fn(Origin) -> io::Result<certs::windows::Store>,
    environment_changed: &'a dyn Fn(),
}

#[cfg(windows)]
impl Roots<'static> {
    fn system() -> Self {
        Roots {
            user: windows_registry::CURRENT_USER,
            machine: windows_registry::LOCAL_MACHINE,
            user_classes: &registry::user_classes,
            cert_store: &certs::windows::Store::machine,
            environment_changed: &registry::environment_changed,
        }
    }
}

#[cfg(windows)]
impl Roots<'_> {
    fn registry(&self, hive: Hive) -> io::Result<registry::Root<'_>> {
        Ok(match hive {
            Hive::CurrentUser => registry::Root::Borrowed(self.user),
            Hive::LocalMachine => registry::Root::Borrowed(self.machine),
            Hive::UserClasses => registry::Root::Owned((self.user_classes)()?),
        })
    }
}

const INCOMPLETE: &str = "The removal did not finish; some items may not have been removed.";
const MAX_ERRORS: usize = 20;
const MAX_ERROR_LEN: usize = 1000;
const UNINSTALL_KEYS: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];
const RUN_KEYS: [&str; 4] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
];
/// The 32-bit view of HKLM\SOFTWARE as a 64-bit process sees it; HKCU has no such view.
const WOW64: &str = r"SOFTWARE\WOW6432Node\";
/// The machine's classes; the user's are a hive of their own, [`Hive::UserClasses`].
const MACHINE_CLASSES: &str = r"SOFTWARE\Classes\";
const PATH_VALUE: &str = "Path";

/// The dry run: scans `module` again and describes what removing `subject_id` would do now.
/// Fails when the subject is no longer reported or is not something Decruft removes.
#[cfg(windows)]
pub fn plan(module: Module, subject_id: &str) -> io::Result<Plan> {
    let findings = scan_for(module, Scope::User)?;
    prepare(&findings, module, subject_id, Scope::User, &Roots::system()).map(|(plan, _)| plan)
}

/// [`plan`] for each of `subject_ids`, all resolved against one fresh scan; the plans are in the
/// order of the ids. Fails only when the module cannot be scanned.
#[cfg(windows)]
pub fn plan_many(module: Module, subject_ids: &[String]) -> io::Result<Vec<io::Result<Plan>>> {
    let findings = scan_for(module, Scope::User)?;
    let roots = Roots::system();
    Ok((subject_ids.iter())
        .map(|id| prepare(&findings, module, id, Scope::User, &roots).map(|(plan, _)| plan))
        .collect())
}

/// Plans again, then removes the subject unless that needs administrator rights. The history
/// record, with the undo data of a reversible removal, is on disk before anything is deleted.
/// Per-item failures are listed in the outcome; an error means nothing was removed or the
/// removal could not start.
#[cfg(windows)]
pub fn apply(module: Module, subject_id: &str) -> io::Result<Outcome> {
    apply_in(
        &history_dir()?,
        Scope::User,
        &Roots::system(),
        module,
        subject_id,
    )
}

/// [`apply`] for each of `subject_ids`, one after the other, all resolved against one fresh
/// scan. Each removal is recorded on its own, so each can be undone on its own; one that fails
/// does not stop the others, and nothing that was not named is removed. Results are in the order
/// of the ids. Fails, removing nothing, when an id is repeated or the module cannot be scanned.
#[cfg(windows)]
pub fn apply_many(
    module: Module,
    subject_ids: &[String],
) -> io::Result<Vec<Result<Outcome, Failure>>> {
    apply_each(
        &history_dir()?,
        Scope::User,
        &Roots::system(),
        module,
        subject_ids,
        || scan_for(module, Scope::User),
    )
}

/// The first id that appears more than once.
pub fn repeated(ids: &[String]) -> Option<&str> {
    let mut seen = std::collections::HashSet::new();
    ids.iter().find(|id| !seen.insert(*id)).map(String::as_str)
}

/// Whether `id` has the form of a history record id; any other id is refused unread.
pub fn is_history_id(id: &str) -> bool {
    history::is_id(id)
}

/// Applied removals, newest first.
pub fn history() -> io::Result<Vec<Record>> {
    history::list(&history_dir()?)
}

/// Restores what the removal `id` deleted, exactly as it was, and marks the record undone.
/// Refuses when the record is not reversible, was already undone, or when something already
/// exists where the data would go.
///
/// SECURITY: history records live in a folder the user can write, so their contents are
/// untrusted. Restoring from them is acceptable only because this runs as that same user and
/// writes only to that user's own hive, which the user could change directly anyway. Records
/// naming anything else are refused; machine-wide data is restored only by [`Elevated::undo`],
/// from a folder only administrators can write.
#[cfg(windows)]
pub fn undo(id: &str) -> io::Result<()> {
    undo_in(&history_dir()?, Scope::User, &Roots::system(), id)
}

fn history_dir() -> io::Result<PathBuf> {
    crate::user_state_dir().map(|dir| dir.join("history"))
}

#[cfg(windows)]
fn apply_in(
    dir: &Path,
    scope: Scope,
    roots: &Roots,
    module: Module,
    subject_id: &str,
) -> io::Result<Outcome> {
    let findings = scan_for(module, scope)?;
    apply_one(dir, scope, roots, &findings, module, subject_id).map_err(|failure| failure.error)
}

/// Removes each subject in turn, resolved against the findings of one `scan`.
#[cfg(windows)]
fn apply_each(
    dir: &Path,
    scope: Scope,
    roots: &Roots,
    module: Module,
    subject_ids: &[String],
    scan: impl FnOnce() -> io::Result<Vec<Finding>>,
) -> io::Result<Vec<Result<Outcome, Failure>>> {
    if let Some(id) = repeated(subject_ids) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{id}` is named more than once; nothing was changed"),
        ));
    }
    let findings = scan()?;
    Ok((subject_ids.iter())
        .map(|id| apply_one(dir, scope, roots, &findings, module, id))
        .collect())
}

#[cfg(windows)]
fn apply_one(
    dir: &Path,
    scope: Scope,
    roots: &Roots,
    findings: &[Finding],
    module: Module,
    subject_id: &str,
) -> Result<Outcome, Failure> {
    let (plan, removal) = prepare(findings, module, subject_id, scope, roots)?;
    let removal = removal.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "removing `{subject_id}` needs administrator rights, which Decruft cannot use \
                 yet for this kind of item; nothing was changed"
            ),
        )
    })?;
    execute(dir, &plan, removal, scope, roots)
}

#[cfg(windows)]
fn undo_in(dir: &Path, scope: Scope, roots: &Roots, id: &str) -> io::Result<()> {
    let entry = history::load(dir, id)?;
    if entry
        .undo
        .as_ref()
        .is_some_and(|undo| !restorable(undo, scope))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("record {id} names something Decruft never removes here; not restoring it"),
        ));
    }
    restore(dir, entry, roots)
}

/// Whether `scope` may put back what `undo` saved: only what that side removes.
fn restorable(undo: &Undo, scope: Scope) -> bool {
    let side = |hive: &Hive| hive.machine() == (scope == Scope::Machine);
    match undo {
        Undo::Key { hive, path, .. } => {
            side(hive) && (is_uninstall_entry(*hive, path) || is_handler_key(*hive, path))
        }
        Undo::Value { hive, path, value } => side(hive) && is_run_value(*hive, path, &value.name),
        Undo::Cert { origin, sha256, .. } => {
            scope == Scope::Machine
                && certs::REMOVABLE_ORIGINS.contains(origin)
                && is_sha256(sha256)
        }
        Undo::PathEntry { hive, entry, .. } => {
            side(hive) && environment(*hive).is_some() && path_value::is_entry(entry)
        }
    }
}

/// A fresh scan of `module` to resolve subject ids against. With [`Scope::Machine`] it reads only
/// machine-wide sources. Junk is not scanned: each junk subject is located on its own.
#[cfg(windows)]
fn scan_for(module: Module, scope: Scope) -> io::Result<Vec<Finding>> {
    if module == Module::Junk {
        return Ok(Vec::new());
    }
    crate::scan_in(module, scope)
}

/// Plans `subject_id` from the `findings` of a fresh scan of `module`, reading what a registry
/// removal would delete from `roots`.
#[cfg(windows)]
fn prepare(
    findings: &[Finding],
    module: Module,
    subject_id: &str,
    scope: Scope,
    roots: &Roots,
) -> io::Result<(Plan, Option<Removal<'static>>)> {
    let (finding, location) = if module == Module::Junk {
        let Some((finding, location)) = junk::locate(subject_id, scope)? else {
            return Err(no_longer_applies(module, subject_id));
        };
        (select(&[finding], module, subject_id)?, Some(location))
    } else {
        (select(findings, module, subject_id)?, None)
    };
    if module == Module::Leftovers {
        still_missing(&finding)?;
    }
    let removal = classify(&finding, location);
    let requires_elevation = (finding.remediation.as_ref()).is_some_and(|r| r.requires_elevation);
    if removal.is_none() && !requires_elevation {
        return Err(io::Error::other(format!(
            "`{subject_id}` has no removal Decruft can carry out; nothing was changed"
        )));
    }
    let mut steps = match &removal {
        Some(Removal::Key { hive, path }) => key_steps(
            *hive,
            path,
            &registry::read_key(&*roots.registry(*hive)?, path)?,
        ),
        Some(Removal::Value { hive, key, name }) => value_steps(
            *hive,
            key,
            &registry::read_value(&*roots.registry(*hive)?, key, name)?,
        ),
        Some(Removal::PathEntry { hive, entry }) => {
            path_steps(*hive, entry, &read_path(roots, *hive)?)?
        }
        _ => steps(&finding),
    };
    if let (Some(clsid), Some(_)) = (finding.evidence["clsid"].as_str(), &removal) {
        steps.push(format!(
            "Leave the class {clsid} itself registered: only this handler's key goes."
        ));
    }
    Ok((new_plan(&finding, steps), removal))
}

/// Refuses a leftover once something it reported missing exists again or its drive is gone, so
/// that a batch, which scans once, never acts on what has changed since.
#[cfg(windows)]
fn still_missing(finding: &Finding) -> io::Result<()> {
    let system = leftovers::windows::System;
    let changed = (finding.evidence["missing"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .find(|path| {
            !matches!(
                leftovers::command::check(path, &system),
                leftovers::Target::Missing(_)
            )
        });
    match changed {
        Some(path) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "`{}` no longer applies: {path} exists again or its drive is not connected; \
                 nothing was changed",
                finding.subject_id
            ),
        )),
        None => Ok(()),
    }
}

/// Records whether Decruft can carry out the finding's removal: exactly when [`classify`] finds
/// one, as it does again when the subject is planned. `location` is where a junk finding was
/// measured.
pub(crate) fn set_available(finding: &mut Finding, location: Option<Location>) {
    let available = classify(finding, location).is_some();
    if let Some(remediation) = &mut finding.remediation {
        remediation.available = available;
    }
}

/// What removing the finding's subject deletes, for the kinds of subject Decruft removes, and
/// only on the side its remediation names: with administrator rights or without.
fn classify<'a>(finding: &Finding, location: Option<Location<'a>>) -> Option<Removal<'a>> {
    let elevated = finding.remediation.as_ref()?.requires_elevation;
    let id = finding.subject_id.as_str();
    let removal = match finding.rule {
        rule if rule.starts_with("junk.") => Removal::Junk(location?),
        "leftover.app.steam-gone" | "leftover.app.gone" | "leftover.app.msi-unregistered" => {
            let (hive, path) = registry_path(id)?;
            is_uninstall_entry(hive, path).then(|| Removal::Key {
                hive,
                path: path.into(),
            })?
        }
        "leftover.startup.target-missing" => {
            let (hive, path) = registry_path(id)?;
            RUN_KEYS.iter().find_map(|key| {
                let name = path.strip_prefix(key)?.strip_prefix('\\')?;
                is_run_value(hive, key, name).then(|| Removal::Value {
                    hive,
                    key: (*key).into(),
                    name: name.into(),
                })
            })?
        }
        "driver.package.superseded" => {
            drivers::is_published_name(id).then(|| Removal::Driver(id.into()))?
        }
        rule if rule.starts_with("cert.") => cert_removal(finding)?,
        "leftover.path.folder-missing" => path_removal(finding)?,
        "leftover.shell-extension.dll-missing" => {
            let (hive, path) = match id.strip_prefix(Hive::UserClasses.name()) {
                Some(rest) => (Hive::UserClasses, rest.strip_prefix('\\')?),
                None => registry_path(id)?,
            };
            is_handler_key(hive, path).then(|| Removal::Key {
                hive,
                path: path.into(),
            })?
        }
        _ => return None,
    };
    (removal.elevated() == elevated).then_some(removal)
}

/// One entry of a `PATH` value, as the live scan reports it: the entry's exact text, which must
/// expand to the folder the subject id names.
fn path_removal(finding: &Finding) -> Option<Removal<'static>> {
    let (hive, path) = registry_path(&finding.subject_id)?;
    let folder = (path.strip_prefix(environment(hive)?)?)
        .strip_prefix('\\')?
        .strip_prefix(PATH_VALUE)?
        .strip_prefix('\\')?;
    let entry = finding.evidence["raw"].as_str()?;
    let expanded = finding.evidence["expanded"].as_str()?;
    (folder == expanded.to_lowercase() && path_value::is_entry(entry)).then(|| Removal::PathEntry {
        hive,
        entry: entry.into(),
    })
}

/// The key of `hive` whose `Path` value is the `PATH` of that environment, as the scanner names
/// it.
fn environment(hive: Hive) -> Option<&'static str> {
    match hive {
        Hive::CurrentUser => Some("Environment"),
        Hive::LocalMachine => Some(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
        Hive::UserClasses => None,
    }
}

/// One shell extension handler key, `<class>\shellex\<kind>\<name>` below the classes of
/// `hive`, of a class and kind the scanner looks at.
fn is_handler_key(hive: Hive, path: &str) -> bool {
    let handler = match hive {
        Hive::UserClasses => Some(path),
        Hive::LocalMachine => path.strip_prefix(MACHINE_CLASSES),
        Hive::CurrentUser => None,
    };
    handler.is_some_and(|path| {
        leftovers::SHELL_CLASSES.iter().any(|class| {
            let Some(rest) = path
                .strip_prefix(class)
                .and_then(|r| r.strip_prefix(r"\shellex\"))
            else {
                return false;
            };
            leftovers::SHELL_HANDLERS.iter().any(|kind| {
                (rest.strip_prefix(kind).and_then(|r| r.strip_prefix('\\')))
                    .is_some_and(|name| !name.is_empty() && !name.contains(['\\', '\0']))
            })
        })
    })
}

fn registry_path(id: &str) -> Option<(Hive, &str)> {
    [Hive::CurrentUser, Hive::LocalMachine]
        .into_iter()
        .find_map(|hive| Some((hive, id.strip_prefix(hive.name())?.strip_prefix('\\')?)))
}

/// A root of a machine store Decruft removes from, as the live scan reports it.
fn cert_removal(finding: &Finding) -> Option<Removal<'static>> {
    let evidence = &finding.evidence;
    let origin: Origin = serde_json::from_value(evidence["origin"].clone()).ok()?;
    let sha256 = evidence["sha256"].as_str()?;
    (evidence["location"] == "local_machine"
        && certs::REMOVABLE_ORIGINS.contains(&origin)
        && is_sha256(sha256))
    .then(|| Removal::Cert {
        origin,
        sha256: sha256.into(),
    })
}

fn is_sha256(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// One installed-app entry: exactly one subkey of an `Uninstall` key of `hive`.
fn is_uninstall_entry(hive: Hive, path: &str) -> bool {
    path.rsplit_once('\\').is_some_and(|(parent, name)| {
        UNINSTALL_KEYS.contains(&parent)
            && in_hive(hive, parent)
            && !name.is_empty()
            && !name.contains('\0')
    })
}

/// A named value of a `Run` or `RunOnce` key of `hive`. The scanner shows the unnamed value as
/// `(Default)`, which a real value may also be named, so neither is touched.
fn is_run_value(hive: Hive, key: &str, name: &str) -> bool {
    RUN_KEYS.contains(&key)
        && in_hive(hive, key)
        && !name.is_empty()
        && name != "(Default)"
        && !name.contains('\0')
}

fn in_hive(hive: Hive, key: &str) -> bool {
    match hive {
        Hive::LocalMachine => true,
        Hive::CurrentUser => !key.starts_with(WOW64),
        Hive::UserClasses => false,
    }
}

/// The finding about `subject_id` that can be removed.
fn select(findings: &[Finding], module: Module, subject_id: &str) -> io::Result<Finding> {
    let mut about = findings
        .iter()
        .filter(|finding| !subject_id.is_empty() && finding.subject_id == subject_id)
        .peekable();
    if about.peek().is_none() {
        return Err(no_longer_applies(module, subject_id));
    }
    about
        .find(|finding| finding.remediation.is_some())
        .cloned()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("`{subject_id}` is reported, but Decruft does not offer to remove it"),
            )
        })
}

fn no_longer_applies(module: Module, subject_id: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "`{subject_id}` no longer applies: a fresh {} scan does not report it",
            module.id()
        ),
    )
}

fn new_plan(finding: &Finding, steps: Vec<String>) -> Plan {
    let remediation = finding
        .remediation
        .clone()
        .unwrap_or_else(|| Remediation::elevated("", false));
    Plan {
        module: finding.module,
        subject: finding.subject.clone(),
        subject_id: finding.subject_id.clone(),
        summary: remediation.summary,
        steps,
        reclaimable_bytes: finding.reclaimable_bytes,
        requires_elevation: remediation.requires_elevation,
        available: remediation.available,
        reversible: remediation.reversible,
    }
}

/// Steps for removals other than registry ones, from the finding alone.
fn steps(finding: &Finding) -> Vec<String> {
    let evidence = &finding.evidence;
    let text = |field: &str| evidence[field].as_str().unwrap_or_default().to_owned();
    let id = &finding.subject_id;
    let mut steps = match finding.rule {
        rule if rule.starts_with("junk.") => junk_steps(evidence),
        "leftover.app.steam-gone" | "leftover.app.gone" | "leftover.app.msi-unregistered" => {
            vec![format!(
                "Delete the registry key {id} and everything in it."
            )]
        }
        "leftover.startup.target-missing" if id.starts_with("HK") => vec![format!(
            "Delete the value `{}` from the registry key {}.",
            text("name"),
            text("location")
        )],
        "leftover.startup.target-missing" => vec![format!("Delete the shortcut {id}.")],
        "leftover.task.target-missing" => vec![format!("Delete the scheduled task {id}.")],
        "leftover.path.folder-missing" => vec![format!(
            "Remove the entry `{}` from {}, keeping every other entry as it is.",
            text("raw"),
            text("location")
        )],
        "leftover.shell-extension.dll-missing" => vec![format!(
            "Delete the registry key {id} and everything in it; the class {} stays registered.",
            text("clsid")
        )],
        "leftover.service.binary-missing" => vec![format!(
            "Delete the {} {id} and its registry key {}.",
            text("type"),
            text("key")
        )],
        "driver.package.superseded" => vec![
            format!(
                "Delete the driver package {id} ({}) from the driver store, as \
                 `pnputil /delete-driver {id}` does; Windows refuses if a device uses it.",
                finding.subject
            ),
            format!("Its folder {} goes with it.", text("store_folder")),
            "This cannot be undone.".into(),
        ],
        rule if rule.starts_with("cert.") => vec![
            format!(
                "Save the certificate {} (SHA-256 {}) with its properties to the history so it \
                 can be undone. A private key it refers to is not touched.",
                finding.subject,
                text("sha256")
            ),
            format!(
                "Delete it from the local machine's trusted root store ({} store).",
                text("origin")
            ),
        ],
        _ => Vec::new(),
    };
    if let Some(r) = finding
        .remediation
        .as_ref()
        .filter(|r| r.requires_elevation)
    {
        steps.push(if r.available {
            "This needs administrator rights: Decruft asks for them (a UAC prompt) and its \
             elevated helper carries it out."
                .into()
        } else {
            "This needs administrator rights, which Decruft cannot use yet for this kind of \
             item."
                .into()
        });
    }
    steps
}

fn junk_steps(evidence: &Value) -> Vec<String> {
    let number = |field: &str| evidence[field].as_u64().unwrap_or_default();
    let path = evidence["path"].as_str().unwrap_or_default();
    let mut which = String::new();
    let names: Vec<&str> = (evidence["file_names"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .collect();
    if !names.is_empty() {
        which += &format!(", only files directly in it named {}", names.join(" or "));
    }
    if number("min_age_hours") > 0 {
        which += &format!(
            ", skipping files created or changed in the last {} hours",
            number("min_age_hours")
        );
    }
    vec![
        format!(
            "Permanently delete {} file(s) ({}) in {path}{which}.",
            number("files"),
            human_bytes(number("bytes"))
        ),
        "Leave links (junctions, symbolic links) inside it alone and do not follow them.".into(),
        "Remove the subfolders this leaves empty; keep the folder itself.".into(),
        "Deleted files are not kept anywhere: this cannot be undone.".into(),
    ]
}

/// Lists at most this many values of a key in a plan.
#[cfg(windows)]
const MAX_LISTED: usize = 20;

#[cfg(windows)]
fn key_steps(hive: Hive, path: &str, key: &KeyData) -> Vec<String> {
    let hive = hive.name();
    let mut steps = vec![
        format!(r"Save {hive}\{path} and everything in it to the history so it can be undone."),
        format!(
            r"Delete the registry key {hive}\{path} with its {} value(s) and {} subkey(s):",
            key.values.len(),
            key.subkeys.len()
        ),
    ];
    steps.extend(
        key.values
            .iter()
            .take(MAX_LISTED)
            .map(|v| format!("  {}", show(v))),
    );
    if key.values.len() > MAX_LISTED {
        steps.push(format!("  … and {} more", key.values.len() - MAX_LISTED));
    }
    steps.extend(key.subkeys.iter().map(|k| format!(r"  subkey {}\", k.name)));
    steps
}

#[cfg(windows)]
fn value_steps(hive: Hive, key: &str, value: &ValueData) -> Vec<String> {
    vec![
        "Save the value to the history so it can be undone.".into(),
        format!(
            r"Delete the value {} from {}\{key}.",
            show(value),
            hive.name()
        ),
    ]
}

/// [`environment`] as it is opened. `CurrentControlSet` is a registry link, which is never followed,
/// so the control set it links to is found as Windows records it, in `SYSTEM\Select`.
#[cfg(windows)]
fn environment_key(roots: &Roots, hive: Hive) -> io::Result<String> {
    let key = environment(hive).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let Some(rest) = key.strip_prefix(r"SYSTEM\CurrentControlSet\") else {
        return Ok(key.into());
    };
    let current = roots.machine.open(r"SYSTEM\Select")?.get_u32("Current")?;
    Ok(format!(r"SYSTEM\ControlSet{current:03}\{rest}"))
}

#[cfg(windows)]
fn path_steps(hive: Hive, entry: &str, value: &ValueData) -> io::Result<Vec<String>> {
    let kind = string_type(value)?;
    let (_, index) = path_value::remove(&value.data, entry)?;
    let which = if hive.machine() { "system" } else { "user" };
    Ok(vec![
        "Save the entry and its position to the history so it can be undone. Undoing puts it \
         back at that position, unless PATH holds it again by then."
            .into(),
        format!(
            "Remove entry {} `{entry}` from the {which} PATH, {}\\{}\\{PATH_VALUE}, in one write \
             that keeps every other entry, their order and the value's type ({kind}) as they are.",
            index + 1,
            hive.name(),
            environment(hive).unwrap_or_default(),
        ),
        "Read the value back, and write the previous one back if it is not what was written."
            .into(),
        "Tell running programs that the environment changed. Programs already running keep the \
         PATH they started with."
            .into(),
    ])
}

/// The `PATH` value of `hive`'s environment.
#[cfg(windows)]
fn read_path(roots: &Roots, hive: Hive) -> io::Result<ValueData> {
    let key = environment_key(roots, hive)?;
    registry::read_value(&*roots.registry(hive)?, &key, PATH_VALUE)
}

/// The name of the value's type, which must be a string a `PATH` can be.
#[cfg(windows)]
fn string_type(value: &ValueData) -> io::Result<&'static str> {
    match value.kind {
        1 => Ok("REG_SZ"),
        2 => Ok("REG_EXPAND_SZ"),
        kind => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("PATH is a value of type {kind}, not a string; nothing was changed"),
        )),
    }
}

/// `name = data` with strings decoded and anything else shown by type and size.
#[cfg(windows)]
fn show(value: &ValueData) -> String {
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    let name = if value.name.is_empty() {
        "(Default)"
    } else {
        &value.name
    };
    let data = match (value.kind, value.data.as_slice()) {
        (REG_SZ | REG_EXPAND_SZ, bytes) => {
            let wide: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            format!(
                "{:?}",
                String::from_utf16_lossy(&wide).trim_end_matches('\0')
            )
        }
        (REG_DWORD, &[a, b, c, d]) => u32::from_le_bytes([a, b, c, d]).to_string(),
        (kind, bytes) => format!("(type {kind}, {} bytes)", bytes.len()),
    };
    format!("`{name}` = {data}")
}

/// What a removal did, for the history; `files` once a purge has counted them.
fn done(removal: &Removal, files: Option<u64>) -> String {
    match removal {
        Removal::Junk(_) => match files {
            Some(files) => format!("Permanently deleted {files} file(s) from this folder."),
            None => "Permanently deleted files from this folder.".into(),
        },
        Removal::Key { hive, path } => format!(
            r"Deleted the registry key {}\{path} and everything in it.",
            hive.name()
        ),
        Removal::Value { hive, key, name } => {
            format!(r"Deleted the value `{name}` from {}\{key}.", hive.name())
        }
        Removal::Cert { .. } => {
            "Deleted the certificate from the local machine's trusted root store.".into()
        }
        Removal::Driver(name) => {
            format!("Deleted the driver package {name} from the driver store.")
        }
        Removal::PathEntry { hive, entry } => format!(
            r"Removed the entry `{entry}` from the PATH in {}\{}.",
            hive.name(),
            environment(*hive).unwrap_or_default()
        ),
    }
}

/// Carries out `removal` on behalf of `scope`, recording it first. Refuses, writing nothing,
/// unless both the plan and the removal belong to `scope`.
#[cfg(windows)]
fn execute(
    dir: &Path,
    plan: &Plan,
    removal: Removal,
    scope: Scope,
    roots: &Roots,
) -> Result<Outcome, Failure> {
    let machine = scope == Scope::Machine;
    if plan.requires_elevation != machine || removal.elevated() != machine {
        let why = if machine {
            "does not need administrator rights, so the elevated helper does not carry it out"
        } else {
            "needs administrator rights"
        };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("removing `{}` {why}; nothing was changed", plan.subject_id),
        )
        .into());
    }
    // Held from the backup to the deletion, so exactly the certificate saved is deleted.
    let mut found = None;
    // The `PATH` value as read and as it is to be written, so the write fails if it changed.
    let mut edit = None;
    let undo = match &removal {
        Removal::Junk(_) | Removal::Driver(_) => None,
        Removal::Key { hive, path } => Some(Undo::Key {
            hive: *hive,
            path: path.clone(),
            key: registry::read_key(&*roots.registry(*hive)?, path)?,
        }),
        Removal::Value { hive, key, name } => Some(Undo::Value {
            hive: *hive,
            path: key.clone(),
            value: registry::read_value(&*roots.registry(*hive)?, key, name)?,
        }),
        Removal::PathEntry { hive, entry } => {
            let value = read_path(roots, *hive)?;
            string_type(&value)?;
            let (data, index) = path_value::remove(&value.data, entry)?;
            edit = Some((value, data));
            Some(Undo::PathEntry {
                hive: *hive,
                entry: entry.clone(),
                index,
            })
        }
        Removal::Cert { origin, sha256 } => {
            let store = (roots.cert_store)(*origin)?;
            let cert = certs::windows::find(&store, sha256)?;
            let element = cert.serialize()?;
            found = Some((cert, store));
            Some(Undo::Cert {
                origin: *origin,
                sha256: sha256.clone(),
                element,
            })
        }
    };
    let time = OffsetDateTime::now_utc();
    let mut entry = Entry {
        record: Record {
            id: history::new_id(time),
            time,
            module: plan.module,
            subject: plan.subject.clone(),
            subject_id: plan.subject_id.clone(),
            summary: done(&removal, None),
            freed_bytes: None,
            reversible: undo.is_some(),
            undone: false,
            errors: vec![INCOMPLETE.into()],
        },
        undo,
    };
    // The record, with its backup, must be on disk before anything is deleted.
    history::create(dir, &entry)?;
    let result = match &removal {
        Removal::Junk(location) => {
            junk::purge(location, std::time::SystemTime::now()).map(|purged| {
                let summary = done(&removal, Some(purged.files));
                (summary, Some(purged.bytes), purged.errors)
            })
        }
        Removal::Key { hive, path } => (roots.registry(*hive))
            .and_then(|root| registry::delete_key(&root, path))
            .map(|()| (entry.record.summary.clone(), None, Vec::new())),
        Removal::Value { hive, key, name } => (roots.registry(*hive))
            .and_then(|root| registry::delete_value(&root, key, name))
            .map(|()| (entry.record.summary.clone(), None, Vec::new())),
        Removal::PathEntry { hive, .. } => {
            let (value, data) = edit.take().expect("read while backing up");
            write_path(roots, *hive, &value, data)
                .map(|()| (entry.record.summary.clone(), None, Vec::new()))
        }
        Removal::Cert { .. } => {
            let (cert, _store) = found.take().expect("found while backing up");
            cert.delete()
                .map(|()| (entry.record.summary.clone(), None, Vec::new()))
        }
        Removal::Driver(name) => drivers::windows::delete_package(name).map(|()| {
            (
                entry.record.summary.clone(),
                plan.reclaimable_bytes,
                Vec::new(),
            )
        }),
    };
    let (summary, freed_bytes, errors) = match result {
        Ok(done) => done,
        Err(error) => {
            entry.record.errors = vec![error.to_string()];
            // Best effort: the record already on disk says the removal did not finish.
            let _ = history::replace(dir, &entry);
            return Err(Failure {
                error,
                record: Some(entry.record.id),
            });
        }
    };
    entry.record.summary = summary;
    entry.record.freed_bytes = freed_bytes;
    entry.record.errors = cap(errors);
    // The removal happened, so its outcome is reported even if the record cannot say so; the
    // record already on disk keeps the undo data.
    if let Err(error) = history::replace(dir, &entry) {
        entry.record.errors.push(format!(
            "The history record could not be updated ({error}); it still says this removal did \
             not finish."
        ));
    }
    let record = entry.record;
    Ok(Outcome {
        id: record.id,
        summary: record.summary,
        freed_bytes: record.freed_bytes,
        reversible: record.reversible,
        errors: record.errors,
    })
}

/// At most [`MAX_ERRORS`] lines of at most [`MAX_ERROR_LEN`] bytes, with control characters
/// escaped: lines quote file names, which must not be able to forge lines of output.
fn cap(errors: Vec<String>) -> Vec<String> {
    let mut errors: Vec<String> = (errors.into_iter())
        .map(|error| {
            let mut error: String = (error.chars())
                .map(|c| {
                    if c.is_control() {
                        c.escape_debug().to_string()
                    } else {
                        c.to_string()
                    }
                })
                .collect();
            if error.len() > MAX_ERROR_LEN {
                error.truncate(error.floor_char_boundary(MAX_ERROR_LEN));
                error.push('…');
            }
            error
        })
        .collect();
    if errors.len() > MAX_ERRORS {
        let more = errors.len() - MAX_ERRORS;
        errors.truncate(MAX_ERRORS);
        errors.push(format!("… and {more} more"));
    }
    errors
}

/// Writes `data` over the `PATH` value read as `value`, then tells running programs.
#[cfg(windows)]
fn write_path(roots: &Roots, hive: Hive, value: &ValueData, data: Vec<u8>) -> io::Result<()> {
    let key = environment_key(roots, hive)?;
    registry::replace_value(&*roots.registry(hive)?, &key, value, data)?;
    (roots.environment_changed)();
    Ok(())
}

#[cfg(windows)]
fn restore(dir: &Path, mut entry: Entry, roots: &Roots) -> io::Result<()> {
    let id = &entry.record.id;
    if entry.record.undone {
        return Err(io::Error::other(format!("{id} has already been undone")));
    }
    match &entry.undo {
        Some(Undo::Key { hive, path, key }) if entry.record.reversible => {
            registry::restore_key(&*roots.registry(*hive)?, path, key)?
        }
        Some(Undo::Value { hive, path, value }) if entry.record.reversible => {
            registry::restore_value(&*roots.registry(*hive)?, path, value)?
        }
        Some(Undo::PathEntry {
            hive,
            entry: saved,
            index,
        }) if entry.record.reversible => {
            let value = read_path(roots, *hive)?;
            string_type(&value)?;
            let data = path_value::insert(&value.data, saved, *index)?;
            write_path(roots, *hive, &value, data)?
        }
        Some(Undo::Cert {
            origin,
            sha256,
            element,
        }) if entry.record.reversible => {
            certs::windows::restore(&(roots.cert_store)(*origin)?, element, sha256)?
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{id} cannot be undone: what it removed was not kept"),
            ));
        }
    }
    entry.record.undone = true;
    history::replace(dir, &entry).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("restored, but the history record could not be marked undone: {error}"),
        )
    })
}

#[cfg(test)]
mod tests;
