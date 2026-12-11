//! Reads the application-data folders and everything on the machine that can name their owner.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows::Win32::UI::Shell::{
    FOLDERID_CommonStartMenu, FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads,
    FOLDERID_LocalAppData, FOLDERID_LocalAppDataLow, FOLDERID_PublicDesktop,
    FOLDERID_RoamingAppData, FOLDERID_StartMenu, FOLDERID_UserPinned, FOLDERID_UserProgramFiles,
};
use windows::core::HSTRING;
use windows_registry::CURRENT_USER;

use super::{Folder, Reference, Root, Source, audit, measure};
use crate::Finding;
use crate::junk::windows::known_folder;
use crate::leftovers::command::Host;
use crate::leftovers::firewall::windows_group;
use crate::leftovers::windows::{Com, System, VIEWS, shortcut};
use crate::leftovers::{Inventory, Launch, search_path};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
/// Product folders read per folder; enough for any vendor's folder.
const MAX_CHILDREN: usize = 64;
/// How deep shortcut folders are searched.
const SHORTCUT_DEPTH: usize = 4;
/// How deep fixed drives are searched for folders: deep enough for `C:\Program Files\Vendor\App`
/// and `D:\Games\Collection\Game`.
const DRIVE_DEPTH: usize = 3;
/// How deep the user's downloads, desktop and documents are searched.
const USER_FOLDER_DEPTH: usize = 2;
/// Bounds the folder search. Past it, portable software could go unseen, so nothing is reported.
const MAX_LOCAL_FOLDERS: usize = 100_000;
const DRIVE_FIXED: u32 = 3;

/// Application-data folders of software no longer on the machine. Reads the current user's
/// folders, registry and shortcuts, so it is only for a user-scope scan.
pub(crate) fn scan(inventory: &Inventory) -> io::Result<Vec<Finding>> {
    let _com = Com::init()?;
    let roots = roots();
    let folders = folders(&roots);
    let Some(local) = local_folders(&roots) else {
        return Ok(Vec::new());
    };
    let mut references = references(inventory);
    references.extend(local);
    Ok(audit(
        &roots,
        &folders,
        &references,
        &System,
        &measure,
        SystemTime::now(),
    ))
}

fn roots() -> Vec<Root> {
    let known = |id, label| {
        Some(Root {
            path: known_folder(id)?.display().to_string(),
            label,
        })
    };
    [
        known(&FOLDERID_RoamingAppData, "%APPDATA%"),
        known(&FOLDERID_LocalAppData, "%LOCALAPPDATA%"),
        known(&FOLDERID_UserProgramFiles, r"%LOCALAPPDATA%\Programs"),
        known(&FOLDERID_LocalAppDataLow, r"%USERPROFILE%\AppData\LocalLow"),
        crate::machine::variable("ProgramData").map(|path| Root {
            path: path.into(),
            label: "%ProgramData%",
        }),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn folders(roots: &[Root]) -> Vec<Folder> {
    let mut folders = Vec::new();
    for (root, base) in roots.iter().enumerate() {
        for (name, reparse) in subfolders(Path::new(&base.path), usize::MAX) {
            let children = match reparse {
                true => Vec::new(),
                false => subfolders(&Path::new(&base.path).join(&name), MAX_CHILDREN)
                    .into_iter()
                    .filter(|(_, reparse)| !reparse)
                    .map(|(name, _)| name)
                    .collect(),
            };
            folders.push(Folder {
                root,
                name,
                reparse,
                children,
            });
        }
    }
    folders
}

/// The folders directly in `dir`, each with whether it is a reparse point; links are not followed.
fn subfolders(dir: &Path, max: usize) -> Vec<(String, bool)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    (entries.flatten())
        .filter_map(|entry| {
            let attributes = entry.metadata().ok()?.file_attributes();
            (attributes & FILE_ATTRIBUTE_DIRECTORY != 0).then(|| {
                let name = entry.file_name().to_string_lossy().into_owned();
                (name, attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            })
        })
        .take(max)
        .collect()
}

fn references(inventory: &Inventory) -> Vec<Reference> {
    let mut references = uninstall_entries();
    references.extend(packaged_apps());
    references.extend(inventory_references(inventory));
    references.extend(shortcuts());
    references.extend(app_paths());
    references.extend(programs_run());
    references
}

fn program(path: impl Into<String>) -> Launch {
    Launch::Program {
        path: path.into(),
        args: String::new(),
    }
}

/// Folders on the fixed drives and in the user's downloads, desktop and documents, where software
/// that runs without being installed is kept. Windows' folder and the application-data roots are
/// left out, as are links, and network drives are never read. `None` when there are too many.
fn local_folders(roots: &[Root]) -> Option<Vec<Reference>> {
    let skip: Vec<String> = (roots.iter().map(|root| root.path.to_lowercase()))
        .chain(System.var("SystemRoot").map(|root| root.to_lowercase()))
        .collect();
    let drives = unsafe { GetLogicalDrives() };
    let mut pending: Vec<(PathBuf, usize)> = (b'A'..=b'Z')
        .filter(|letter| drives & (1 << (letter - b'A')) != 0)
        .map(|letter| format!(r"{}:\", letter as char))
        .filter(|root| unsafe { GetDriveTypeW(&HSTRING::from(root.as_str())) } == DRIVE_FIXED)
        .map(|root| (PathBuf::from(root), DRIVE_DEPTH))
        .collect();
    pending.extend(
        ([FOLDERID_Downloads, FOLDERID_Desktop, FOLDERID_Documents].iter())
            .filter_map(known_folder)
            .map(|folder| (folder, USER_FOLDER_DEPTH)),
    );
    let mut folders = Vec::new();
    while let Some((dir, depth)) = pending.pop() {
        for (name, reparse) in subfolders(&dir, usize::MAX) {
            let path = dir.join(&name).display().to_string();
            if reparse || name.starts_with('$') || skip.contains(&path.to_lowercase()) {
                continue;
            }
            if folders.len() == MAX_LOCAL_FOLDERS {
                return None;
            }
            if depth > 1 {
                pending.push((PathBuf::from(&path), depth - 1));
            }
            folders.push(Reference::named(Source::LocalFolders, vec![path]));
        }
    }
    Some(folders)
}

/// Every entry of the three `Uninstall` keys, Windows' hidden system components included.
fn uninstall_entries() -> Vec<Reference> {
    let mut references = Vec::new();
    for view in VIEWS {
        let Some(root) = view.open(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall") else {
            continue;
        };
        for name in root.keys().into_iter().flatten() {
            let Ok(key) = root.open(&name) else {
                continue;
            };
            let string = |value| key.get_string(value).ok().filter(|s| !s.trim().is_empty());
            let names: Vec<String> = ["DisplayName", "Publisher"]
                .into_iter()
                .filter_map(string)
                .collect();
            references.push(Reference::named(Source::UninstallEntries, names));
            let icon = string("DisplayIcon").map(|icon| match icon.rsplit_once(',') {
                Some((file, index)) if index.trim().parse::<i32>().is_ok() => file.to_string(),
                _ => icon,
            });
            let targets = [
                string("InstallLocation").map(program),
                icon.map(program),
                string("UninstallString").map(Launch::CommandLine),
            ];
            for target in targets.into_iter().flatten() {
                references.push(Reference::to(Source::UninstallEntries, Vec::new(), target));
            }
        }
    }
    references
}

/// The current user's packaged (AppX and MSIX) apps, by package name and display name.
fn packaged_apps() -> Vec<Reference> {
    let path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    let Ok(packages) = CURRENT_USER.open(path) else {
        return Vec::new();
    };
    (packages.keys().into_iter().flatten())
        .map(|full_name| {
            let display = (packages.open(&full_name))
                .and_then(|key| key.get_string("DisplayName"))
                .ok()
                .filter(|name| !name.starts_with('@'));
            let name = full_name.split('_').next().unwrap_or_default().to_string();
            Reference::named(
                Source::PackagedApps,
                [Some(name), display].into_iter().flatten().collect(),
            )
        })
        .collect()
}

/// Services, tasks, startup entries, `PATH`, firewall rules and shell extensions, as the
/// leftovers scan collected them.
fn inventory_references(inventory: &Inventory) -> Vec<Reference> {
    let mut references = Vec::new();
    for service in &inventory.services {
        let names = vec![service.display_name.clone()];
        let image = Launch::CommandLine(service.image_path.clone());
        references.push(Reference::to(Source::Services, names.clone(), image));
        if let Some(dll) = &service.service_dll {
            references.push(Reference::to(Source::Services, names, program(dll)));
        }
    }
    for task in &inventory.tasks {
        let names = match task.path.to_lowercase().starts_with(r"\microsoft\") {
            true => Vec::new(),
            false => (task.path.split('\\'))
                .filter(|part| !part.is_empty())
                .map(String::from)
                .collect(),
        };
        for action in &task.actions {
            references.push(Reference::to(
                Source::ScheduledTasks,
                names.clone(),
                action.clone(),
            ));
        }
        if task.actions.is_empty() {
            references.push(Reference::named(Source::ScheduledTasks, names));
        }
    }
    for entry in &inventory.startup {
        let name = entry.name.trim_end_matches(".lnk").to_string();
        references.push(Reference::to(
            Source::StartupEntries,
            vec![name],
            entry.launch.clone(),
        ));
    }
    for variable in &inventory.path {
        for entry in search_path::entries(&variable.value, &System) {
            references.push(Reference::to(Source::Path, Vec::new(), program(entry.path)));
        }
    }
    for rule in &inventory.firewall {
        let path = rule.application.trim();
        if rule.package.is_empty() && path.contains('\\') && !windows_group(&rule.grouping, &System)
        {
            references.push(Reference::to(
                Source::FirewallRules,
                vec![rule.name.clone()],
                program(path),
            ));
        }
    }
    for extension in &inventory.shell_extensions {
        for path in extension
            .servers
            .iter()
            .filter_map(|server| server.path.clone())
        {
            references.push(Reference::to(
                Source::ShellExtensions,
                Vec::new(),
                program(path),
            ));
        }
    }
    references
}

/// Shortcuts in the Start menu of the user and of all users, on both desktops and pinned to the
/// taskbar, by name, by the folder they are in and by target.
fn shortcuts() -> Vec<Reference> {
    let mut references = Vec::new();
    for (folder, depth) in [
        (FOLDERID_StartMenu, SHORTCUT_DEPTH),
        (FOLDERID_CommonStartMenu, SHORTCUT_DEPTH),
        (FOLDERID_UserPinned, SHORTCUT_DEPTH),
        (FOLDERID_Desktop, 0),
        (FOLDERID_PublicDesktop, 0),
    ] {
        let Some(base) = known_folder(&folder) else {
            continue;
        };
        let mut dirs = vec![(base.clone(), 0)];
        while let Some((dir, level)) = dirs.pop() {
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let path = entry.path();
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    continue;
                }
                if meta.is_dir() {
                    if level < depth {
                        dirs.push((path, level + 1));
                    }
                    continue;
                }
                if path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
                {
                    references.push(shortcut_reference(&path, &dir, &base));
                }
            }
        }
    }
    references
}

fn shortcut_reference(path: &Path, dir: &Path, base: &PathBuf) -> Reference {
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned());
    let folder = (dir != base)
        .then(|| {
            dir.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .flatten();
    let names = [stem, folder].into_iter().flatten().collect();
    match shortcut(path) {
        Some((target, args)) => Reference::to(
            Source::Shortcuts,
            names,
            Launch::Program { path: target, args },
        ),
        // Advertised shortcuts and those to something other than a file.
        None => Reference::named(Source::Shortcuts, names),
    }
}

/// `App Paths` registrations: the programs Windows starts by name.
fn app_paths() -> Vec<Reference> {
    let mut references = Vec::new();
    for view in VIEWS {
        let Some(root) = view.open(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths") else {
            continue;
        };
        for name in root.keys().into_iter().flatten() {
            let Ok(key) = root.open(&name) else {
                continue;
            };
            let names = vec![name.trim_end_matches(".exe").to_string()];
            match key
                .get_string("")
                .ok()
                .filter(|path| !path.trim().is_empty())
            {
                Some(path) => {
                    references.push(Reference::to(Source::AppPaths, names, program(path)))
                }
                None => references.push(Reference::named(Source::AppPaths, names)),
            }
            if let Ok(folder) = key.get_string("Path") {
                references.push(Reference::to(Source::AppPaths, Vec::new(), program(folder)));
            }
        }
    }
    references
}

/// Programs Windows recorded as run: the Program Compatibility Assistant's store, which lists
/// each program it watched start, and the MuiCache, which keeps the description and company of
/// programs started from Explorer. Temporary files are left out.
fn programs_run() -> Vec<Reference> {
    let temp = std::env::temp_dir().display().to_string().to_lowercase();
    let mut programs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let store = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store";
    if let Ok(key) = CURRENT_USER.open(store) {
        for (path, _) in key.values().into_iter().flatten() {
            programs.entry(path).or_default();
        }
    }
    let mui = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
    if let Ok(key) = CURRENT_USER.open(mui) {
        for (name, value) in key.values().into_iter().flatten() {
            let Some(path) = (name.strip_suffix(".FriendlyAppName"))
                .or_else(|| name.strip_suffix(".ApplicationCompany"))
            else {
                continue;
            };
            let names = programs.entry(path.to_string()).or_default();
            names.extend(
                String::try_from(value)
                    .ok()
                    .filter(|s| !s.trim().is_empty()),
            );
        }
    }
    programs
        .into_iter()
        .filter(|(path, _)| {
            let lower = path.to_lowercase();
            let rooted = lower.starts_with(r"\\") || lower.get(1..3) == Some(r":\");
            rooted && lower.ends_with(".exe") && !lower.starts_with(&temp)
        })
        .map(|(path, names)| Reference::to(Source::ProgramsRun, names, program(path)))
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::Scope;
    use crate::leftovers::scan;

    #[test]
    fn the_machine_scope_reports_no_application_data() {
        let findings = scan(Scope::Machine).unwrap();
        assert!(
            findings
                .iter()
                .all(|f| f.rule != "leftover.app-data.orphaned")
        );
    }
}
