//! What a folder holds, measured by a bounded walk that never follows links.

use std::fs::{self, Metadata};
use std::io::Read;
use std::path::Path;
use std::time::SystemTime;

/// The walk stops, leaving the folder unmeasured, after this many entries or below this depth.
pub(crate) const MAX_ENTRIES: u64 = 100_000;
pub(crate) const MAX_DEPTH: usize = 32;
/// Engine logs read per folder, and the bytes read from the start of each.
const MAX_LOGS: usize = 8;
const LOG_HEAD: u64 = 32 * 1024;
const MAX_PROGRAMS: usize = 5;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Tree {
    pub files: u64,
    pub bytes: u64,
    /// The latest and earliest time a file was modified or created.
    pub newest: Option<SystemTime>,
    pub oldest: Option<SystemTime>,
    /// Programs in it other than installers, updaters, uninstallers and crash reporters, as
    /// paths relative to the folder; at most a few.
    pub programs: Vec<String>,
    /// Game folders that game engine logs in it name as where the game ran from.
    pub installs: Vec<String>,
    /// Every entry was read. False when the walk hit a bound or an unreadable folder, or stopped at
    /// the first file changed since the cutoff.
    pub complete: bool,
}

/// Measures `root` without following links. Stops at the first file changed at or after `cutoff`,
/// since the folder is then in use whatever else it holds.
pub fn measure(root: &Path, cutoff: SystemTime) -> Tree {
    let mut tree = Tree {
        complete: true,
        ..Tree::default()
    };
    let mut entries = 0;
    let mut logs = 0;
    let mut dirs = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = dirs.pop() {
        let Ok(listing) = fs::read_dir(&dir) else {
            tree.complete = false;
            continue;
        };
        for entry in listing {
            entries += 1;
            if entries > MAX_ENTRIES {
                tree.complete = false;
                return tree;
            }
            let Ok((meta, entry)) = entry.and_then(|entry| Ok((entry.metadata()?, entry))) else {
                tree.complete = false;
                continue;
            };
            if is_reparse(&meta) {
                continue;
            }
            let path = entry.path();
            if meta.is_dir() {
                if depth == MAX_DEPTH {
                    tree.complete = false;
                } else {
                    dirs.push((path, depth + 1));
                }
                continue;
            }
            let changed = changed(&meta);
            tree.files += 1;
            tree.bytes += meta.len();
            tree.newest = tree.newest.max(changed);
            tree.oldest = match (tree.oldest, changed) {
                (Some(oldest), Some(changed)) => Some(oldest.min(changed)),
                (oldest, changed) => oldest.or(changed),
            };
            if changed.is_some_and(|changed| changed >= cutoff) {
                tree.complete = false;
                return tree;
            }
            let relative = path.strip_prefix(root).unwrap_or(&path);
            if is_program(&entry.file_name().to_string_lossy())
                && tree.programs.len() < MAX_PROGRAMS
            {
                tree.programs.push(relative.display().to_string());
            }
            if is_engine_log(relative) && logs < MAX_LOGS {
                logs += 1;
                let install = read_head(&path).and_then(|text| engine_install(&text));
                if let Some(install) = install.filter(|i| !tree.installs.contains(i)) {
                    tree.installs.push(install);
                }
            }
        }
    }
    tree
}

/// The later of a file's modification and creation times: copied and extracted files keep their
/// old modification time, while creation shows when they arrived.
fn changed(meta: &Metadata) -> Option<SystemTime> {
    #[cfg(windows)]
    let created = meta.created().ok();
    #[cfg(not(windows))]
    let created = None;
    meta.modified().ok().max(created)
}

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

/// An executable that is a program in its own right, rather than machinery that installs,
/// updates or removes one, or reports its crashes.
pub(crate) fn is_program(file_name: &str) -> bool {
    let name = file_name.to_lowercase();
    name.strip_suffix(".exe").is_some_and(|stem| {
        !["setup", "install", "unins", "update", "crash"]
            .iter()
            .any(|machinery| stem.contains(machinery))
    })
}

/// A log Unity (`Player.log`, `Player-prev.log` in the folder or a product folder in it) or
/// Unreal Engine (`Saved\Logs\*.log`) writes each time the game runs.
fn is_engine_log(relative: &Path) -> bool {
    let parts: Vec<String> = (relative.components())
        .map(|part| part.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    match parts.as_slice() {
        [.., name] if parts.len() <= 2 && (name == "player.log" || name == "player-prev.log") => {
            true
        }
        [.., saved, logs, name] if parts.len() <= 4 => {
            saved == "saved" && logs == "logs" && name.ends_with(".log")
        }
        _ => false,
    }
}

fn read_head(path: &Path) -> Option<String> {
    let mut head = Vec::new();
    (fs::File::open(path).ok()?.take(LOG_HEAD))
        .read_to_end(&mut head)
        .ok()?;
    // Unreal Engine 4 writes UTF-16.
    Some(match head.strip_prefix(&[0xFF, 0xFE]) {
        Some(wide) => String::from_utf16_lossy(
            &(wide.chunks_exact(2))
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        ),
        None => String::from_utf8_lossy(&head).into_owned(),
    })
}

/// The folder a game engine log says the game ran from: Unity's `<game>_Data` folder (as in
/// `Mono path[0] = 'D:/Games/X/X_Data/Managed'`) or Unreal Engine's `Base Directory:`.
pub(crate) fn engine_install(log: &str) -> Option<String> {
    log.lines().find_map(|line| {
        let path = match line.split_once("Base Directory: ") {
            Some((_, rest)) => rest.trim(),
            None => {
                let end = line.find("_Data")? + "_Data".len();
                let before = &line[..end];
                // A drive letter, not the end of a word such as `https`.
                let drive = before.rfind(":/").filter(|&colon| {
                    colon > 0
                        && (colon == 1 || !before.as_bytes()[colon - 2].is_ascii_alphanumeric())
                });
                let start = match drive {
                    Some(colon) => colon - 1,
                    // A share, not the `//` of a URL.
                    None => before
                        .find("//")
                        .filter(|&i| i == 0 || before.as_bytes()[i - 1] != b':')?,
                };
                &before[start..]
            }
        };
        let path = path.replace('/', r"\");
        let path = path.trim_end_matches('\\');
        let rooted = path.starts_with(r"\\") || path.as_bytes().get(1) == Some(&b':');
        rooted.then(|| path.to_string())
    })
}

#[cfg(test)]
mod tests {
    use std::fs::{File, FileTimes};
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;

    const DAY: Duration = Duration::from_secs(86_400);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("decruft-app-data-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Fixture(root)
        }

        fn file(&self, path: &str, contents: &str, age: Duration) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
            let time = SystemTime::now() - age;
            let times = FileTimes::new().set_modified(time);
            #[cfg(windows)]
            let times = std::os::windows::fs::FileTimesExt::set_created(times, time);
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_times(times)
                .unwrap();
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

    #[test]
    fn the_walk_measures_the_tree_without_following_links() {
        let fx = Fixture::new("walk");
        let log = "Mono path[0] = 'G:/Games/Gone/Gone_Data/Managed'\n";
        fx.file("App/Game/Player.log", log, 500 * DAY);
        fx.file("App/Game/save.dat", "1234", 400 * DAY);
        fx.file(
            "App/Game/deeper/x/Player.log",
            "Mono path[0] = 'D:/Other_Data'",
            500 * DAY,
        );
        fx.file("App/bin/tool.exe", "", 600 * DAY);
        fx.file("App/updater/installer.exe", "", 600 * DAY);
        fx.file("Outside/big.bin", &"x".repeat(1000), DAY);
        link_dir(&fx.0.join("Outside"), &fx.0.join("App").join("link"));

        let tree = measure(&fx.0.join("App"), SystemTime::now() - 365 * DAY);
        let other = "Mono path[0] = 'D:/Other_Data'".len() as u64;
        assert_eq!((tree.files, tree.bytes), (5, log.len() as u64 + 4 + other));
        assert!(tree.complete);
        let age = |time: Option<SystemTime>| SystemTime::now().duration_since(time.unwrap());
        assert!(age(tree.newest).unwrap() > 399 * DAY && age(tree.newest).unwrap() < 401 * DAY);
        assert!(age(tree.oldest).unwrap() > 599 * DAY);
        assert_eq!(
            tree.programs,
            [Path::new("bin").join("tool.exe").display().to_string()]
        );
        assert_eq!(tree.installs, [r"G:\Games\Gone\Gone_Data"]);
    }

    #[test]
    fn the_walk_stops_at_a_recent_file_and_at_its_bounds() {
        let fx = Fixture::new("bounds");
        fx.file("App/old.dat", "", 500 * DAY);
        fx.file("App/new.dat", "", DAY);
        let recent = measure(&fx.0.join("App"), SystemTime::now() - 365 * DAY);
        assert!(!recent.complete);
        assert!(recent.newest.unwrap() > SystemTime::now() - 2 * DAY);

        let deep = "d/".repeat(MAX_DEPTH + 1);
        fx.file(&format!("Deep/{deep}old.dat"), "", 500 * DAY);
        let deep = measure(&fx.0.join("Deep"), SystemTime::now() - 365 * DAY);
        assert!(!deep.complete && deep.files == 0);
    }

    #[test]
    fn engine_logs_name_where_the_game_ran_from() {
        for (log, install) in [
            (
                "Initialize engine\nMono path[0] = 'G:/Games/My Game/My Game_Data/Managed'",
                Some(r"G:\Games\My Game\My Game_Data"),
            ),
            (
                "Loading player data from D:/Galaxy Run/Game/GalaxyRun_Data/data.unity3d",
                Some(r"D:\Galaxy Run\Game\GalaxyRun_Data"),
            ),
            (
                "[Subsystems] Discovering subsystems at path G:/Steam/x/Card_Data/UnitySubsystems",
                Some(r"G:\Steam\x\Card_Data"),
            ),
            (
                "LogInit: Base Directory: G:/Steam/steamapps/common/W/Binaries/Win64/",
                Some(r"G:\Steam\steamapps\common\W\Binaries\Win64"),
            ),
            (
                "Mono path[0] = '//nas/share/Game/Game_Data/Managed'",
                Some(r"\\nas\share\Game\Game_Data"),
            ),
            (
                "Player data archive not found at Game_Data/data.unity3d",
                None,
            ),
            ("Fetching https://cdn.example/Game_Data/x", None),
            ("nothing here", None),
        ] {
            assert_eq!(engine_install(log).as_deref(), install, "{log}");
        }
    }

    #[test]
    fn only_programs_in_their_own_right_count() {
        for (path, program) in [
            (r"Game.exe", true),
            (r"Contoso.EXE", true),
            (r"installer.exe", false),
            (r"Update.exe", false),
            (r"unins000.exe", false),
            (r"crashpad_handler.exe", false),
            (r"Contoso-Setup.exe", false),
            (r"readme.txt", false),
        ] {
            assert_eq!(is_program(path), program, "{path}");
        }
    }
}
