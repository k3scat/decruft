use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Folder {
    Temp,
    LocalAppData,
    LocalAppDataLow,
    RoamingAppData,
    Profile,
    Users,
    Windows,
    ProgramData,
    ProgramFiles,
    ProgramFilesX86,
    Documents,
    Desktop,
    Pictures,
    Downloads,
    Music,
    Videos,
}

impl Folder {
    const ALL: [Folder; 16] = [
        Folder::Temp,
        Folder::LocalAppData,
        Folder::LocalAppDataLow,
        Folder::RoamingAppData,
        Folder::Profile,
        Folder::Users,
        Folder::Windows,
        Folder::ProgramData,
        Folder::ProgramFiles,
        Folder::ProgramFilesX86,
        Folder::Documents,
        Folder::Desktop,
        Folder::Pictures,
        Folder::Downloads,
        Folder::Music,
        Folder::Videos,
    ];

    /// Shared by every user, so deleting in it needs administrator rights.
    pub fn is_machine_wide(self) -> bool {
        matches!(
            self,
            Folder::Windows | Folder::ProgramData | Folder::ProgramFiles | Folder::ProgramFilesX86
        )
    }

    fn placeholder(self) -> &'static str {
        match self {
            Folder::Temp => "temp",
            Folder::LocalAppData => "local_app_data",
            Folder::LocalAppDataLow => "local_app_data_low",
            Folder::RoamingAppData => "roaming_app_data",
            Folder::Profile => "profile",
            Folder::Users => "users",
            Folder::Windows => "windows",
            Folder::ProgramData => "program_data",
            Folder::ProgramFiles => "program_files",
            Folder::ProgramFilesX86 => "program_files_x86",
            Folder::Documents => "documents",
            Folder::Desktop => "desktop",
            Folder::Pictures => "pictures",
            Folder::Downloads => "downloads",
            Folder::Music => "music",
            Folder::Videos => "videos",
        }
    }
}

pub type Folders = HashMap<Folder, PathBuf>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    System,
    User,
    Browser,
    Developer,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    /// `junk.<id>`, the id findings carry.
    #[serde(skip)]
    pub key: String,
    pub title: String,
    pub description: String,
    pub category: Category,
    pub paths: Vec<Pattern>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub min_age_hours: u64,
    #[serde(default)]
    pub recreated: bool,
}

/// A known folder followed by path segments, where a segment may be `*`.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct Pattern {
    pub base: Folder,
    pub segments: Vec<String>,
}

impl TryFrom<String> for Pattern {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let invalid = |why: &str| format!("invalid path `{text}`: {why}");
        let (name, rest) = text
            .strip_prefix('{')
            .and_then(|text| text.split_once('}'))
            .ok_or_else(|| invalid("must start with a {placeholder}"))?;
        let base = Folder::ALL
            .into_iter()
            .find(|folder| folder.placeholder() == name)
            .ok_or_else(|| invalid("unknown placeholder"))?;
        let segments: Vec<String> = match rest {
            "" => Vec::new(),
            _ => rest
                .strip_prefix('\\')
                .ok_or_else(|| invalid("expected `\\` after the placeholder"))?
                .split('\\')
                .map(String::from)
                .collect(),
        };
        for segment in &segments {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(invalid("empty, `.` or `..` segment"));
            }
            if segment != "*" && segment.contains(['*', '/', ':', '{', '}']) {
                return Err(invalid(
                    "`*` must be a whole segment; `/`, `:`, `{`, `}` are not allowed",
                ));
            }
        }
        Ok(Pattern { base, segments })
    }
}

pub fn embedded() -> Result<&'static [Rule], String> {
    static RULES: OnceLock<Result<Vec<Rule>, String>> = OnceLock::new();
    RULES
        .get_or_init(|| load(include_str!("rules.toml")))
        .as_deref()
        .map_err(Clone::clone)
}

pub fn load(text: &str) -> Result<Vec<Rule>, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RuleFile {
        rule: Vec<Rule>,
    }
    let mut rules = toml::from_str::<RuleFile>(text)
        .map_err(|error| error.to_string())?
        .rule;
    let mut ids = HashSet::new();
    for rule in &mut rules {
        let id = &rule.id;
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(format!("invalid rule id `{id}`"));
        }
        if !ids.insert(id.clone()) {
            return Err(format!("duplicate rule id `{id}`"));
        }
        if rule.paths.is_empty() {
            return Err(format!("rule `{id}` has no paths"));
        }
        for name in &mut rule.files {
            if name.is_empty() || name.matches('*').count() > 1 || name.contains(['\\', '/']) {
                return Err(format!("rule `{id}`: invalid file name pattern `{name}`"));
            }
            *name = name.to_lowercase();
        }
        rule.key = format!("junk.{id}");
        rule.description = rule
            .description
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
    }
    Ok(rules)
}

pub fn name_matches(patterns: &[String], name: &str) -> bool {
    let name = name.to_lowercase();
    patterns.is_empty()
        || patterns
            .iter()
            .any(|pattern| match pattern.split_once('*') {
                Some((prefix, suffix)) => {
                    name.len() >= prefix.len() + suffix.len()
                        && name.starts_with(prefix)
                        && name.ends_with(suffix)
                }
                None => name == *pattern,
            })
}

/// Folders no rule may report, contain, or (for subtrees) reach into. `*` matches any one folder,
/// so every profile under the Users folder is covered, not only the current one.
const PROTECTED: [(Folder, &str, Scope); 34] = [
    (Folder::Windows, "", Scope::Folder),
    (Folder::Windows, "System32", Scope::Subtree),
    (Folder::Windows, "SysWOW64", Scope::Subtree),
    (Folder::Windows, "WinSxS", Scope::Subtree),
    // The MSI cache: programs need it to repair, patch and uninstall.
    (Folder::Windows, "Installer", Scope::Subtree),
    (Folder::Windows, r"System32\DriverStore", Scope::Subtree),
    // Holds the update history database next to the download cache.
    (Folder::Windows, "SoftwareDistribution", Scope::Folder),
    (Folder::ProgramFiles, "", Scope::Subtree),
    (Folder::ProgramFilesX86, "", Scope::Subtree),
    (Folder::ProgramData, "", Scope::Folder),
    (Folder::ProgramData, "Package Cache", Scope::Subtree),
    (Folder::Users, "", Scope::Folder),
    (Folder::Users, "*", Scope::Folder),
    (Folder::Users, r"*\AppData", Scope::Folder),
    (Folder::Users, r"*\AppData\Local", Scope::Folder),
    (Folder::Users, r"*\AppData\LocalLow", Scope::Folder),
    (Folder::Users, r"*\AppData\Roaming", Scope::Folder),
    (Folder::Users, r"*\Documents", Scope::Subtree),
    (Folder::Users, r"*\Desktop", Scope::Subtree),
    (Folder::Users, r"*\Pictures", Scope::Subtree),
    (Folder::Users, r"*\Downloads", Scope::Subtree),
    (Folder::Users, r"*\Music", Scope::Subtree),
    (Folder::Users, r"*\Videos", Scope::Subtree),
    // The known folders themselves, which may be moved or redirected away from the defaults.
    (Folder::Profile, "", Scope::Folder),
    (Folder::Profile, "AppData", Scope::Folder),
    (Folder::LocalAppData, "", Scope::Folder),
    (Folder::LocalAppDataLow, "", Scope::Folder),
    (Folder::RoamingAppData, "", Scope::Folder),
    (Folder::Documents, "", Scope::Subtree),
    (Folder::Desktop, "", Scope::Subtree),
    (Folder::Pictures, "", Scope::Subtree),
    (Folder::Downloads, "", Scope::Subtree),
    (Folder::Music, "", Scope::Subtree),
    (Folder::Videos, "", Scope::Subtree),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The folder itself; locations inside it are allowed.
    Folder,
    /// The folder and everything in it.
    Subtree,
}

pub struct Protected {
    key: Vec<String>,
    scope: Scope,
}

/// Resolves the protected list. Each path is added both as given and with links and short names
/// resolved, so a location cannot slip past it through another spelling of the same folder.
pub fn protected(folders: &Folders) -> Vec<Protected> {
    PROTECTED
        .iter()
        .filter_map(|&(folder, sub, scope)| Some((folders.get(&folder)?.join(sub), scope)))
        .flat_map(|(path, scope)| {
            let real = fs::canonicalize(&path).ok();
            [Some(path), real]
                .into_iter()
                .flatten()
                .map(move |path| Protected {
                    key: key(&path),
                    scope,
                })
        })
        .collect()
}

/// The machine-wide folders, each as given and with links and short names resolved.
pub fn machine_wide(folders: &Folders) -> Vec<Vec<String>> {
    folders
        .iter()
        .filter(|(folder, _)| folder.is_machine_wide())
        .flat_map(|(_, path)| [Some(path.clone()), fs::canonicalize(path).ok()])
        .flatten()
        .map(|path| key(&path))
        .collect()
}

pub fn is_protected(location: &[String], protected: &[Protected]) -> bool {
    let unc = location
        .first()
        .is_some_and(|first| first.starts_with(r"\\"));
    let is_root = location.len() <= if unc { 2 } else { 1 };
    is_root
        || protected.iter().any(|p| {
            is_prefix(location, &p.key)
                || (p.scope == Scope::Subtree && is_prefix(&p.key, location))
        })
}

/// Whether `short` is `long` or one of its ancestors; `*` on either side matches any segment.
pub fn is_prefix(short: &[String], long: &[String]) -> bool {
    short.len() <= long.len()
        && short
            .iter()
            .zip(long)
            .all(|(a, b)| a == b || a == "*" || b == "*")
}

/// Path without the `\\?\` prefix that `canonicalize` adds on Windows.
pub fn display(path: &Path) -> String {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned(),
    }
}

/// Case-insensitive path segments, the first one being the drive (`c:`) or `\\server`.
pub fn key(path: &Path) -> Vec<String> {
    let text = display(path).replace('/', "\\").to_lowercase();
    let mut segments: Vec<String> = text
        .split('\\')
        .filter(|segment| !segment.is_empty())
        .map(String::from)
        .collect();
    if text.starts_with(r"\\")
        && let Some(server) = segments.first_mut()
    {
        server.insert_str(0, r"\\");
    }
    segments
}

/// The default Windows layout under `root`, for tests.
#[cfg(test)]
pub fn layout(root: &Path) -> Folders {
    let users = root.join("Users");
    let profile = users.join("test");
    let app_data = profile.join("AppData");
    [
        (Folder::Temp, app_data.join("Local").join("Temp")),
        (Folder::LocalAppData, app_data.join("Local")),
        (Folder::LocalAppDataLow, app_data.join("LocalLow")),
        (Folder::RoamingAppData, app_data.join("Roaming")),
        (Folder::Windows, root.join("Windows")),
        (Folder::ProgramData, root.join("ProgramData")),
        (Folder::ProgramFiles, root.join("Program Files")),
        (Folder::ProgramFilesX86, root.join("Program Files (x86)")),
        (Folder::Documents, profile.join("Documents")),
        (Folder::Desktop, profile.join("Desktop")),
        (Folder::Pictures, profile.join("Pictures")),
        (Folder::Downloads, profile.join("Downloads")),
        (Folder::Music, profile.join("Music")),
        (Folder::Videos, profile.join("Videos")),
        (Folder::Profile, profile),
        (Folder::Users, users),
    ]
    .into_iter()
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every pattern of `rules` that covers a protected folder or overlaps another pattern.
    fn violations(rules: &[Rule]) -> Vec<String> {
        let folders = layout(Path::new(r"C:\"));
        let protected = protected(&folders);
        let patterns: Vec<(&str, Vec<String>)> = rules
            .iter()
            .flat_map(|rule| {
                rule.paths.iter().map(|pattern| {
                    let path = pattern
                        .segments
                        .iter()
                        .fold(folders[&pattern.base].clone(), |path, s| path.join(s));
                    (rule.id.as_str(), key(&path))
                })
            })
            .collect();
        let mut found = Vec::new();
        for (i, (id, path)) in patterns.iter().enumerate() {
            if is_protected(path, &protected) {
                found.push(format!("{id}: {} is protected", path.join("\\")));
            }
            for (other_id, other) in &patterns[i + 1..] {
                if is_prefix(path, other) || is_prefix(other, path) {
                    found.push(format!(
                        "{id} and {other_id} overlap at {}",
                        path.join("\\")
                    ));
                }
            }
        }
        found
    }

    fn rule(id: &str, path: &str) -> String {
        format!(
            "[[rule]]\nid = '{id}'\ntitle = 't'\ndescription = 'd'\ncategory = 'user'\npaths = ['{path}']\n"
        )
    }

    #[test]
    fn embedded_rules_load_and_never_cover_protected_folders_or_each_other() {
        assert_eq!(violations(embedded().unwrap()), Vec::<String>::new());
    }

    #[test]
    fn rules_covering_protected_folders_or_each_other_are_caught() {
        for (path, other) in [
            (r"{profile}\AppData", r"{windows}\Temp"),
            (r"{users}\*", r"{windows}\Temp"),
            (r"{windows}\Installer\$PatchCache$", r"{windows}\Temp"),
            (r"{program_data}\Package Cache\x", r"{windows}\Temp"),
            (r"{local_app_data}\uv", r"{local_app_data}\uv\cache"),
            (r"{local_app_data}\B\*\Cache", r"{local_app_data}\B\Default"),
        ] {
            let rules = load(&(rule("a", path) + &rule("b", other))).unwrap();
            assert_eq!(violations(&rules).len(), 1, "{path} with {other}");
        }
    }

    #[test]
    fn protected_folders_and_their_ancestors_are_rejected_in_any_spelling() {
        let protected = protected(&layout(Path::new(r"C:\")));
        let rejected = |path: &str| is_protected(&key(Path::new(path)), &protected);
        for path in [
            r"C:\",
            "D:",
            r"\\?\C:\",
            r"\\server\share",
            r"\\?\UNC\server\share\",
            r"C:\Windows",
            r"\\?\c:\WINDOWS\",
            "C:/Windows/",
            r"C:\Windows\Installer\$PatchCache$",
            r"C:\WINDOWS\system32\DriverStore\FileRepository",
            r"C:\Program Files (x86)\App\cache",
            r"C:\ProgramData",
            r"C:\Users",
            r"C:\Users\test\AppData",
            r"C:\Users\test\AppData\Local\",
            r"C:\Users\someone else\AppData\Roaming",
            r"C:\Users\test\Documents\notes",
        ] {
            assert!(rejected(path), "{path} should be protected");
        }
        for path in [
            r"C:\Windows\Temp",
            r"\\?\C:\Users\test\AppData\Local\uv\cache\",
            r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue",
            r"\\server\share\cache",
        ] {
            assert!(!rejected(path), "{path} should be allowed");
        }
    }

    #[test]
    fn malformed_rules_are_rejected() {
        for path in [
            r"C:\Temp",
            r"{nope}\x",
            r"{temp}x",
            r"{temp}\a*",
            r"{temp}\..\x",
            r"{temp}\\x",
            r"{temp}\a/b",
        ] {
            assert!(load(&rule("a", path)).is_err(), "{path}");
        }
        assert!(load(&(rule("a", "{temp}") + &rule("a", r"{temp}\x"))).is_err());
        assert!(load(&rule("A", "{temp}")).is_err());
        assert!(load(&(rule("a", "{temp}") + "severity = 'high'\n")).is_err());
        assert!(load(&(rule("a", "{temp}") + "files = ['*a*']\n")).is_err());
    }
}
