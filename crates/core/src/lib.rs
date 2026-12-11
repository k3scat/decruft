pub mod certs;
pub mod drivers;
mod finding;
pub mod junk;
pub mod leftovers;
#[cfg(windows)]
pub mod machine;
pub mod privilege;
pub mod remediate;
pub mod review;
pub mod schedule;
pub mod security;
#[cfg(windows)]
mod sha256;
pub mod startup;

use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use finding::{Finding, Remediation, Severity};

/// A scanner. Serializes as its [`id`](Module::id).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Module {
    Certs,
    Leftovers,
    Drivers,
    Junk,
    Privilege,
    Startup,
}

impl Module {
    pub const ALL: [Module; 6] = [
        Module::Certs,
        Module::Leftovers,
        Module::Drivers,
        Module::Junk,
        Module::Privilege,
        Module::Startup,
    ];

    /// Stable identifier used in findings, on the command line and by the app.
    pub fn id(self) -> &'static str {
        match self {
            Module::Certs => "certs",
            Module::Leftovers => "leftovers",
            Module::Drivers => "drivers",
            Module::Junk => "junk",
            Module::Privilege => "privilege",
            Module::Startup => "startup",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Module::Certs => "Trusted root certificates",
            Module::Leftovers => "Uninstall leftovers",
            Module::Drivers => "Drivers",
            Module::Junk => "Junk files",
            Module::Privilege => "Privilege escalation exposure",
            Module::Startup => "Startup and persistence",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Module::Certs => {
                "Trusted root certificates that are unusual, weak, expired or distrusted by Microsoft."
            }
            Module::Leftovers => {
                "Files and registry entries left behind by applications that are no longer installed."
            }
            Module::Drivers => {
                "Drivers known to be vulnerable or malicious, and old or unused driver packages in the Windows driver store."
            }
            Module::Junk => "Temporary files and caches that take up disk space.",
            Module::Privilege => {
                "Files and folders that would let an ordinary program gain administrator or SYSTEM rights."
            }
            Module::Startup => {
                "Things that start by themselves, such as services, scheduled tasks and sign-in entries, and which of them deserve a look."
            }
        }
    }

    pub fn info(self) -> ModuleInfo {
        ModuleInfo {
            id: self.id(),
            title: self.title(),
            description: self.description(),
        }
    }
}

impl Serialize for Module {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.id())
    }
}

impl<'de> Deserialize<'de> for Module {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl FromStr for Module {
    type Err = String;

    fn from_str(id: &str) -> Result<Self, Self::Err> {
        Module::ALL
            .into_iter()
            .find(|module| module.id() == id)
            .ok_or_else(|| {
                let ids: Vec<_> = Module::ALL.map(Module::id).into();
                format!(
                    "unknown module `{id}` (expected one of: {})",
                    ids.join(", ")
                )
            })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
}

/// `text`, written by other software, made safe to show: control and invisible formatting
/// characters written as `\u{..}`, and cut to `max` characters followed by `…`.
pub fn clean(text: &str, max: usize) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if hidden(c) {
            escaped.extend(c.escape_unicode());
        } else {
            escaped.push(c);
        }
    }
    match escaped.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &escaped[..end]),
        None => escaped,
    }
}

/// Characters that move the cursor, start terminal escape sequences, or hide or reorder the
/// text around them when it is shown.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

/// A size in binary units, such as `1.5 KB` or `1023 B`.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// `%LOCALAPPDATA%\Decruft`, where the user's own removal history, ignore list and baseline are
/// kept. Anything running as the user can write there.
fn user_state_dir() -> std::io::Result<std::path::PathBuf> {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::FOLDERID_LocalAppData;
        junk::windows::known_folder(&FOLDERID_LocalAppData)
            .map(|folder| folder.join("Decruft"))
            .ok_or_else(|| {
                std::io::Error::other("the local application data folder cannot be found")
            })
    }
    #[cfg(not(windows))]
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the history, ignore list and baseline are only kept on Windows",
    ))
}

/// What a scan reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) enum Scope {
    /// This machine and the current user.
    User,
    /// Machine-wide sources only, as the elevated helper reads them: it never parses anything
    /// the user controls that it does not need.
    Machine,
}

/// Runs one scanner. Findings are sorted most severe first.
#[cfg(windows)]
pub fn scan(module: Module) -> std::io::Result<Vec<Finding>> {
    scan_in(module, Scope::User)
}

#[cfg(windows)]
pub(crate) fn scan_in(module: Module, scope: Scope) -> std::io::Result<Vec<Finding>> {
    match module {
        Module::Certs => certs::scan(scope),
        Module::Leftovers => leftovers::scan(scope),
        Module::Drivers => drivers::scan(scope),
        Module::Junk => junk::scan(scope),
        Module::Privilege => privilege::scan(scope),
        Module::Startup => startup::scan(scope),
    }
}

#[cfg(test)]
mod tests {
    use super::human_bytes;

    #[test]
    fn human_bytes_uses_binary_units() {
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(5 * 1024 * 1024 * 1024), "5.0 GB");
    }
}
