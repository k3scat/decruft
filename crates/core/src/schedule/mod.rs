//! The scheduled check: a task in the user's own Task Scheduler that runs the desktop app's
//! windowless check ([`review::check`](crate::review::check)) daily or weekly, and the
//! notification it shows.
//!
//! The task runs as the user, only while they are signed in and never elevated, so it adds no
//! privilege. It runs `decruft-app.exe --check`, not `decruft.exe`: a console program would flash
//! a console window on the user's desktop at every run, and the release app is a windows-subsystem
//! program that, given `--check`, exits before it creates a window.

#[cfg(windows)]
mod windows;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

#[cfg(windows)]
pub use windows::{Instance, disable, enable, languages, local_date, notify, status};

/// The desktop app's AppUserModelID: the bundle identifier, which the installer sets on the app's
/// Start menu shortcut. Windows shows notifications only for an id a Start menu shortcut carries.
pub const APP_ID: &str = "dev.decruft.app";
/// What a click on the notification opens. The installer registers the scheme to start the app
/// with [`CHANGES_ARG`] and never passes the URI on.
pub const LAUNCH_URI: &str = "decruft:changes";
/// The desktop app's file name; the CLI schedules the copy beside itself.
pub const APP_EXE: &str = "decruft-app.exe";
/// Runs the check without a window and exits.
pub const CHECK_ARG: &str = "--check";
/// Opens the app on Changes and compares.
pub const CHANGES_ARG: &str = "--changes";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Frequency {
    Daily,
    Weekly,
}

impl Frequency {
    fn days(self) -> i16 {
        match self {
            Frequency::Daily => 1,
            Frequency::Weekly => 7,
        }
    }
}

/// A scheduled check as the Task Scheduler keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    pub program: PathBuf,
    pub arguments: String,
    /// Runs every this many days from `start`, at the time of day of `start`.
    pub every_days: i16,
    /// The first run, to the second.
    pub start: OffsetDateTime,
    pub enabled: bool,
}

impl Definition {
    /// The check of `app`, the desktop app, every day or week from one interval after `now`, at
    /// the time of day the user turned it on.
    pub fn new(app: &Path, frequency: Frequency, now: OffsetDateTime) -> Definition {
        let start = now + Duration::days(frequency.days().into());
        Definition {
            program: app.to_owned(),
            arguments: CHECK_ARG.to_owned(),
            every_days: frequency.days(),
            start: start.replace_nanosecond(0).unwrap_or(start),
            enabled: true,
        }
    }

    /// `None` for an interval Decruft does not set, which only an edit outside it can give.
    pub fn frequency(&self) -> Option<Frequency> {
        [Frequency::Daily, Frequency::Weekly]
            .into_iter()
            .find(|frequency| frequency.days() == self.every_days)
    }
}

/// A scheduled check as registered: its definition and who it runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub definition: Definition,
    /// The task's user, as a SID when it can be resolved.
    pub user: String,
    /// It runs only in the user's own session, while they are signed in.
    pub interactive: bool,
    /// It runs with full administrator rights when the user has them.
    pub highest: bool,
}

/// How the desktop app was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launch {
    /// The scheduled check: it never opens or focuses a window.
    Check,
    /// A window, on Changes when `changes`. When one is already open, it is brought forward
    /// instead.
    Window { changes: bool },
}

impl Launch {
    /// `args` without the program name.
    pub fn from_args(args: &[impl AsRef<OsStr>]) -> Launch {
        match args {
            [arg] if arg.as_ref() == CHECK_ARG => Launch::Check,
            [arg] if arg.as_ref() == CHANGES_ARG => Launch::Window { changes: true },
            _ => Launch::Window { changes: false },
        }
    }
}

/// The task's name, in the root folder: task paths are shared by every user of the machine, and
/// each has their own task.
#[cfg_attr(not(windows), allow(dead_code))]
fn task_name(user_sid: &str) -> String {
    format!("Decruft scheduled check {user_sid}")
}

/// The desktop app beside the running program, which the CLI schedules.
pub fn app_beside(exe: &Path) -> PathBuf {
    exe.with_file_name(APP_EXE)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use time::macros::datetime;

    use super::{Definition, Frequency, Launch, app_beside, task_name};

    #[test]
    fn a_weekly_check_runs_the_app_windowless_from_a_week_on() {
        let app = Path::new(r"C:\Program Files\Decruft\decruft-app.exe");
        let now = datetime!(2026-12-10 21:15:42.123 +1);
        let weekly = Definition::new(app, Frequency::Weekly, now);
        assert_eq!(
            weekly,
            Definition {
                program: app.to_owned(),
                arguments: "--check".into(),
                every_days: 7,
                start: datetime!(2026-12-17 21:15:42 +1),
                enabled: true,
            }
        );
        assert_eq!(weekly.frequency(), Some(Frequency::Weekly));
        let daily = Definition::new(app, Frequency::Daily, now);
        assert_eq!(
            (daily.every_days, daily.start),
            (1, datetime!(2026-12-11 20:15:42 UTC))
        );
        assert_eq!(daily.frequency(), Some(Frequency::Daily));
        assert_eq!(
            Definition {
                every_days: 3,
                ..daily
            }
            .frequency(),
            None
        );
    }

    #[test]
    fn the_cli_schedules_the_app_beside_it() {
        let dir = Path::new("Program Files").join("Decruft");
        assert_eq!(
            app_beside(&dir.join("decruft.exe")),
            dir.join("decruft-app.exe")
        );
        assert_eq!(
            task_name("S-1-5-21-1-2-3-1001"),
            "Decruft scheduled check S-1-5-21-1-2-3-1001"
        );
    }

    #[test]
    fn only_a_lone_flag_picks_the_check_or_changes() {
        let window = |changes| Launch::Window { changes };
        let cases: [(&[&str], Launch); 6] = [
            (&[], window(false)),
            (&["--changes"], window(true)),
            (&["--check"], Launch::Check),
            (&["--check", "--changes"], window(false)),
            (&["decruft:changes"], window(false)),
            (&["--CHECK"], window(false)),
        ];
        for (args, launch) in cases {
            assert_eq!(Launch::from_args(args), launch, "{args:?}");
        }
    }
}
