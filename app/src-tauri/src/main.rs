#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use decruft_core::remediate::{self, Outcome, Plan, Record};
use decruft_core::review::FindingId;
use decruft_core::review::baseline::{self, Baseline, Diff};
use decruft_core::review::check::{self, LastCheck};
use decruft_core::review::ignore::{self, IgnoreList, Ignored, Labelled};
use decruft_core::schedule::{self, Frequency, Instance, Launch};
use decruft_core::{Module, ModuleInfo};
use decruft_helper::protocol::{self, Item};
use decruft_helper::{client, install};
use serde::Serialize;
use tauri::{Emitter, Manager};

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// The user's ignore list, or an empty one and why it cannot be read: findings are then left
/// unlabelled, never out.
fn ignore_list() -> (IgnoreList, Option<String>) {
    match ignore::load() {
        Ok(list) => (list, None),
        Err(error) => (IgnoreList::default(), Some(error.to_string())),
    }
}

/// Every finding of the module, those on the ignore list labelled with why, and why the list
/// cannot be read when it cannot.
#[tauri::command]
async fn scan(module: String) -> Result<(Vec<Labelled>, Option<String>), String> {
    let module: Module = module.parse()?;
    blocking(move || {
        let findings = decruft_core::scan(module)?;
        let (list, ignore_error) = ignore_list();
        Ok((list.annotate(findings), ignore_error))
    })
    .await
}

#[tauri::command]
fn modules() -> Vec<ModuleInfo> {
    Module::ALL.map(Module::info).into()
}

#[tauri::command]
async fn plan(module: String, subject_id: String) -> Result<Plan, String> {
    let module: Module = module.parse()?;
    blocking(move || remediate::plan(module, &subject_id)).await
}

/// Removes the subject in this process, or through the elevated helper (a UAC prompt) when the
/// plan needs administrator rights. `None`: the prompt was declined and nothing was changed.
#[tauri::command]
async fn apply(module: String, subject_id: String) -> Result<Option<Outcome>, String> {
    let module: Module = module.parse()?;
    blocking(move || {
        let plan = remediate::plan(module, &subject_id)?;
        // What the helper cannot remove either is refused here with the reason, without a prompt.
        if !plan.requires_elevation || !plan.available {
            return remediate::apply(module, &subject_id).map(Some);
        }
        elevated(client::apply(module, &subject_id))
    })
    .await
}

/// Plans each subject again from one fresh scan, in the order given, and says how many UAC
/// prompts removing them would show.
#[tauri::command]
async fn plan_many(
    module: String,
    subject_ids: Vec<String>,
) -> Result<(Vec<Result<Plan, String>>, usize), String> {
    let module: Module = module.parse()?;
    blocking(move || {
        let plans = remediate::plan_many(module, &subject_ids)?;
        let elevated: Vec<String> = (plans.iter().flatten())
            .filter(|plan| client::needs_helper(plan))
            .map(|plan| plan.subject_id.clone())
            .collect();
        let prompts = protocol::batches(module, &elevated).len();
        let plans = (plans.into_iter())
            .map(|plan| plan.map_err(|e| e.to_string()))
            .collect();
        Ok((plans, prompts))
    })
    .await
}

/// Plans each subject again, then removes them one after the other: in this process, or through
/// the elevated helper in batches, one UAC prompt each. One item per subject, in the order given.
#[tauri::command]
async fn apply_many(module: String, subject_ids: Vec<String>) -> Result<Vec<Item>, String> {
    let module: Module = module.parse()?;
    blocking(move || {
        let plans = remediate::plan_many(module, &subject_ids)?;
        client::apply_plans(module, &subject_ids, plans)
    })
    .await
}

#[tauri::command]
async fn history() -> Result<Vec<Record>, String> {
    blocking(remediate::history).await
}

/// The removals made with administrator rights, newest first, and how many older ones were left
/// out. Asks for administrator rights (a UAC prompt); `None` when that was declined.
#[tauri::command]
async fn history_elevated() -> Result<Option<(Vec<Record>, usize)>, String> {
    blocking(|| elevated(client::history())).await
}

/// Undoes a removal from this user's history, or else through the elevated helper (a UAC
/// prompt). `false`: the prompt was declined and nothing was changed.
#[tauri::command]
async fn undo(id: String) -> Result<bool, String> {
    blocking(move || {
        if !remediate::is_history_id(&id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{id:?} is not a history id"),
            ));
        }
        if remediate::history()?.iter().any(|record| record.id == id) {
            return remediate::undo(&id).map(|()| true);
        }
        Ok(elevated(client::undo(&id))?.is_some())
    })
    .await
}

/// Ignores the finding a fresh scan of `module` reports with this rule and subject id.
#[tauri::command]
async fn ignore_add(
    module: String,
    rule: String,
    subject_id: String,
    reason: String,
) -> Result<Ignored, String> {
    let module: Module = module.parse()?;
    blocking(move || {
        let finding = decruft_core::scan(module)?
            .into_iter()
            .find(|f| f.rule == rule && f.subject_id == subject_id)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "this finding is no longer reported; rescan the module",
                )
            })?;
        ignore::add(&finding, &reason).map(|entry| entry.ignored)
    })
    .await
}

#[tauri::command]
async fn ignore_remove(module: String, rule: String, subject_id: String) -> Result<(), String> {
    let module: Module = module.parse()?;
    let id = FindingId {
        module,
        rule,
        subject_id,
    };
    blocking(move || {
        if ignore::remove(&id)? {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "this finding is not on the ignore list",
            ))
        }
    })
    .await
}

#[tauri::command]
async fn baseline_show() -> Result<Option<Baseline>, String> {
    blocking(baseline::load).await
}

/// Scans the default modules and saves their findings as the baseline, replacing the previous
/// one; nothing is saved when a module cannot be scanned.
#[tauri::command]
async fn baseline_save() -> Result<Baseline, String> {
    blocking(|| {
        let modules = baseline::default_modules();
        let mut findings = Vec::new();
        for &module in &modules {
            let found = decruft_core::scan(module).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("{}: {error}; no baseline was saved", module.title()),
                )
            })?;
            findings.extend(found);
        }
        let baseline = Baseline::new(&modules, &findings);
        baseline::save(&baseline)?;
        Ok(baseline)
    })
    .await
}

/// Compares the baseline with a fresh scan of every module it covers, and says why the ignore
/// list cannot be read when it cannot.
#[tauri::command]
async fn diff() -> Result<(Diff, Option<String>), String> {
    blocking(|| {
        let baseline = baseline::load()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no baseline has been saved"))?;
        let (list, ignore_error) = ignore_list();
        Ok((baseline.diff(&[], &list, decruft_core::scan), ignore_error))
    })
    .await
}

/// The scheduled check and the last check that ran.
#[derive(Serialize)]
struct Schedule {
    /// `None` when no check is scheduled.
    task: Option<Task>,
    last: Option<LastCheck>,
    /// Why the last check cannot be read.
    last_error: Option<String>,
}

#[derive(Serialize)]
struct Task {
    /// `None` for an interval set outside Decruft.
    frequency: Option<Frequency>,
    /// Turned off in the Task Scheduler.
    enabled: bool,
    program: PathBuf,
    /// It runs another copy of Decruft than this one.
    elsewhere: bool,
    /// Programs running as the user can replace its program.
    writable: bool,
    /// Changed outside Decruft to run with full administrator rights or without the user.
    changed: bool,
}

fn schedule_now() -> io::Result<Schedule> {
    let this = std::env::current_exe()?;
    let task = schedule::status()?.map(|registered| {
        let definition = registered.definition;
        let program = definition.program.clone();
        Task {
            frequency: definition.frequency(),
            enabled: definition.enabled,
            elsewhere: !program.as_os_str().eq_ignore_ascii_case(this.as_os_str()),
            writable: install::check(&program).is_err(),
            changed: registered.highest || !registered.interactive,
            program,
        }
    });
    let (last, last_error) = match check::last() {
        Ok(last) => (last, None),
        Err(error) => (None, Some(error.to_string())),
    };
    Ok(Schedule {
        task,
        last,
        last_error,
    })
}

#[tauri::command]
async fn schedule_show() -> Result<Schedule, String> {
    blocking(schedule_now).await
}

/// Schedules this app's check, replacing an earlier one, or with `None` removes it. Scheduling
/// needs a saved baseline.
#[tauri::command]
async fn schedule_set(frequency: Option<Frequency>) -> Result<Schedule, String> {
    blocking(move || {
        match frequency {
            None => {
                schedule::disable()?;
            }
            Some(_) if baseline::load()?.is_none() => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no baseline has been saved",
                ));
            }
            Some(frequency) => {
                schedule::enable(frequency)?;
            }
        }
        schedule_now()
    })
    .await
}

/// Set when the app was started with `--changes`, as a click on the scheduled check's
/// notification starts it, or a later launch with it asked this app to come forward.
struct OpenChanges(AtomicBool);

/// Brings the window forward for a later launch, on Changes when it asked for them.
fn come_forward(app: &tauri::AppHandle, changes: bool) {
    if changes {
        app.state::<OpenChanges>().0.store(true, Ordering::Relaxed);
        let _ = app.emit("open-changes", ());
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Whether to open on Changes and compare: true once, for the first window that asks.
#[tauri::command]
fn open_changes(state: tauri::State<OpenChanges>) -> bool {
    state.0.swap(false, Ordering::Relaxed)
}

/// The helper's result, `None` when the UAC prompt was declined, with errors led by what they
/// mean for the system.
fn elevated<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    let error = match result {
        Ok(value) => return Ok(Some(value)),
        Err(e) if client::was_declined(&e) => return Ok(None),
        Err(e) => e,
    };
    // The client and the helper report these kinds only when nothing was changed. A refusal can
    // be for the helper's install location, a helper running as another user, or a safety check;
    // only its message tells which.
    let lead = match error.kind() {
        io::ErrorKind::NotFound => "Nothing was changed because it was not found",
        io::ErrorKind::InvalidInput => "Nothing was changed because Decruft does not do this",
        io::ErrorKind::PermissionDenied => "Nothing was changed because it was refused",
        _ => "Failed with administrator rights",
    };
    Err(io::Error::new(error.kind(), format!("{lead}: {error}")))
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let changes = match Launch::from_args(&args) {
        // The scheduled task's entry point: the release build has no console, so the check
        // flashes no window, and it exits before Tauri creates one.
        Launch::Check => std::process::exit(if check::run().is_ok() { 0 } else { 1 }),
        Launch::Window { changes } => changes,
    };
    // Without a running app to hand the launch to, this one runs on its own.
    let instance = match Instance::claim(changes) {
        Ok(None) => return,
        Ok(instance) => instance,
        Err(_) => None,
    };
    tauri::Builder::default()
        .manage(OpenChanges(AtomicBool::new(changes)))
        .setup(move |app| {
            if let Some(instance) = instance {
                let app = app.handle().clone();
                std::thread::spawn(move || {
                    while let Ok(changes) = instance.wait() {
                        come_forward(&app, changes);
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            scan,
            modules,
            plan,
            apply,
            plan_many,
            apply_many,
            history,
            history_elevated,
            undo,
            ignore_add,
            ignore_remove,
            baseline_show,
            baseline_save,
            diff,
            schedule_show,
            schedule_set,
            open_changes
        ])
        .run(tauri::generate_context!())
        .expect("failed to run Decruft");
}

#[cfg(test)]
mod tests {
    use decruft_core::schedule::{APP_ID, CHANGES_ARG, LAUNCH_URI};

    /// Notifications are shown under the id the installer puts on the Start menu shortcut, and a
    /// click opens the scheme the installer registers.
    #[test]
    fn the_installer_matches_the_notification() {
        let config = include_str!("../tauri.conf.json");
        assert!(config.contains(&format!(r#""identifier": "{APP_ID}""#)));
        assert!(config.contains(r#""fragmentPaths": ["wix/notifications.wxs"]"#));
        let fragment = include_str!("../wix/notifications.wxs");
        let scheme = LAUNCH_URI.split(':').next().unwrap();
        assert!(fragment.contains(&format!(r#"Key="Software\Classes\{scheme}""#)));
        // Nothing from the URI reaches the app: the command has no `%1`.
        assert!(fragment.contains(&format!(r#"decruft-app.exe&quot; {CHANGES_ARG}" />"#)));
        assert!(!fragment.contains("%1") && !fragment.contains("%*"));
        assert!(fragment.contains("System.AppUserModel.ToastActivatorCLSID"));
    }
}
