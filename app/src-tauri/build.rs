use tauri_build::{AppManifest, Attributes};

fn main() {
    // Declaring the commands makes them deny-by-default, so capabilities must grant each one.
    tauri_build::try_build(
        Attributes::new().app_manifest(AppManifest::new().commands(&[
            "scan",
            "modules",
            "plan",
            "apply",
            "plan_many",
            "apply_many",
            "history",
            "history_elevated",
            "undo",
            "ignore_add",
            "ignore_remove",
            "baseline_show",
            "baseline_save",
            "diff",
            "schedule_show",
            "schedule_set",
            "open_changes",
        ])),
    )
    .expect("tauri build script failed");
}
