mod mcp;

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use decruft_core::remediate::{self, Outcome, Plan, Record};
use decruft_core::review::baseline::{self, Baseline, Change, Diff};
use decruft_core::review::check::{self, LastCheck, Outcome as CheckOutcome};
use decruft_core::review::ignore::{self, IgnoreEntry, IgnoreList, Labelled};
use decruft_core::review::{Counts, FindingId};
use decruft_core::schedule::{self, CHECK_ARG, Frequency};
use decruft_core::{Finding, Module, Severity, human_bytes};
use decruft_helper::protocol::Item;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Audit-first hygiene tool for Windows
///
/// Scanning and planning only read. Nothing is removed until `apply ... --yes`, which plans the
/// removal again first. Deleted junk files and driver packages are gone for good; removed
/// registry entries and certificates are saved to the history and can be undone.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan with the given modules, or all of them; changes nothing
    ///
    /// Findings on the ignore list are still shown and counted: after the others, under
    /// "Ignored", with their reason.
    Scan {
        /// Module ids, as listed by `decruft modules`
        #[arg(value_name = "MODULE")]
        modules: Vec<Module>,
        /// Print findings as one JSON array; an ignored finding has an `ignored` object
        #[arg(long)]
        json: bool,
        /// Leave ignored findings out of the text; they are still counted
        #[arg(long, conflicts_with = "json")]
        hide_ignored: bool,
    },
    /// List the available modules
    Modules,
    /// Show what removing a finding's subject would do; changes nothing
    Plan {
        /// The finding's module
        module: Module,
        /// The id `scan` prints under a finding Decruft offers to remove
        subject_id: String,
    },
    /// Remove findings' subjects after planning them again
    ///
    /// Without --yes, only the plan is shown. A removal that needs administrator rights is
    /// carried out by the elevated helper behind a UAC prompt. Deleted junk files and driver
    /// packages are gone for good; removed registry entries and certificates can be undone with
    /// `decruft undo`.
    ///
    /// Several ids, or --all-of, remove one subject after the other, each recorded on its own;
    /// one that fails does not stop the others. Those that need administrator rights go to the
    /// helper in batches of up to 64, one UAC prompt per batch; once a prompt is declined, the
    /// rest is not attempted.
    Apply {
        /// The findings' module
        module: Module,
        /// The ids `scan` prints under findings Decruft offers to remove
        #[arg(
            value_name = "SUBJECT_ID",
            required_unless_present = "all_of",
            conflicts_with = "all_of"
        )]
        subject_ids: Vec<String>,
        /// Every subject a fresh scan reports removable under this rule, except those whose
        /// finding is on the ignore list
        #[arg(long, value_name = "RULE")]
        all_of: Option<String>,
        /// With --all-of, leave out this subject; can be repeated
        // `requires` alone is not enforced while SUBJECT_ID conflicts with --all-of.
        #[arg(
            long,
            value_name = "SUBJECT_ID",
            requires = "all_of",
            conflicts_with = "subject_ids"
        )]
        except: Vec<String>,
        /// Carry out the plan; without it the plan is only shown
        #[arg(long)]
        yes: bool,
    },
    /// List applied removals, newest first
    History {
        /// Also list removals made with administrator rights, read by the elevated helper (a UAC
        /// prompt)
        #[arg(long)]
        elevated: bool,
    },
    /// Restore what a removal deleted, if it can be undone
    ///
    /// A record in your own history is restored directly. Any other record id is passed to the
    /// elevated helper, behind a UAC prompt, which restores it only if its own history has it.
    Undo {
        /// A record id, as `decruft history` lists them
        id: String,
    },
    /// Accept findings, with a reason, so scans list them apart
    ///
    /// An ignored finding is only labelled: scans and diffs still show and count it, and it can
    /// still be removed.
    Ignore {
        #[command(subcommand)]
        command: IgnoreCommand,
    },
    /// Save or show the baseline that `diff` compares with
    Baseline {
        #[command(subcommand)]
        command: BaselineCommand,
    },
    /// Show what changed since the baseline; changes nothing
    ///
    /// Scans the modules the baseline covers, or the given ones, and lists new findings,
    /// resolved ones and changed severities. Exits with status 1 when a module could not be
    /// scanned or is not covered by the baseline.
    Diff {
        /// Module ids; by default, those the baseline covers
        #[arg(value_name = "MODULE")]
        modules: Vec<Module>,
        /// Print the differences as one JSON object
        #[arg(long)]
        json: bool,
        /// Exit with status 2 when there are new findings that are not ignored
        #[arg(long)]
        fail_on_new: bool,
    },
    /// Compare with the baseline in the background and show a notification when something is new
    ///
    /// A task in your own Task Scheduler runs the desktop app's windowless check, as you, only
    /// while you are signed in and never elevated. It compares with the baseline as `diff` does,
    /// notifies you of new findings that are not ignored and of raised severities, and records
    /// when it ran. It changes nothing and never updates the baseline.
    Schedule {
        #[command(subcommand)]
        command: ScheduleCommand,
    },
    /// Diagnostics for the elevated helper
    Helper {
        #[command(subcommand)]
        command: HelperCommand,
    },
    /// Serve the Model Context Protocol on stdin and stdout, so AI agents can audit this machine
    ///
    /// Read-only unless --allow-changes is given. Logs go to stderr.
    Mcp {
        /// Also offer the tools that change things: apply, undo, ignore_add, ignore_remove and
        /// baseline_save. Removals that need no administrator rights, such as junk files and
        /// per-user entries, then happen at the agent's request without any further prompt, and
        /// deleted junk files are gone for good. Removals that need administrator rights still
        /// stop at a UAC prompt.
        #[arg(long)]
        allow_changes: bool,
    },
}

#[derive(Subcommand)]
enum IgnoreCommand {
    /// Ignore a finding that a fresh scan of its module reports
    ///
    /// Find the finding's subject id and rule with `decruft scan <MODULE> --json`: they are its
    /// `subject_id` and `rule`.
    Add {
        /// The finding's module
        module: Module,
        /// The finding's subject id (`subject_id` in `scan --json`)
        subject_id: String,
        /// The finding's rule (`rule` in `scan --json`); needed when the subject has several
        /// findings
        #[arg(long)]
        rule: Option<String>,
        /// Why the finding is accepted, in one line
        #[arg(long)]
        reason: String,
    },
    /// Stop ignoring a finding
    Remove {
        /// The finding's module
        module: Module,
        /// The finding's subject id, as `ignore list` shows it
        subject_id: String,
        /// The finding's rule; needed when several entries have this subject
        #[arg(long)]
        rule: Option<String>,
    },
    /// List the ignored findings
    List,
}

#[derive(Subcommand)]
enum BaselineCommand {
    /// Scan the given modules, or all but junk, and save their findings as the baseline
    ///
    /// Replaces the previous baseline. Nothing is saved when a module cannot be scanned.
    Save {
        /// Module ids; by default every module except junk, whose findings come and go
        #[arg(value_name = "MODULE")]
        modules: Vec<Module>,
    },
    /// Show when the baseline was taken and what it covers
    Show,
}

#[derive(Subcommand)]
enum ScheduleCommand {
    /// Schedule the check, replacing an earlier one; needs a saved baseline
    ///
    /// The task runs `decruft-app.exe --check` from this program's own folder.
    Enable {
        /// Every day
        #[arg(long, conflicts_with = "weekly")]
        daily: bool,
        /// Every week, from a week after now (the default)
        #[arg(long)]
        weekly: bool,
    },
    /// Remove the scheduled check
    Disable,
    /// Show the scheduled check and the last check that ran
    Status,
}

#[derive(Subcommand)]
enum HelperCommand {
    /// Start the helper for one ping (a UAC prompt) and show whether it runs elevated
    Ping,
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Scan {
            modules,
            json,
            hide_ignored,
        } => scan(&modules, json, hide_ignored),
        Command::Modules => {
            for module in Module::ALL {
                println!("{:<10} {}", module.id(), module.title());
                println!("{:<10} {}", "", module.description());
            }
            ExitCode::SUCCESS
        }
        Command::Plan { module, subject_id } => {
            report(remediate::plan(module, &subject_id).map(|plan| {
                print_plan(&plan);
                println!("Dry run: nothing was changed.");
            }))
        }
        Command::Apply {
            module,
            subject_ids,
            all_of: None,
            yes,
            ..
        } if subject_ids.len() == 1 => apply_one(module, &subject_ids[0], yes),
        Command::Apply {
            module,
            subject_ids,
            all_of,
            except,
            yes,
        } => {
            let selected = match all_of {
                Some(rule) => select_all_of(module, &rule, &except),
                None => Ok(subject_ids),
            };
            match selected.and_then(|ids| apply_batch(module, &ids, yes)) {
                Ok(code) => code,
                Err(error) => report(Err(error)),
            }
        }
        Command::History { elevated } => report(history(elevated)),
        Command::Undo { id } => report(undo(&id).map(|()| println!("Restored {id}."))),
        Command::Ignore { command } => report(match command {
            IgnoreCommand::Add {
                module,
                subject_id,
                rule,
                reason,
            } => ignore_add(module, &subject_id, rule.as_deref(), &reason).map(
                |(severity, entry)| {
                    println!(
                        "Ignored [{severity:?}] {}.",
                        named(&entry.title, &entry.subject, &entry.id)
                    );
                    println!("Scans still show it, labelled ignored, and it can still be removed.");
                },
            ),
            IgnoreCommand::Remove {
                module,
                subject_id,
                rule,
            } => ignore_remove(module, &subject_id, rule.as_deref()).map(|entry| {
                println!(
                    "No longer ignored: {}.",
                    named(&entry.title, &entry.subject, &entry.id)
                );
            }),
            IgnoreCommand::List => list_ignored(),
        }),
        Command::Baseline {
            command: BaselineCommand::Save { modules },
        } => report(save_baseline(&modules).map(|baseline| {
            println!(
                "Saved a baseline of {} finding(s) in {}.",
                baseline.findings.len(),
                ids(&baseline.modules)
            );
        })),
        Command::Baseline {
            command: BaselineCommand::Show,
        } => report(show_baseline()),
        Command::Diff {
            modules,
            json,
            fail_on_new,
        } => diff(&modules, json, fail_on_new),
        Command::Schedule { command } => report(match command {
            ScheduleCommand::Enable { daily, .. } => schedule_enable(if daily {
                Frequency::Daily
            } else {
                Frequency::Weekly
            }),
            ScheduleCommand::Disable => schedule::disable().map(|removed| match removed {
                true => println!("The scheduled check was removed."),
                false => println!("There was no scheduled check."),
            }),
            ScheduleCommand::Status => schedule_status(),
        }),
        Command::Helper {
            command: HelperCommand::Ping,
        } => report(ping()),
        Command::Mcp { allow_changes } => mcp::serve(allow_changes),
    }
}

fn report(result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn print_plan(plan: &Plan) {
    println!(
        "{} ({} {})",
        plan.subject,
        plan.module.id(),
        plan.subject_id
    );
    println!("Plan: {}", plan.summary);
    for step in &plan.steps {
        println!("  {step}");
    }
    if let Some(bytes) = plan.reclaimable_bytes {
        println!("Frees about {}.", human_bytes(bytes));
    }
    println!("{}", undoable(plan.reversible));
    match (plan.requires_elevation, plan.available) {
        (true, true) => println!("Needs administrator rights: applying it shows a UAC prompt."),
        (true, false) => println!(
            "Needs administrator rights, which Decruft cannot use yet for this kind of item: \
             it cannot be applied."
        ),
        _ => {}
    }
}

fn apply_one(module: Module, subject_id: &str, yes: bool) -> ExitCode {
    if !yes {
        return report(remediate::plan(module, subject_id).and_then(|plan| {
            print_plan(&plan);
            let advice = match (plan.requires_elevation, plan.available) {
                (_, false) => "Decruft cannot remove this kind of item yet",
                (true, true) => "pass --yes to carry out this plan with administrator rights",
                (false, true) => "pass --yes to carry out this plan",
            };
            Err(io::Error::other(format!("nothing was changed; {advice}")))
        }));
    }
    match apply(module, subject_id) {
        Ok(outcome) => print_outcome(&outcome),
        Err(error) => report(Err(error)),
    }
}

/// Scans `module` and selects with [`all_of`], leaving out ignored findings.
fn select_all_of(module: Module, rule: &str, except: &[String]) -> io::Result<Vec<String>> {
    let ignore = ignore::load().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "the ignore list cannot be read, so --all-of cannot leave out ignored findings \
                 ({error}); name the subjects instead"
            ),
        )
    })?;
    let findings = ignore.annotate(decruft_core::scan(module)?);
    let (ids, ignored) = all_of(&findings, rule, except)?;
    if ignored > 0 {
        println!(
            "Left out {ignored} subject(s) whose `{rule}` finding is ignored; name them to \
             remove them."
        );
    }
    if ids.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no {} finding under `{rule}` is left to remove",
                module.id()
            ),
        ));
    }
    Ok(ids)
}

/// The subjects that `findings` report removable now under `rule`, in scan order, less `except`
/// and those whose finding under `rule` is ignored; and how many were left out as ignored. An
/// `except` that names nothing selected is refused, so that a mistyped id cannot let a removal
/// through.
fn all_of(
    findings: &[Labelled],
    rule: &str,
    except: &[String],
) -> io::Result<(Vec<String>, usize)> {
    let removable: Vec<&Labelled> = (findings.iter())
        .filter(|labelled| {
            let finding = &labelled.finding;
            finding.rule == rule
                && !finding.subject_id.is_empty()
                && finding.remediation.as_ref().is_some_and(|r| r.available)
        })
        .collect();
    let selected = |id: &String| removable.iter().any(|l| l.finding.subject_id == *id);
    if let Some(id) = except.iter().find(|id| !selected(id)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "--except `{id}` names no subject removable under `{rule}`; nothing was changed"
            ),
        ));
    }
    let (mut ids, mut ignored) = (Vec::new(), 0);
    for labelled in removable {
        let id = &labelled.finding.subject_id;
        if except.contains(id) || ids.contains(id) {
            continue;
        }
        if labelled.ignored.is_some() {
            ignored += 1;
        } else {
            ids.push(id.clone());
        }
    }
    Ok((ids, ignored))
}

/// Plans every subject again from one scan and prints the plan; with `yes`, removes them and
/// prints one line per subject.
fn apply_batch(module: Module, subject_ids: &[String], yes: bool) -> io::Result<ExitCode> {
    if let Some(id) = remediate::repeated(subject_ids) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{id}` is named more than once; nothing was changed"),
        ));
    }
    let plans = remediate::plan_many(module, subject_ids)?;
    print_batch_plan(&mut io::stdout(), module, subject_ids, &plans)?;
    if !yes {
        return Err(io::Error::other(
            "nothing was changed; pass --yes to carry out this plan",
        ));
    }
    let items = decruft_helper::client::apply_plans(module, subject_ids, plans)?;
    let removed_all = print_items(&mut io::stdout(), subject_ids, &items)?;
    Ok(if removed_all {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn print_batch_plan(
    out: &mut impl Write,
    module: Module,
    subject_ids: &[String],
    plans: &[io::Result<Plan>],
) -> io::Result<()> {
    writeln!(
        out,
        "Plan: {} subject(s) of {}",
        subject_ids.len(),
        module.id()
    )?;
    let mut removable = Vec::new();
    for (id, plan) in subject_ids.iter().zip(plans) {
        match plan {
            Ok(plan) if plan.available => {
                let mut notes = vec![if plan.reversible {
                    "can be undone"
                } else {
                    "permanent"
                }];
                if plan.requires_elevation {
                    notes.push("administrator");
                }
                let size = plan.reclaimable_bytes.map(human_bytes);
                notes.extend(size.as_deref());
                writeln!(out, "  {} ({id}) [{}]", plan.subject, notes.join(", "))?;
                removable.push(plan);
            }
            Ok(_) => writeln!(
                out,
                "  not removable: {id}: needs administrator rights, which Decruft cannot use yet \
                 for this kind of item"
            )?,
            Err(error) => writeln!(out, "  skipped: {error}")?,
        }
    }
    let undoable = removable.iter().filter(|plan| plan.reversible).count();
    let bytes: u64 = removable
        .iter()
        .filter_map(|plan| plan.reclaimable_bytes)
        .sum();
    write!(
        out,
        "{} to remove: {undoable} can be undone, {} permanent",
        removable.len(),
        removable.len() - undoable
    )?;
    if bytes > 0 {
        write!(out, "; frees about {}", human_bytes(bytes))?;
    }
    writeln!(out, ".")?;
    let elevated: Vec<String> = (removable.iter())
        .filter(|plan| decruft_helper::client::needs_helper(plan))
        .map(|plan| plan.subject_id.clone())
        .collect();
    if !elevated.is_empty() {
        let prompts = decruft_helper::protocol::batches(module, &elevated).len();
        writeln!(
            out,
            "{} need administrator rights: {prompts} UAC prompt(s), each for up to {} of them.",
            elevated.len(),
            decruft_helper::protocol::MAX_BATCH
        )?;
    }
    Ok(())
}

/// One line per subject and a summary; whether every subject was removed in full.
fn print_items(out: &mut impl Write, subject_ids: &[String], items: &[Item]) -> io::Result<bool> {
    let (mut removed, mut failed, mut skipped, mut not_attempted, mut freed) = (0, 0, 0, 0, 0);
    let mut partly = false;
    for (id, item) in subject_ids.iter().zip(items) {
        match item {
            Item::Removed {
                record,
                freed_bytes,
                reversible,
                errors,
            } => {
                removed += 1;
                freed += freed_bytes.unwrap_or_default();
                let mut notes = vec![if *reversible {
                    format!("undo with `decruft undo {record}`")
                } else {
                    format!("recorded as {record}, permanent")
                }];
                notes.extend(freed_bytes.map(|bytes| format!("freed {}", human_bytes(bytes))));
                if *errors > 0 {
                    partly = true;
                    notes.push(format!(
                        "{errors} thing(s) in it not removed, see `decruft history`"
                    ));
                }
                writeln!(out, "removed        {id} ({})", notes.join("; "))?;
            }
            Item::Skipped { message, .. } => {
                skipped += 1;
                writeln!(out, "skipped        {id}: {message}")?;
            }
            Item::Failed { record, message } => {
                failed += 1;
                let recorded = record
                    .as_ref()
                    .map(|record| format!(" (recorded as {record})"))
                    .unwrap_or_default();
                writeln!(out, "failed         {id}: {message}{recorded}")?;
            }
            Item::NotAttempted { declined } => {
                not_attempted += 1;
                let why = if *declined {
                    "administrator approval was declined; nothing was changed"
                } else {
                    "an earlier batch failed; nothing was changed"
                };
                writeln!(out, "not attempted  {id}: {why}")?;
            }
        }
    }
    write!(
        out,
        "Removed {removed} of {}; {failed} failed, {skipped} skipped, {not_attempted} not attempted.",
        subject_ids.len()
    )?;
    if freed > 0 {
        write!(out, " Freed {}.", human_bytes(freed))?;
    }
    writeln!(out)?;
    Ok(removed == subject_ids.len() && !partly)
}

/// Removes the subject in this process, or through the elevated helper when the removal needs
/// administrator rights; planning first, unelevated, decides which.
fn apply(module: Module, subject_id: &str) -> io::Result<Outcome> {
    apply_planned(&remediate::plan(module, subject_id)?)
}

/// [`apply`] with the plan already made; the removal still plans again before it acts.
fn apply_planned(plan: &Plan) -> io::Result<Outcome> {
    // What the helper cannot remove either is refused here with the reason, without a prompt.
    if !plan.requires_elevation || !plan.available {
        return remediate::apply(plan.module, &plan.subject_id);
    }
    decruft_helper::client::apply(plan.module, &plan.subject_id)
}

/// Undoes a removal from this user's history, or else asks the elevated helper, which only
/// knows removals it made itself.
fn undo(id: &str) -> io::Result<()> {
    if !remediate::is_history_id(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{id:?} is not a history id; `decruft history` lists them"),
        ));
    }
    if remediate::history()?.iter().any(|record| record.id == id) {
        return remediate::undo(id);
    }
    decruft_helper::client::undo(id)
}

fn history(elevated: bool) -> io::Result<()> {
    print_history(&remediate::history()?);
    if elevated {
        let (records, omitted) = decruft_helper::client::history()?;
        println!();
        println!("Made with administrator rights:");
        print_history(&records);
        if omitted > 0 {
            println!("… and {omitted} older removal(s) not shown");
        }
    }
    Ok(())
}

fn undoable(reversible: bool) -> &'static str {
    if reversible {
        "Can be undone with `decruft undo`."
    } else {
        "Permanent: this cannot be undone."
    }
}

fn print_outcome(outcome: &Outcome) -> ExitCode {
    println!("Done: {}", outcome.summary);
    if let Some(bytes) = outcome.freed_bytes {
        println!("Freed {}.", human_bytes(bytes));
    }
    print_errors(&outcome.errors);
    if outcome.reversible {
        println!("Undo with `decruft undo {}`.", outcome.id);
    } else {
        println!("Recorded as {}; this cannot be undone.", outcome.id);
    }
    if outcome.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn print_errors(errors: &[String]) {
    if !errors.is_empty() {
        println!("Not removed:");
        for error in errors {
            println!("  {error}");
        }
    }
}

fn print_history(records: &[Record]) {
    if records.is_empty() {
        println!("no removals");
    }
    for record in records {
        let state = if record.undone {
            "undone"
        } else if record.reversible {
            "can be undone"
        } else {
            "permanent"
        };
        let freed = record
            .freed_bytes
            .map(|bytes| format!(", freed {}", human_bytes(bytes)))
            .unwrap_or_default();
        println!(
            "{}  {}  {}: {}",
            record.id,
            record.module.id(),
            record.subject,
            record.summary
        );
        println!("    {} ({state}{freed})", record.subject_id);
        print_errors(&record.errors);
    }
}

fn ping() -> io::Result<()> {
    let pong = decruft_helper::client::ping()?;
    println!("helper {} (elevated: {})", pong.version, pong.elevated);
    Ok(())
}

/// `requested` without repetitions, or `default` when nothing is requested.
fn unique(requested: &[Module], default: &[Module]) -> Vec<Module> {
    let requested = if requested.is_empty() {
        default
    } else {
        requested
    };
    let mut modules = Vec::new();
    for &module in requested {
        if !modules.contains(&module) {
            modules.push(module);
        }
    }
    modules
}

/// The ignore list, or an empty one when it cannot be read: findings are then shown unlabelled,
/// never left out, and [`warn_unreadable`] says why.
fn or_empty(ignore: &io::Result<IgnoreList>) -> &IgnoreList {
    static EMPTY: IgnoreList = IgnoreList {
        entries: Vec::new(),
    };
    ignore.as_ref().unwrap_or(&EMPTY)
}

fn warn_unreadable(ignore: &io::Result<IgnoreList>) {
    if let Err(error) = ignore {
        eprintln!(
            "warning: the ignore list cannot be read, so no finding is labelled ignored: {error}"
        );
    }
}

fn scan(requested: &[Module], json: bool, hide_ignored: bool) -> ExitCode {
    let modules = unique(requested, &Module::ALL);
    let ignore = ignore::load();
    let mut all = Vec::new();
    let mut failed = false;
    for (i, &module) in modules.iter().enumerate() {
        let result = decruft_core::scan(module).map(|found| or_empty(&ignore).annotate(found));
        if json {
            match result {
                Ok(findings) => all.extend(findings),
                Err(error) => {
                    eprintln!("error: {}: {error}", module.id());
                    failed = true;
                }
            }
            continue;
        }
        if i > 0 {
            println!();
        }
        println!("== {} ({}) ==", module.title(), module.id());
        match result {
            Ok(findings) => print_text(&mut io::stdout(), &findings, hide_ignored)
                .expect("failed printing to stdout"),
            Err(error) => {
                println!("error: {error}");
                failed = true;
            }
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&all).expect("findings serialize")
        );
    }
    warn_unreadable(&ignore);
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Findings printed as one line. Removable ones stay apart: each needs its own id to be planned.
fn line(labelled: &Labelled) -> (&str, Severity, &str, &str, Option<&str>, Option<&str>) {
    let f = &labelled.finding;
    let id = f.remediation.as_ref().map(|_| f.subject_id.as_str());
    let reason = labelled.ignored.as_ref().map(|i| i.reason.as_str());
    (f.rule, f.severity, &f.title, &f.subject, id, reason)
}

fn print_text(out: &mut impl Write, findings: &[Labelled], hide_ignored: bool) -> io::Result<()> {
    if findings.is_empty() {
        return writeln!(out, "no findings");
    }
    let (ignored, shown): (Vec<_>, Vec<_>) = findings.iter().partition(|f| f.ignored.is_some());
    print_lines(out, &shown)?;
    if !ignored.is_empty() && !hide_ignored {
        writeln!(out, "-- Ignored --")?;
        print_lines(out, &ignored)?;
    }
    let counts: Counts = findings
        .iter()
        .map(|f| (f.finding.severity, f.ignored.is_some()))
        .collect();
    writeln!(
        out,
        "{} finding(s){}",
        counts.total,
        ignored_note(&counts, hide_ignored)
    )?;
    let (reclaimable, partial) = reclaimable(findings.iter().map(|labelled| &labelled.finding));
    if let Some(bytes) = reclaimable {
        let at_least = if partial { "at least " } else { "" };
        writeln!(out, "{at_least}{} reclaimable", human_bytes(bytes))?;
    }
    Ok(())
}

/// The space removing the findings' subjects would free, if any is known, and whether it was
/// only partly measured.
fn reclaimable<'a>(findings: impl Iterator<Item = &'a Finding> + Clone) -> (Option<u64>, bool) {
    // Folders that could not be read fully were measured only in part.
    let partial = (findings.clone()).any(|f| f.evidence["needs_elevation"] == true);
    // Several findings can be about the same thing, whose space must only be counted once.
    let mut counted = HashSet::new();
    let bytes = findings
        .filter(|f| f.reclaimable_bytes.is_some())
        .filter(|f| f.subject_id.is_empty() || counted.insert(&f.subject_id))
        .filter_map(|f| f.reclaimable_bytes)
        .reduce(|a, b| a + b);
    (bytes, partial)
}

/// The fewest findings of one rule that only inform (info, nothing to remove, not ignored) to be
/// gathered under the rule's title with their subjects alone, as the app's module view does.
const GATHER_AT: usize = 10;

fn print_lines(out: &mut impl Write, findings: &[&Labelled]) -> io::Result<()> {
    let mut lines: Vec<(&Labelled, usize)> = Vec::new();
    for &labelled in findings {
        match lines
            .iter_mut()
            .find(|(seen, _)| line(seen) == line(labelled))
        {
            Some((_, count)) => *count += 1,
            None => lines.push((labelled, 1)),
        }
    }
    let informs = |l: &Labelled| {
        let f = &l.finding;
        f.severity == Severity::Info && f.remediation.is_none() && l.ignored.is_none()
    };
    let mut per_rule: HashMap<&str, usize> = HashMap::new();
    for (labelled, count) in lines.iter().filter(|(l, _)| informs(l)) {
        *per_rule.entry(labelled.finding.rule).or_default() += count;
    }
    let gathered = |l: &Labelled| informs(l) && per_rule[l.finding.rule] >= GATHER_AT;
    let times = |count: usize| match count {
        1 => String::new(),
        count => format!(" ×{count}"),
    };
    let mut done = HashSet::new();
    for &(labelled, count) in &lines {
        let finding = &labelled.finding;
        if gathered(labelled) {
            if done.insert(finding.rule) {
                let rule = finding.rule;
                let members: Vec<_> = (lines.iter())
                    .filter(|(l, _)| gathered(l) && l.finding.rule == rule)
                    .collect();
                let total = members.iter().map(|(_, count)| count).sum();
                writeln!(
                    out,
                    "[Info] {}{} ({rule}; details with --json)",
                    finding.title,
                    times(total)
                )?;
                for (member, count) in members {
                    writeln!(out, "    {}{}", member.finding.subject, times(*count))?;
                }
            }
            continue;
        }
        let subject = if finding.subject_id.is_empty() {
            String::new()
        } else {
            format!(": {}", finding.subject)
        };
        let count = times(count);
        let removable = match &finding.remediation {
            Some(r) if !r.available => " [removal needs administrator rights, not supported yet]",
            Some(r) if r.requires_elevation => " [removable with administrator approval]",
            Some(_) => " [removable]",
            None => "",
        };
        writeln!(
            out,
            "[{:?}] {}{subject}{count}{removable}\n    {}",
            finding.severity, finding.title, finding.detail
        )?;
        if !removable.is_empty() {
            writeln!(out, "    id: {}", finding.subject_id)?;
        }
        if let Some(ignored) = &labelled.ignored {
            writeln!(
                out,
                "    ignored on {}: {}",
                ignored.added.date(),
                ignored.reason
            )?;
        }
    }
    Ok(())
}

/// ` (2 of them ignored: 1 High, 1 Low)`, or nothing when none is ignored.
fn ignored_note(counts: &Counts, hidden: bool) -> String {
    if counts.ignored.is_empty() {
        return String::new();
    }
    let by_severity: Vec<_> = counts
        .ignored
        .iter()
        .rev()
        .map(|(severity, count)| format!("{count} {severity:?}"))
        .collect();
    let hidden = if hidden { " and not shown" } else { "" };
    format!(
        " ({} of them ignored{hidden}: {})",
        counts.ignored_total(),
        by_severity.join(", ")
    )
}

/// `Title: subject (module rule)`, as findings are named outside a scan.
fn named(title: &str, subject: &str, id: &FindingId) -> String {
    let subject = if id.subject_id.is_empty() {
        String::new()
    } else {
        format!(": {subject}")
    };
    format!("{title}{subject} ({} {})", id.module.id(), id.rule)
}

fn timestamp(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_else(|_| time.to_string())
}

fn ids(modules: &[Module]) -> String {
    if modules.is_empty() {
        return "none".into();
    }
    let ids: Vec<_> = modules.iter().map(|module| module.id()).collect();
    ids.join(", ")
}

/// The item that `rule` names among those about one subject; without `rule`, the only one.
fn pick<T>(
    mut items: Vec<T>,
    rule: Option<&str>,
    rule_of: impl Fn(&T) -> &str,
    describe: impl Fn(&T) -> String,
) -> io::Result<T> {
    let found = match rule {
        Some(rule) => items.iter().position(|item| rule_of(item) == rule),
        None => (items.len() == 1).then_some(0),
    };
    if let Some(i) = found {
        return Ok(items.swap_remove(i));
    }
    let problem = match rule {
        Some(rule) => format!("this subject has nothing with the rule `{rule}`, only"),
        None => "this subject has several; choose one with --rule".into(),
    };
    let listed: String = items
        .iter()
        .map(|item| format!("\n  {}", describe(item)))
        .collect();
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{problem}:{listed}"),
    ))
}

/// Ignores a finding that a fresh scan reports, so that nothing is ignored blind. Returns the
/// finding's severity and the new entry.
fn ignore_add(
    module: Module,
    subject_id: &str,
    rule: Option<&str>,
    reason: &str,
) -> io::Result<(Severity, IgnoreEntry)> {
    let findings: Vec<Finding> = decruft_core::scan(module)?
        .into_iter()
        .filter(|finding| finding.subject_id == subject_id)
        .collect();
    if findings.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no {0} finding has the subject id `{subject_id}`; `decruft scan {0} --json` lists them",
                module.id()
            ),
        ));
    }
    let finding = pick(
        findings,
        rule,
        |finding| finding.rule,
        |finding| {
            format!(
                "{}  [{:?}] {}",
                finding.rule, finding.severity, finding.title
            )
        },
    )?;
    Ok((finding.severity, ignore::add(&finding, reason)?))
}

/// Stops ignoring a finding; returns the entry removed.
fn ignore_remove(module: Module, subject_id: &str, rule: Option<&str>) -> io::Result<IgnoreEntry> {
    let list = ignore::load()?;
    let entries: Vec<_> = list
        .entries
        .iter()
        .filter(|entry| entry.id.module == module && entry.id.subject_id == subject_id)
        .collect();
    if entries.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "the ignore list has no {} entry with the subject id `{subject_id}`",
                module.id()
            ),
        ));
    }
    let entry = pick(
        entries,
        rule,
        |entry| entry.id.rule.as_str(),
        |entry| format!("{}  {}", entry.id.rule, entry.title),
    )?
    .clone();
    ignore::remove(&entry.id)?;
    Ok(entry)
}

fn list_ignored() -> io::Result<()> {
    let list = ignore::load()?;
    if list.entries.is_empty() {
        println!("no ignored findings");
    }
    for entry in &list.entries {
        println!("{}", named(&entry.title, &entry.subject, &entry.id));
        if !entry.id.subject_id.is_empty() {
            println!("    id: {}", entry.id.subject_id);
        }
        println!(
            "    ignored {}: {}",
            timestamp(entry.ignored.added),
            entry.ignored.reason
        );
    }
    Ok(())
}

/// Scans the given modules, or all but junk, and saves their findings as the baseline.
fn save_baseline(requested: &[Module]) -> io::Result<Baseline> {
    let modules = unique(requested, &baseline::default_modules());
    let mut findings = Vec::new();
    for &module in &modules {
        let found = decruft_core::scan(module).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("{}: {error}; no baseline was saved", module.id()),
            )
        })?;
        findings.extend(found);
    }
    let baseline = Baseline::new(&modules, &findings);
    baseline::save(&baseline)?;
    Ok(baseline)
}

/// The baseline's findings counted per module it covers, ignored ones by severity.
fn baseline_counts(baseline: &Baseline, ignore: &IgnoreList) -> Vec<(Module, Counts)> {
    (baseline.modules.iter())
        .map(|&module| {
            let counts = (baseline.findings.iter())
                .filter(|finding| finding.id.module == module)
                .map(|f| (f.severity, ignore.get(&f.id).is_some()))
                .collect();
            (module, counts)
        })
        .collect()
}

fn show_baseline() -> io::Result<()> {
    let Some(baseline) = baseline::load()? else {
        println!("no baseline saved; `decruft baseline save` saves one");
        return Ok(());
    };
    let ignore = ignore::load();
    println!("Taken {}", timestamp(baseline.taken));
    for (module, counts) in baseline_counts(&baseline, or_empty(&ignore)) {
        println!(
            "{:<10} {} finding(s){}",
            module.id(),
            counts.total,
            ignored_note(&counts, false)
        );
    }
    let lacking = baseline.not_covered();
    if !lacking.is_empty() {
        println!("note: {}", not_covered(&lacking));
    }
    warn_unreadable(&ignore);
    Ok(())
}

/// What a consumer of the baseline says about modules it does not cover.
fn not_covered(modules: &[Module]) -> String {
    format!(
        "not covered by this baseline: {}; save a new baseline to include them",
        ids(modules)
    )
}

fn schedule_enable(frequency: Frequency) -> io::Result<()> {
    if baseline::load()?.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no baseline saved, so the check would have nothing to compare with; \
             `decruft baseline save` saves one",
        ));
    }
    let app = schedule::enable(frequency)?;
    println!(
        "Scheduled a {} check: `\"{}\" {CHECK_ARG}` runs as you, only while you are signed in, \
         without administrator rights. It notifies you of what is new since the baseline and \
         changes nothing.",
        how_often(Some(frequency), 0),
        app.display()
    );
    warn_if_writable(&app);
    Ok(())
}

fn how_often(frequency: Option<Frequency>, every_days: i16) -> String {
    match frequency {
        Some(Frequency::Daily) => "daily".into(),
        Some(Frequency::Weekly) => "weekly".into(),
        None => format!("every {every_days} days"),
    }
}

/// The scheduled program runs at every check: if programs running as the user can replace it,
/// the task is theirs to use.
fn warn_if_writable(program: &Path) {
    if decruft_helper::install::check(program).is_err() {
        eprintln!(
            "warning: {} is in a folder that programs running as you can change, and whatever \
             replaces it there runs at every check. Install Decruft, which puts it under Program \
             Files, before relying on the schedule.",
            program.display()
        );
    }
}

fn schedule_status() -> io::Result<()> {
    match schedule::status()? {
        None => println!("No scheduled check; `decruft schedule enable` sets one up."),
        Some(task) => {
            let definition = &task.definition;
            println!(
                "Scheduled check, {}{}: `\"{}\" {}`",
                how_often(definition.frequency(), definition.every_days),
                if definition.enabled { "" } else { ", disabled" },
                definition.program.display(),
                definition.arguments
            );
            if task.highest || !task.interactive {
                eprintln!(
                    "warning: the task was changed outside Decruft to run {}; turn the scheduled \
                     check off and on again",
                    if task.highest {
                        "with full administrator rights"
                    } else {
                        "when you are not signed in"
                    }
                );
            }
            let here = schedule::app_beside(&std::env::current_exe()?);
            if !(definition.program.as_os_str()).eq_ignore_ascii_case(here.as_os_str()) {
                println!("It runs another copy of Decruft than {}.", here.display());
            }
            warn_if_writable(&definition.program);
        }
    }
    match check::last()? {
        None => println!("No check has run yet."),
        Some(last) => println!(
            "Last check {}: {}",
            timestamp(last.checked),
            last_outcome(&last)
        ),
    }
    Ok(())
}

/// The last check's outcome; its text comes from a file any program running as the user can
/// write, so it is escaped.
fn last_outcome(last: &LastCheck) -> String {
    let mut text = match &last.outcome {
        CheckOutcome::NoBaseline => "no baseline saved, nothing compared".to_string(),
        CheckOutcome::NothingNew => "nothing new".to_string(),
        CheckOutcome::Changed { count, highest } => {
            format!("{count} new or more severe finding(s), the most severe {highest:?}")
        }
        CheckOutcome::Failed { error } => format!("failed: {}", decruft_core::clean(error, 500)),
    };
    if !last.not_compared.is_empty() {
        text += &format!("; not compared: {}", ids(&last.not_compared));
    }
    if !last.not_covered.is_empty() {
        text += &format!("; {}", not_covered(&last.not_covered));
    }
    if let Some(error) = &last.notify_error {
        text += &format!(
            "; the notification was not shown: {}",
            decruft_core::clean(error, 500)
        );
    }
    text
}

/// Compares the saved baseline with a fresh scan of `requested`, or of the modules it covers;
/// `None` when no baseline is saved.
fn diff_now(requested: &[Module]) -> io::Result<Option<Diff>> {
    let Some(baseline) = baseline::load()? else {
        return Ok(None);
    };
    let ignore = ignore::load();
    let diff = baseline.diff(requested, or_empty(&ignore), decruft_core::scan);
    warn_unreadable(&ignore);
    Ok(Some(diff))
}

fn diff(requested: &[Module], json: bool, fail_on_new: bool) -> ExitCode {
    let diff = match diff_now(requested) {
        Ok(Some(diff)) => diff,
        Ok(None) => {
            return report(Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no baseline saved; `decruft baseline save` saves one",
            )));
        }
        Err(error) => return report(Err(error)),
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&diff).expect("a diff serializes")
        );
    } else {
        print_diff(&diff);
    }
    ExitCode::from(exit_status(&diff, !requested.is_empty(), fail_on_new))
}

/// 2 with `fail_on_new` when a new finding is not ignored; otherwise 1 when a module could not
/// be scanned or, when modules were `named`, one of them is not covered. A default module the
/// baseline lacks is only reported.
fn exit_status(diff: &Diff, named: bool, fail_on_new: bool) -> u8 {
    if fail_on_new && diff.new.iter().any(|change| change.ignored.is_none()) {
        2
    } else if !diff.unknown.is_empty() || (named && !diff.not_covered.is_empty()) {
        1
    } else {
        0
    }
}

fn print_diff(diff: &Diff) {
    println!(
        "Compared with the baseline taken {}: {}",
        timestamp(diff.baseline_taken),
        ids(&diff.compared)
    );
    let sections = [
        ("New", &diff.new),
        ("Resolved", &diff.resolved),
        ("Severity changed", &diff.severity_changed),
    ];
    for (heading, changes) in sections {
        if !changes.is_empty() {
            println!();
            println!("-- {heading} --");
            for change in changes {
                println!("{}", change_line(change));
            }
        }
    }
    if !diff.unknown.is_empty() {
        println!();
        println!("-- Unknown --");
        for unknown in &diff.unknown {
            println!(
                "{}: could not be scanned, so its {} baseline finding(s) were not compared: {}",
                unknown.module.id(),
                unknown.baseline_findings,
                unknown.error
            );
        }
    }
    if !diff.not_covered.is_empty() {
        println!();
        println!("note: {}", not_covered(&diff.not_covered));
    }
    println!();
    println!("{}", diff_summary(diff));
}

fn change_line(change: &Change) -> String {
    let severity = match change.baseline_severity {
        Some(was) => format!("{was:?} → {:?}", change.severity),
        None => format!("{:?}", change.severity),
    };
    let ignored = match &change.ignored {
        Some(ignored) => format!(" [ignored: {}]", ignored.reason),
        None => String::new(),
    };
    format!(
        "[{severity}] {}{ignored}",
        named(&change.title, &change.subject, &change.id)
    )
}

fn change_counts(changes: &[Change]) -> Counts {
    (changes.iter())
        .map(|change| (change.severity, change.ignored.is_some()))
        .collect()
}

fn diff_summary(diff: &Diff) -> String {
    let part = |label: &str, counts: &Counts| {
        format!("{} {label}{}", counts.total, ignored_note(counts, false))
    };
    let mut summary = [
        part("new", &change_counts(&diff.new)),
        part("resolved", &change_counts(&diff.resolved)),
        part("severity changed", &change_counts(&diff.severity_changed)),
        part("unchanged", &diff.unchanged),
    ]
    .join(", ");
    let skipped: Vec<_> = diff
        .unknown
        .iter()
        .map(|unknown| unknown.module)
        .chain(diff.not_covered.iter().copied())
        .collect();
    if !skipped.is_empty() {
        summary += &format!("; not compared: {}", ids(&skipped));
    }
    summary
}

#[cfg(test)]
mod tests {
    use std::io;

    use decruft_core::review::baseline::Baseline;
    use decruft_core::review::ignore::{IgnoreEntry, IgnoreList, Ignored};
    use decruft_core::{Finding, Module, Remediation, Severity};
    use serde_json::json;
    use time::macros::datetime;

    use clap::Parser;
    use decruft_core::remediate::Plan;
    use decruft_helper::protocol::{ErrorKind, Item};

    use super::{
        CheckOutcome, Cli, Command, GATHER_AT, LastCheck, ScheduleCommand, all_of, exit_status,
        last_outcome, or_empty, pick, print_batch_plan, print_items, print_text,
    };

    fn finding(rule: &'static str, subject_id: &str, severity: Severity) -> Finding {
        Finding {
            module: Module::Certs,
            rule,
            severity,
            title: format!("Title {rule}"),
            subject: format!("Subject {subject_id}"),
            subject_id: subject_id.into(),
            detail: "Detail".into(),
            reclaimable_bytes: None,
            remediation: None,
            evidence: json!({}),
        }
    }

    fn ignoring(findings: &[&Finding]) -> IgnoreList {
        IgnoreList {
            entries: findings
                .iter()
                .map(|f| IgnoreEntry {
                    id: f.id(),
                    subject: f.subject.clone(),
                    title: f.title.clone(),
                    ignored: Ignored {
                        reason: "Accepted".into(),
                        added: datetime!(2026-12-10 12:00 UTC),
                    },
                })
                .collect(),
        }
    }

    fn text(findings: Vec<Finding>, ignore: &io::Result<IgnoreList>, hide: bool) -> String {
        let mut out = Vec::new();
        print_text(&mut out, &or_empty(ignore).annotate(findings), hide).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn without_ignored_findings_the_text_is_as_before() {
        let mut removable = finding("b", "2", Severity::Low);
        removable.remediation = Some(Remediation {
            summary: "Remove".into(),
            requires_elevation: false,
            available: true,
            reversible: true,
        });
        let findings = vec![finding("a", "1", Severity::High), removable];
        assert_eq!(
            text(findings, &Ok(IgnoreList::default()), false),
            "[High] Title a: Subject 1\n    Detail\n\
             [Low] Title b: Subject 2 [removable]\n    Detail\n    id: 2\n\
             2 finding(s)\n"
        );
    }

    #[test]
    fn many_informational_findings_of_a_rule_are_gathered() {
        let mut removable = finding("inv", "r", Severity::Info);
        removable.remediation = Some(Remediation {
            summary: "Remove".into(),
            requires_elevation: false,
            available: true,
            reversible: true,
        });
        let ignored = finding("inv", "i", Severity::Info);
        let mut findings = vec![finding("inv", "medium", Severity::Medium)];
        findings.extend((0..GATHER_AT).map(|i| finding("inv", &i.to_string(), Severity::Info)));
        findings.extend((1..GATHER_AT).map(|i| finding("few", &format!("f{i}"), Severity::Info)));
        findings.extend([removable, ignored.clone()]);

        let gathered: String = (0..GATHER_AT)
            .map(|i| format!("    Subject {i}\n"))
            .collect();
        let few: String = (1..GATHER_AT)
            .map(|i| format!("[Info] Title few: Subject f{i}\n    Detail\n"))
            .collect();
        assert_eq!(
            text(findings, &Ok(ignoring(&[&ignored])), false),
            format!(
                "[Medium] Title inv: Subject medium\n    Detail\n\
                 [Info] Title inv ×{GATHER_AT} (inv; details with --json)\n{gathered}{few}\
                 [Info] Title inv: Subject r [removable]\n    Detail\n    id: r\n\
                 -- Ignored --\n\
                 [Info] Title inv: Subject i\n    Detail\n    ignored on 2026-12-10: Accepted\n\
                 {} finding(s) (1 of them ignored: 1 Info)\n",
                2 * GATHER_AT + 2
            )
        );
    }

    #[test]
    fn ignored_findings_are_shown_last_and_always_counted() {
        let high = finding("a", "1", Severity::High);
        let low = finding("b", "2", Severity::Low);
        let ignore = Ok(ignoring(&[&high]));
        let findings = vec![high, low];

        assert_eq!(
            text(findings.clone(), &ignore, false),
            "[Low] Title b: Subject 2\n    Detail\n\
             -- Ignored --\n\
             [High] Title a: Subject 1\n    Detail\n    ignored on 2026-12-10: Accepted\n\
             2 finding(s) (1 of them ignored: 1 High)\n"
        );
        assert_eq!(
            text(findings, &ignore, true),
            "[Low] Title b: Subject 2\n    Detail\n\
             2 finding(s) (1 of them ignored and not shown: 1 High)\n"
        );
    }

    #[test]
    fn an_unreadable_ignore_list_leaves_every_finding_shown_unlabelled() {
        let findings = vec![
            finding("a", "1", Severity::High),
            finding("b", "2", Severity::Low),
        ];
        let unreadable = Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt"));
        let text = text(findings, &unreadable, true);
        assert!(
            text.contains("Subject 1") && text.contains("Subject 2"),
            "{text}"
        );
        assert!(text.ends_with("\n2 finding(s)\n"), "{text}");
    }

    #[test]
    fn a_rule_is_needed_only_when_a_subject_has_several_findings() {
        fn rule(f: &Finding) -> &str {
            f.rule
        }
        let describe = |f: &Finding| f.rule.to_string();
        let one = vec![finding("a", "1", Severity::Low)];
        assert_eq!(pick(one.clone(), None, rule, describe).unwrap().rule, "a");
        assert!(pick(one, Some("b"), rule, describe).is_err());

        let two = vec![
            finding("a", "1", Severity::Low),
            finding("b", "1", Severity::Low),
        ];
        let error = pick(two.clone(), None, rule, describe).unwrap_err();
        assert!(error.to_string().ends_with("--rule:\n  a\n  b"), "{error}");
        assert_eq!(pick(two, Some("b"), rule, describe).unwrap().rule, "b");
    }

    fn removable(rule: &'static str, subject_id: &str, available: bool) -> Finding {
        Finding {
            remediation: Some(Remediation {
                summary: "Remove".into(),
                requires_elevation: true,
                available,
                reversible: false,
            }),
            ..finding(rule, subject_id, Severity::Low)
        }
    }

    #[test]
    fn all_of_selects_the_removable_subjects_of_one_rule_less_the_excepted_and_ignored() {
        let rule = "driver.package.superseded";
        let ignored = removable(rule, "oem5.inf", true);
        let findings = vec![
            removable(rule, "oem1.inf", true),
            removable("driver.package.unused", "oem2.inf", true),
            removable(rule, "oem3.inf", false),
            finding(rule, "oem4.inf", Severity::Low),
            ignored.clone(),
            removable(rule, "oem6.inf", true),
            removable(rule, "oem7.inf", true),
            removable(rule, "", true),
        ];
        let labelled = ignoring(&[&ignored]).annotate(findings);
        let select = |except: &[&str]| {
            let except: Vec<String> = except.iter().map(|id| id.to_string()).collect();
            all_of(&labelled, rule, &except)
        };
        let (ids, left_out) = select(&[]).unwrap();
        assert_eq!(ids, ["oem1.inf", "oem6.inf", "oem7.inf"]);
        assert_eq!(left_out, 1);
        assert_eq!(select(&["oem6.inf"]).unwrap().0, ["oem1.inf", "oem7.inf"]);
        // Excepting the ignored one leaves nothing to count as left out.
        assert_eq!(select(&["oem5.inf"]).unwrap(), (ids.clone(), 0));
        for mistyped in ["oem6", "oem2.inf", "oem3.inf", "oem4.inf"] {
            let error = select(&[mistyped]).unwrap_err();
            assert!(error.to_string().contains("nothing was changed"), "{error}");
        }
        assert!(all_of(&labelled, "no.such.rule", &[]).unwrap().0.is_empty());
    }

    fn plan(subject_id: &str, reversible: bool, requires_elevation: bool, available: bool) -> Plan {
        Plan {
            module: Module::Leftovers,
            subject: format!("Subject {subject_id}"),
            subject_id: subject_id.into(),
            summary: "Remove".into(),
            steps: Vec::new(),
            reclaimable_bytes: Some(1024),
            requires_elevation,
            available,
            reversible,
        }
    }

    #[test]
    fn a_batch_plan_counts_what_is_permanent_undoable_and_needs_approval() {
        let ids: Vec<String> = ["a", "b", "c", "d", "e"].map(String::from).into();
        let plans = vec![
            Ok(plan("a", true, false, true)),
            Ok(plan("b", false, true, true)),
            Ok(plan("c", true, true, true)),
            Ok(plan("d", true, true, false)),
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "`e` no longer applies",
            )),
        ];
        let mut out = Vec::new();
        print_batch_plan(&mut out, Module::Leftovers, &ids, &plans).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Plan: 5 subject(s) of leftovers\n\
             \x20 Subject a (a) [can be undone, 1.0 KB]\n\
             \x20 Subject b (b) [permanent, administrator, 1.0 KB]\n\
             \x20 Subject c (c) [can be undone, administrator, 1.0 KB]\n\
             \x20 not removable: d: needs administrator rights, which Decruft cannot use yet for \
             this kind of item\n\
             \x20 skipped: `e` no longer applies\n\
             3 to remove: 2 can be undone, 1 permanent; frees about 3.0 KB.\n\
             2 need administrator rights: 1 UAC prompt(s), each for up to 64 of them.\n"
        );
    }

    #[test]
    fn every_subject_gets_a_line_and_only_a_full_removal_succeeds() {
        let removed = |errors| Item::Removed {
            record: "20260101T000000.000000Z-00000000000000ff".into(),
            freed_bytes: Some(2048),
            reversible: false,
            errors,
        };
        let print = |items: &[Item]| {
            let ids: Vec<String> = (0..items.len()).map(|i| format!("oem{i}.inf")).collect();
            let mut out = Vec::new();
            let all = print_items(&mut out, &ids, items).unwrap();
            (String::from_utf8(out).unwrap(), all)
        };
        let (text, all) = print(&[removed(0), removed(0)]);
        assert!(all, "{text}");
        assert!(
            text.ends_with("Removed 2 of 2; 0 failed, 0 skipped, 0 not attempted. Freed 4.0 KB.\n")
        );
        let (text, all) = print(&[
            removed(0),
            Item::Skipped {
                reason: ErrorKind::NotApplicable,
                message: "`oem1.inf` no longer applies".into(),
            },
            Item::Failed {
                record: Some("20260101T000000.000000Z-0000000000000001".into()),
                message: "Access is denied.".into(),
            },
            Item::NotAttempted { declined: true },
        ]);
        assert!(!all);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[1..],
            [
                "skipped        oem1.inf: `oem1.inf` no longer applies",
                "failed         oem2.inf: Access is denied. (recorded as \
                 20260101T000000.000000Z-0000000000000001)",
                "not attempted  oem3.inf: administrator approval was declined; nothing was changed",
                "Removed 1 of 4; 1 failed, 1 skipped, 1 not attempted. Freed 2.0 KB.",
            ]
        );
        assert!(!print(&[removed(3)]).1);
    }

    #[test]
    fn one_id_is_applied_as_before_and_several_or_all_of_as_a_batch() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["decruft", "apply"], args].concat());
        let Command::Apply {
            subject_ids,
            all_of,
            yes,
            ..
        } = parse(&["drivers", "oem1.inf", "--yes"]).unwrap().command
        else {
            panic!("not apply");
        };
        assert_eq!(
            (subject_ids, all_of, yes),
            (vec!["oem1.inf".into()], None, true)
        );
        let Command::Apply { all_of, except, .. } = (parse(&[
            "drivers",
            "--all-of",
            "driver.package.superseded",
            "--except",
            "a",
        ])
        .unwrap())
        .command
        else {
            panic!("not apply");
        };
        assert_eq!(all_of.as_deref(), Some("driver.package.superseded"));
        assert_eq!(except, ["a"]);
        for wrong in [
            &["drivers"][..],
            &[
                "drivers",
                "oem1.inf",
                "--all-of",
                "driver.package.superseded",
            ],
            &["drivers", "oem1.inf", "--except", "oem1.inf"],
            &["drivers", "--except", "oem1.inf"],
        ] {
            assert!(parse(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn only_new_findings_that_are_not_ignored_fail_the_diff() {
        let old = finding("a", "1", Severity::Low);
        let new = finding("a", "2", Severity::High);
        let baseline = Baseline::new(&[Module::Certs], std::slice::from_ref(&old));
        let now = || Ok(vec![old.clone(), new.clone()]);

        // The default modules the baseline lacks are reported, and do not fail a plain diff.
        let diff = baseline.diff(&[], &IgnoreList::default(), |_| now());
        assert!(!diff.not_covered.is_empty());
        assert_eq!(exit_status(&diff, false, false), 0);
        assert_eq!(exit_status(&diff, false, true), 2);

        let diff = baseline.diff(&[], &ignoring(&[&new]), |_| now());
        assert_eq!(diff.new.len(), 1);
        assert_eq!(exit_status(&diff, false, true), 0);

        let diff = baseline.diff(&[], &IgnoreList::default(), |_| Err(io::Error::other("x")));
        assert_eq!(exit_status(&diff, false, true), 1);
        let diff = baseline.diff(&[Module::Junk], &IgnoreList::default(), |_| now());
        assert_eq!(exit_status(&diff, true, false), 1);
    }

    #[test]
    fn schedule_enable_is_weekly_unless_daily_and_not_both() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["decruft", "schedule"], args].concat());
        let daily = |args: &[&str]| match parse(args).unwrap().command {
            Command::Schedule {
                command: ScheduleCommand::Enable { daily, .. },
            } => daily,
            _ => panic!("not enable"),
        };
        assert!(!daily(&["enable"]));
        assert!(!daily(&["enable", "--weekly"]));
        assert!(daily(&["enable", "--daily"]));
        assert!(parse(&["enable", "--daily", "--weekly"]).is_err());
        assert!(parse(&["enable", "C:\\elsewhere\\app.exe"]).is_err());
    }

    #[test]
    fn the_last_check_is_described_with_its_text_escaped() {
        let last = LastCheck {
            checked: datetime!(2026-12-10 12:00 UTC),
            outcome: CheckOutcome::Failed {
                error: "bad\u{1b}[2Jfile".into(),
            },
            not_compared: vec![Module::Drivers],
            not_covered: vec![Module::Privilege, Module::Startup],
            notify_error: None,
        };
        assert_eq!(
            last_outcome(&last),
            r"failed: bad\u{1b}[2Jfile; not compared: drivers; not covered by this baseline: privilege, startup; save a new baseline to include them"
        );
        let last = LastCheck {
            outcome: CheckOutcome::Changed {
                count: 2,
                highest: Severity::High,
            },
            not_compared: Vec::new(),
            not_covered: Vec::new(),
            notify_error: Some("notifications are turned off".into()),
            ..last
        };
        assert_eq!(
            last_outcome(&last),
            "2 new or more severe finding(s), the most severe High; the notification was not \
             shown: notifications are turned off"
        );
    }
}
