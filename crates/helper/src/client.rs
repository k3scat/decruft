use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::thread;
use std::time::{Duration, Instant};

use decruft_core::Module;
use decruft_core::remediate::{self, Failure, Outcome, Plan, Record};
pub use decruft_core::security::current_user_sid;
use windows::Win32::Foundation::{ERROR_CANCELLED, ERROR_PIPE_BUSY, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows::Win32::System::Threading::{GetProcessId, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{HSTRING, Owned, PCWSTR, w};

use crate::install;
use crate::protocol::{self, Item, Operation, Pong, Response};

const HELPER_EXE: &str = "decruft-helper.exe";
const LAUNCH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_INTERVAL_MS: u32 = 50;

// Each function below starts its own elevated helper (one UAC prompt naming the operation),
// receives its one response, and returns once the helper is done.

/// Starts the helper elevated and asks whether it runs elevated.
pub fn ping() -> io::Result<Pong> {
    match run(&Operation::Ping)? {
        Response::Pong(pong) => Ok(pong),
        other => Err(other.into_error()),
    }
}

/// Has the helper plan again and remove the subject, if its removal needs administrator
/// rights. Errors carry the helper's message; `NotFound` means the subject is no longer
/// reported and `PermissionDenied` that the helper refused.
pub fn apply(module: Module, subject_id: &str) -> io::Result<Outcome> {
    let operation = Operation::Apply {
        module,
        subject_id: subject_id.into(),
    };
    match run(&operation)? {
        Response::Applied(outcome) => Ok(outcome),
        other => Err(other.into_error()),
    }
}

/// Has the helper plan again and remove each of `subject_ids`, if its removal needs
/// administrator rights, in as few batches as [`protocol::batches`] allows: one helper, and one
/// UAC prompt, per batch, one after the other. Once a prompt is declined or a batch fails, no
/// later batch is started. Items are in the order of the ids. Fails, starting nothing, when an id
/// is repeated or cannot be sent.
pub fn apply_many(module: Module, subject_ids: &[String]) -> io::Result<Vec<Item>> {
    Ok(send(&operations(module, subject_ids)?, run))
}

/// Whether removing what `plan` describes is the helper's work; anything else is removed, or
/// refused with its reason, without a prompt.
pub fn needs_helper(plan: &Plan) -> bool {
    plan.requires_elevation && plan.available
}

/// Removes the subjects of one module, `plans[i]` being the plan of `subject_ids[i]`: first, in
/// this process, those that are not [the helper's](needs_helper), then the others through
/// [`apply_many`]. Each is planned again before it is removed; one that could not be planned is
/// skipped. Items are in the order of the ids. Fails, changing nothing, when an id is repeated
/// or cannot be sent to the helper.
pub fn apply_plans(
    module: Module,
    subject_ids: &[String],
    plans: Vec<io::Result<Plan>>,
) -> io::Result<Vec<Item>> {
    if let Some(id) = remediate::repeated(subject_ids) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{id}` is named more than once; nothing was changed"),
        ));
    }
    let mut items: Vec<Option<Item>> = vec![None; subject_ids.len()];
    let (mut direct, mut elevated) = (Vec::new(), Vec::new());
    for (i, plan) in plans.into_iter().enumerate() {
        match plan {
            Ok(plan) if needs_helper(&plan) => elevated.push(i),
            Ok(_) => direct.push(i),
            Err(error) => items[i] = Some(Item::from(Err(Failure::from(error)))),
        }
    }
    let ids = |indices: &[usize]| -> Vec<String> {
        indices.iter().map(|&i| subject_ids[i].clone()).collect()
    };
    let operations = operations(module, &ids(&elevated))?;
    if !direct.is_empty() {
        let results: Vec<Item> = match remediate::apply_many(module, &ids(&direct)) {
            Ok(results) => results.into_iter().map(Item::from).collect(),
            Err(error) => vec![Item::failed(error.to_string()); direct.len()],
        };
        for (i, item) in direct.into_iter().zip(results) {
            items[i] = Some(item);
        }
    }
    for (i, item) in elevated.into_iter().zip(send(&operations, run)) {
        items[i] = Some(item);
    }
    Ok(items.into_iter().flatten().collect())
}

/// The `apply-many` operations for `subject_ids`, each checked as the helper will check it.
fn operations(module: Module, subject_ids: &[String]) -> io::Result<Vec<Operation>> {
    if let Some(id) = remediate::repeated(subject_ids) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{id}` is named more than once; nothing was changed"),
        ));
    }
    (protocol::batches(module, subject_ids).into_iter())
        .map(|batch| {
            let operation = Operation::ApplyMany {
                module,
                subject_ids: batch.to_vec(),
            };
            Operation::parse(&operation.args())
        })
        .collect()
}

/// Sends each operation with `run` in turn: one item per subject id of each.
fn send(
    operations: &[Operation],
    mut run: impl FnMut(&Operation) -> io::Result<Response>,
) -> Vec<Item> {
    let mut items = Vec::new();
    let mut stopped = None;
    for operation in operations {
        let Operation::ApplyMany { subject_ids, .. } = operation else {
            unreachable!("only apply-many is sent in batches");
        };
        let count = subject_ids.len();
        if let Some(declined) = stopped {
            items.extend(vec![Item::NotAttempted { declined }; count]);
            continue;
        }
        match run(operation) {
            Ok(Response::AppliedMany { items: sent }) if sent.len() == count => items.extend(sent),
            Ok(Response::AppliedMany { .. }) => {
                stopped = Some(false);
                items.extend(vec![
                    Item::failed(
                        "the helper's response does not match the request; check `decruft \
                         history --elevated` to see which removals were recorded"
                            .into()
                    );
                    count
                ]);
            }
            Err(error) if was_declined(&error) => {
                stopped = Some(true);
                items.extend(vec![Item::NotAttempted { declined: true }; count]);
            }
            result => {
                stopped = Some(false);
                let error = result.map_or_else(|error| error, Response::into_error);
                items.extend(vec![Item::failed(error.to_string()); count]);
            }
        }
    }
    items
}

/// Has the helper undo a removal recorded in the elevated history.
pub fn undo(id: &str) -> io::Result<()> {
    match run(&Operation::Undo { id: id.into() })? {
        Response::Undone {} => Ok(()),
        other => Err(other.into_error()),
    }
}

/// The elevated history, newest first, and how many of its oldest records were left out.
pub fn history() -> io::Result<(Vec<Record>, usize)> {
    match run(&Operation::History)? {
        Response::History { records, omitted } => Ok((records, omitted)),
        other => Err(other.into_error()),
    }
}

/// Starts `decruft-helper.exe` from the directory of the current executable with the `runas`
/// verb for `operation`, then receives its response. Refuses to start it unless only
/// administrators can change it and the folders above it; a debug build only warns.
fn run(operation: &Operation) -> io::Result<Response> {
    let args = operation.args();
    Operation::parse(&args)?;
    let exe = std::env::current_exe()?.with_file_name(HELPER_EXE);
    if let Err(error) = install::check(&exe) {
        if !cfg!(debug_assertions) {
            return Err(error);
        }
        eprintln!("warning: {error}");
        eprintln!("warning: starting the helper anyway because this is a debug build");
    }
    let token = protocol::new_token();
    let params = HSTRING::from(parameters(
        &token,
        &current_user_sid()?,
        std::process::id(),
        operation,
    ));
    let exe = HSTRING::from(exe.as_path());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut info) }.map_err(launch_failed)?;
    if info.hProcess.is_invalid() {
        return Err(io::Error::other(
            "ShellExecuteExW returned no process handle",
        ));
    }
    let process = unsafe { Owned::new(info.hProcess) };
    let pid = unsafe { GetProcessId(*process) };
    let mut pipe = connect(&token, pid, LAUNCH_CONNECT_TIMEOUT, || {
        if unsafe { WaitForSingleObject(*process, RETRY_INTERVAL_MS) } == WAIT_OBJECT_0 {
            return Err(io::Error::other(
                "the helper stopped before it started; nothing was changed",
            ));
        }
        Ok(())
    })
    .map_err(|error| {
        if !is_transient(&error) {
            return error;
        }
        io::Error::new(
            error.kind(),
            "the helper did not start in time; nothing was changed",
        )
    })?;
    answer(&mut pipe, operation)
}

/// The user declined the UAC prompt, so the helper never ran.
#[derive(Debug)]
struct Declined;

impl fmt::Display for Declined {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("administrator approval was declined; nothing was changed")
    }
}

impl std::error::Error for Declined {}

/// Whether `error` from this module means the user declined the UAC prompt: nothing was changed.
pub fn was_declined(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Declined>())
}

/// `ShellExecuteExW` fails with `ERROR_CANCELLED` when the UAC prompt is declined.
fn launch_failed(error: windows::core::Error) -> io::Error {
    let declined = error.code() == ERROR_CANCELLED.to_hresult();
    let error = io::Error::from(error);
    if !declined {
        return error;
    }
    io::Error::new(error.kind(), Declined)
}

/// The helper's response. Once connected, a helper that stops without one may already have
/// acted, which only the elevated history can tell.
fn answer(pipe: &mut impl Read, operation: &Operation) -> io::Result<Response> {
    read_response(pipe).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            return error;
        }
        let check = match operation {
            Operation::Apply { .. } => {
                "; check `decruft history --elevated` to see whether \
                                        the removal was recorded"
            }
            Operation::ApplyMany { .. } => {
                "; check `decruft history --elevated` to see which \
                                        removals were recorded"
            }
            Operation::Undo { .. } => {
                "; check `decruft history --elevated` to see whether \
                                       the removal was undone"
            }
            Operation::Ping | Operation::History => "",
        };
        io::Error::new(
            error.kind(),
            format!("the helper stopped before reporting a result{check}"),
        )
    })
}

/// The helper's command line, after its program name, for one operation.
pub fn parameters(token: &str, user_sid: &str, client_pid: u32, operation: &Operation) -> String {
    let mut args = vec![
        "--pipe".to_string(),
        token.into(),
        "--user-sid".into(),
        user_sid.into(),
        "--client-pid".into(),
        client_pid.to_string(),
    ];
    args.extend(operation.args());
    protocol::command_line(&args)
}

/// Connects to a running helper listening on `token`, retrying until `timeout` while the pipe
/// does not exist yet or is busy, and reads its one response, waiting as long as the operation
/// takes. Fails with `PermissionDenied` if the pipe is not served by process `server_pid`.
pub fn receive(token: &str, server_pid: u32, timeout: Duration) -> io::Result<Response> {
    let mut pipe = connect(token, server_pid, timeout, || {
        thread::sleep(Duration::from_millis(RETRY_INTERVAL_MS.into()));
        Ok(())
    })?;
    read_response(&mut pipe)
}

fn connect(
    token: &str,
    server_pid: u32,
    timeout: Duration,
    mut wait: impl FnMut() -> io::Result<()>,
) -> io::Result<File> {
    let path = protocol::pipe_path(token)?;
    let deadline = Instant::now() + timeout;
    loop {
        // SECURITY_IDENTIFICATION: the server may identify the client but never impersonate it.
        let opened = OpenOptions::new()
            .access_mode(protocol::PIPE_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION.0)
            .open(&path);
        match opened {
            Ok(pipe) => return verify_server(pipe, server_pid),
            Err(e) if is_transient(&e) && Instant::now() < deadline => wait()?,
            Err(e) => return Err(e),
        }
    }
}

/// Fails with `InvalidData` for a malformed response, and with another kind when the pipe
/// closes or breaks first.
fn read_response(pipe: &mut impl Read) -> io::Result<Response> {
    let frame =
        protocol::read_frame(pipe)?.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    Ok(serde_json::from_slice(&frame)?)
}

fn is_transient(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32)
}

// Guards against a process that created the pipe name before the helper did.
fn verify_server(pipe: File, expected_pid: u32) -> io::Result<File> {
    let mut pid = 0;
    unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }?;
    if pid != expected_pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("pipe is served by process {pid}, expected {expected_pid}"),
        ));
    }
    Ok(pipe)
}

#[cfg(test)]
mod tests {
    use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;

    use super::*;

    #[test]
    fn a_declined_prompt_or_a_helper_that_stops_is_explained_and_keeps_its_kind() {
        let cancelled = windows::core::Error::from_hresult(ERROR_CANCELLED.to_hresult());
        let declined = launch_failed(cancelled);
        assert_eq!(
            declined.to_string(),
            "administrator approval was declined; nothing was changed"
        );
        let raw = io::Error::from_raw_os_error(ERROR_CANCELLED.0 as i32);
        assert_eq!(declined.kind(), raw.kind());
        assert!(was_declined(&declined));
        assert!(!was_declined(&raw));
        let not_found = windows::core::Error::from_hresult(ERROR_FILE_NOT_FOUND.to_hresult());
        assert!(!was_declined(&launch_failed(not_found)));

        let apply = Operation::Apply {
            module: Module::Junk,
            subject_id: "x".into(),
        };
        // Nothing at all, and a frame cut short.
        for stream in [&[][..], &[10, 0, 0, 0, b'{']] {
            let error = answer(&mut &stream[..], &apply).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            assert!(!was_declined(&error));
            assert_eq!(
                error.to_string(),
                "the helper stopped before reporting a result; check `decruft history \
                 --elevated` to see whether the removal was recorded"
            );
        }
        let malformed: &[u8] = &[1, 0, 0, 0, b'x'];
        let error = answer(&mut &malformed[..], &Operation::History).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    fn drivers(count: usize) -> Vec<String> {
        (0..count).map(|i| format!("oem{i}.inf")).collect()
    }

    fn removed() -> Item {
        Item::Removed {
            record: "20260101T000000.000000Z-00000000000000ff".into(),
            freed_bytes: None,
            reversible: false,
            errors: 0,
        }
    }

    /// Answers every subject of the operation as removed.
    fn applied(operation: &Operation) -> io::Result<Response> {
        let Operation::ApplyMany { subject_ids, .. } = operation else {
            panic!("not a batch: {operation}");
        };
        Ok(Response::AppliedMany {
            items: vec![removed(); subject_ids.len()],
        })
    }

    #[test]
    fn a_declined_prompt_stops_before_the_next_batch_and_the_rest_is_not_attempted() {
        let ids = drivers(2 * protocol::MAX_BATCH + 10);
        let operations = operations(Module::Drivers, &ids).unwrap();
        assert_eq!(operations.len(), 3);
        let mut prompts = 0;
        let items = send(&operations, |operation| {
            prompts += 1;
            if prompts == 1 {
                return applied(operation);
            }
            let cancelled = windows::core::Error::from_hresult(ERROR_CANCELLED.to_hresult());
            Err(launch_failed(cancelled))
        });
        assert_eq!(prompts, 2);
        assert_eq!(items.len(), ids.len());
        let (first, rest) = items.split_at(protocol::MAX_BATCH);
        assert!(first.iter().all(|item| *item == removed()));
        assert!(
            rest.iter()
                .all(|item| *item == Item::NotAttempted { declined: true })
        );
    }

    #[test]
    fn a_batch_that_fails_or_answers_wrongly_stops_the_later_ones() {
        let ids = drivers(3 * protocol::MAX_BATCH);
        let operations = operations(Module::Drivers, &ids).unwrap();
        let stopped = Item::NotAttempted { declined: false };
        let failed = |item: &Item, text: &str| matches!(item, Item::Failed { record: None, message } if message.contains(text));
        let mut sent = 0;
        let items = send(&operations, |operation| {
            sent += 1;
            match sent {
                1 => applied(operation),
                _ => Err(io::Error::other(
                    "the helper stopped before reporting a result",
                )),
            }
        });
        assert_eq!(sent, 2);
        assert!(items[64..128].iter().all(|item| failed(item, "stopped")));
        assert!(items[128..].iter().all(|item| *item == stopped));

        let short = |_: &Operation| {
            Ok(Response::AppliedMany {
                items: vec![removed()],
            })
        };
        let items = send(&operations, short);
        assert!(
            items[..64]
                .iter()
                .all(|item| failed(item, "does not match"))
        );
        assert!(items[64..].iter().all(|item| *item == stopped));
        assert_eq!(items.len(), ids.len());
    }

    #[test]
    fn ids_that_cannot_be_sent_start_nothing() {
        let twice = [drivers(70), drivers(1)].concat();
        let long = vec!["x".repeat(protocol::MAX_BATCH_COMMAND_LINE)];
        for ids in [twice, long] {
            let error = apply_many(Module::Drivers, &ids).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        }
    }
}
