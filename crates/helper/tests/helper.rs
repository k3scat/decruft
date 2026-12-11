#![cfg(windows)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use decruft_core::Module;
use decruft_core::remediate::is_elevated;
use decruft_helper::client;
use decruft_helper::protocol::{self, Operation, PIPE_ACCESS, Response};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, GENERIC_WRITE, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAGS_AND_ATTRIBUTES, PIPE_ACCESS_DUPLEX,
    SECURITY_IDENTIFICATION,
};
use windows::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE, WaitNamedPipeW};
use windows::core::{HSTRING, Owned, PWSTR};

const EXIT_ERROR: i32 = 1;
const EXIT_NO_CLIENT: i32 = 2;
// PID 4 is the System process, which can never be this test's pipe client.
const SYSTEM_PID: u32 = 4;

fn unique_token() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("{:016x}{n:016x}", std::process::id())
}

struct Helper {
    child: Child,
    token: String,
}

impl Helper {
    fn spawn(operation: &Operation) -> Self {
        Self::spawn_on(unique_token(), std::process::id(), 10_000, operation)
    }

    /// Starts the helper with the command line the client builds, as the client quotes it.
    fn spawn_on(token: String, client_pid: u32, connect_timeout_ms: u64, op: &Operation) -> Self {
        let sid = client::current_user_sid().unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_decruft-helper"))
            .raw_arg(format!("--connect-timeout-ms {connect_timeout_ms}"))
            .raw_arg(client::parameters(&token, &sid, client_pid, op))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self { child, token }
    }

    fn path(&self) -> String {
        protocol::pipe_path(&self.token).unwrap()
    }

    fn receive(&self) -> io::Result<Response> {
        client::receive(&self.token, self.child.id(), Duration::from_secs(5))
    }

    fn open_raw(&self) -> File {
        self.wait_for_pipe();
        OpenOptions::new()
            .access_mode(PIPE_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION.0)
            .open(self.path())
            .unwrap()
    }

    /// Waits until the pipe exists, without connecting to it.
    fn wait_for_pipe(&self) {
        let path = HSTRING::from(self.path());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !unsafe { WaitNamedPipeW(&path, 50) }.as_bool() {
            assert!(Instant::now() < deadline, "helper never created its pipe");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "helper did not exit");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn create_pipe(path: &str, flags: FILE_FLAGS_AND_ATTRIBUTES) -> io::Result<File> {
    let handle = unsafe {
        CreateNamedPipeW(
            &HSTRING::from(path),
            PIPE_ACCESS_DUPLEX | flags,
            PIPE_TYPE_BYTE,
            1,
            0,
            0,
            0,
            None,
        )
    };
    if handle.is_invalid() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::os::windows::io::FromRawHandle::from_raw_handle(handle.0) })
}

#[test]
fn ping_is_answered_once_then_the_helper_exits() {
    let mut helper = Helper::spawn(&Operation::Ping);
    let Response::Pong(pong) = helper.receive().unwrap() else {
        panic!("not a pong");
    };
    assert_eq!(pong.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(pong.elevated, is_elevated().unwrap());
    assert!(helper.wait_exit().success());
}

#[test]
fn client_with_unexpected_pid_is_dropped_without_response() {
    let mut helper = Helper::spawn_on(unique_token(), SYSTEM_PID, 3_000, &Operation::Ping);
    assert!(helper.receive().is_err());
    assert!(
        helper.child.try_wait().unwrap().is_none(),
        "helper must keep waiting"
    );
    assert_eq!(helper.wait_exit().code(), Some(EXIT_NO_CLIENT));
}

/// The test process is not elevated, so neither is the helper it starts. Each refusal names the
/// operation as the helper parsed it from its command line, so the ids survive quoting intact.
#[cfg(debug_assertions)]
#[test]
fn an_unelevated_helper_refuses_every_elevated_operation_and_creates_nothing() {
    if is_elevated().unwrap() {
        eprintln!("skipped: started from an elevated process, the helper would carry these out");
        return;
    }
    let machine_folder =
        std::path::Path::new(&std::env::var("ProgramData").unwrap()).join("Decruft");
    let existed = machine_folder.exists();
    let long = "x".repeat(10_000);
    let ids = [
        r"C:\Windows\Temp",
        r"C:\Program Files\App\",
        r#"say "hi" \"#,
        r"..\..\x",
        "--pipe",
        "骰子 ☃",
        long.as_str(),
    ];
    let mut operations = vec![
        Operation::History,
        Operation::ApplyMany {
            module: Module::Leftovers,
            subject_ids: ids.map(String::from).into(),
        },
        Operation::ApplyMany {
            module: Module::Drivers,
            subject_ids: (0..protocol::MAX_BATCH)
                .map(|i| format!("oem{i}.inf"))
                .collect(),
        },
    ];
    for id in ids {
        operations.push(Operation::Apply {
            module: Module::Junk,
            subject_id: id.into(),
        });
        operations.push(Operation::Apply {
            module: Module::Leftovers,
            subject_id: id.into(),
        });
        operations.push(Operation::Undo { id: id.into() });
    }
    for operation in operations {
        let mut helper = Helper::spawn(&operation);
        let error = helper.receive().unwrap().into_error();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        let message = error.to_string();
        assert!(message.contains("not elevated"), "{message}");
        let named = format!("did not {operation};");
        assert!(
            message.contains(&named) || operation.to_string().len() > 4000,
            "{message}"
        );
        assert!(helper.wait_exit().success());
    }
    assert_eq!(machine_folder.exists(), existed);
}

/// Built in release, the helper checks where it runs from; a build under the user's profile is
/// refused before anything else, while ping still answers.
#[cfg(not(debug_assertions))]
#[test]
fn a_release_helper_in_a_user_writable_folder_answers_only_ping() {
    if is_elevated().unwrap() {
        eprintln!("skipped: an elevated build folder may pass the check, and the helper would act");
        return;
    }
    let operations = [
        Operation::History,
        Operation::Undo {
            id: "20260101T000000.000000Z-0000000000000000".into(),
        },
        Operation::Apply {
            module: Module::Junk,
            subject_id: r"C:\Windows\Temp".into(),
        },
    ];
    for operation in operations {
        let mut helper = Helper::spawn(&operation);
        let error = helper.receive().unwrap().into_error();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert!(
            error.to_string().contains("only administrators can change"),
            "{error}"
        );
        assert!(helper.wait_exit().success());
    }
    let mut helper = Helper::spawn(&Operation::Ping);
    assert!(matches!(helper.receive().unwrap(), Response::Pong(_)));
    assert!(helper.wait_exit().success());
}

#[test]
fn ids_with_control_characters_are_refused_before_the_pipe_exists() {
    // A command line cannot carry NUL at all; the parser's own tests cover it.
    for id in ["a\nb", "a\rb", "a\tb", "a\u{1b}[31m", "a\u{85}b"] {
        let token = unique_token();
        let path = protocol::pipe_path(&token).unwrap();
        let mut helper = Helper::spawn_on(
            token,
            std::process::id(),
            10_000,
            &Operation::Undo { id: id.into() },
        );
        assert_eq!(helper.wait_exit().code(), Some(EXIT_ERROR), "{id:?}");
        assert!(!unsafe { WaitNamedPipeW(&HSTRING::from(path), 0) }.as_bool());
    }
}

#[test]
fn batches_the_helper_would_not_carry_out_are_refused_before_the_pipe_exists() {
    let many = |subject_ids: Vec<String>| Operation::ApplyMany {
        module: Module::Drivers,
        subject_ids,
    };
    let numbered = |count: usize| (0..count).map(|i| format!("oem{i}.inf")).collect();
    for operation in [
        many(Vec::new()),
        many(numbered(protocol::MAX_BATCH + 1)),
        many(vec![
            "oem1.inf".into(),
            "oem2.inf".into(),
            "oem1.inf".into(),
        ]),
        many(vec!["oem1.inf".into(), "a\nb".into()]),
        many(vec!["x".repeat(protocol::MAX_BATCH_COMMAND_LINE)]),
    ] {
        let token = unique_token();
        let path = protocol::pipe_path(&token).unwrap();
        let mut helper = Helper::spawn_on(token, std::process::id(), 10_000, &operation);
        assert_eq!(helper.wait_exit().code(), Some(EXIT_ERROR), "{operation}");
        assert!(!unsafe { WaitNamedPipeW(&HSTRING::from(path), 0) }.as_bool());
    }
}

#[test]
fn the_pipe_cannot_carry_anything_from_the_client() {
    let mut helper = Helper::spawn_on(unique_token(), std::process::id(), 3_000, &Operation::Ping);
    helper.wait_for_pipe();
    let error = OpenOptions::new()
        .access_mode(PIPE_ACCESS | GENERIC_WRITE.0)
        .open(helper.path())
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(ERROR_ACCESS_DENIED.0 as i32));
    assert_eq!(helper.wait_exit().code(), Some(EXIT_NO_CLIENT));
}

/// Depending on timing the response fails to send, or the helper waits for a client again.
/// Ping, because an elevated helper would carry out any other operation.
#[test]
fn a_client_that_leaves_early_makes_the_helper_exit() {
    let mut helper = Helper::spawn_on(unique_token(), std::process::id(), 2_000, &Operation::Ping);
    drop(helper.open_raw());
    let code = helper.wait_exit().code();
    assert!(
        matches!(code, Some(EXIT_ERROR | EXIT_NO_CLIENT)),
        "{code:?}"
    );
}

#[test]
fn exits_when_nobody_connects() {
    let started = Instant::now();
    let mut helper = Helper::spawn_on(unique_token(), std::process::id(), 500, &Operation::Ping);
    helper.wait_for_pipe();
    assert_eq!(helper.wait_exit().code(), Some(EXIT_NO_CLIENT));
    assert!(started.elapsed() >= Duration::from_millis(500));
}

fn to_sddl(descriptor: PSECURITY_DESCRIPTOR, parts: OBJECT_SECURITY_INFORMATION) -> String {
    unsafe {
        let mut sddl = PWSTR::null();
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            parts,
            &mut sddl,
            None,
        )
        .unwrap();
        let _free = Owned::new(HLOCAL(sddl.0.cast()));
        sddl.to_string().unwrap()
    }
}

#[test]
fn pipe_dacl_grants_only_the_given_user_and_only_reading() {
    let helper = Helper::spawn(&Operation::Ping);
    let pipe = helper.open_raw();
    let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let sddl = unsafe {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        GetSecurityInfo(
            HANDLE(pipe.as_raw_handle()),
            SE_KERNEL_OBJECT,
            parts,
            None,
            None,
            None,
            None,
            Some(&mut descriptor),
        )
        .ok()
        .unwrap();
        let _free = Owned::new(HLOCAL(descriptor.0));
        to_sddl(descriptor, parts)
    };
    println!("pipe security descriptor: {sddl}");
    let sid = client::current_user_sid().unwrap();
    // SDDL names some accounts by alias, such as `LA` for the built-in Administrator.
    let expected = unsafe {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(format!("D:P(A;;FR;;;{sid})")),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
        .unwrap();
        let _free = Owned::new(HLOCAL(descriptor.0));
        to_sddl(descriptor, DACL_SECURITY_INFORMATION)
    };
    assert!(sddl.ends_with(&expected), "{sddl}");
}

#[test]
fn second_pipe_instance_cannot_be_created() {
    let helper = Helper::spawn(&Operation::Ping);
    helper.wait_for_pipe();
    let err = create_pipe(&helper.path(), FILE_FLAG_FIRST_PIPE_INSTANCE).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(ERROR_ACCESS_DENIED.0 as i32));
    let err = create_pipe(&helper.path(), FILE_FLAGS_AND_ATTRIBUTES(0)).unwrap_err();
    println!("second instance without FIRST_PIPE_INSTANCE: {err}");
}

#[test]
fn helper_refuses_a_pre_created_pipe() {
    let token = unique_token();
    let _squatter = create_pipe(
        &protocol::pipe_path(&token).unwrap(),
        FILE_FLAG_FIRST_PIPE_INSTANCE,
    )
    .unwrap();
    let mut helper = Helper::spawn_on(token, std::process::id(), 10_000, &Operation::Ping);
    assert_eq!(helper.wait_exit().code(), Some(EXIT_ERROR));
}
