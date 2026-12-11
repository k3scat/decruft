#![windows_subsystem = "windows"]

mod environment;
mod machine_history;
mod pipe;

use std::io;
use std::process::ExitCode;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use decruft_core::remediate::{self, Elevated};
use decruft_helper::protocol::{self, ErrorKind, Operation, Pong, Response};
use decruft_helper::{client, install};
use windows::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const EXIT_NO_CLIENT: i32 = 2;
const WRONG_USER: &str = "the helper runs as a different user than the one who started it, so it \
     would act on the wrong user's data; elevate as the same user (an administrator account), not \
     with another account's credentials";

struct Args {
    pipe_path: String,
    user_sid: String,
    client_pid: u32,
    connect_timeout: Duration,
    operation: Operation,
}

/// What the helper knows about its own process.
struct Session {
    elevated: bool,
    /// The token's user is the user the helper was started for.
    same_user: bool,
    /// Why the helper's own location is unsafe to run elevated from, if it is.
    unsafe_location: Option<String>,
}

fn main() -> ExitCode {
    let started = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .map_err(io::Error::from)
        .and_then(|()| environment::reset())
        .and_then(|()| parse_args(std::env::args_os().skip(1)))
        .and_then(run);
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("decruft-helper: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Waits for the expected client, then carries out the one operation and sends its response.
/// Nothing is done unless that client connects.
fn run(args: Args) -> io::Result<()> {
    let session = Session {
        elevated: remediate::is_elevated()?,
        same_user: same_user(&client::current_user_sid()?, &args.user_sid),
        unsafe_location: location_problem(),
    };
    let mut pipe = pipe::create(&args.pipe_path, &args.user_sid)?;
    let (connected, watchdog) = mpsc::channel::<()>();
    thread::spawn(move || {
        if watchdog.recv_timeout(args.connect_timeout) == Err(RecvTimeoutError::Timeout) {
            std::process::exit(EXIT_NO_CLIENT);
        }
    });
    pipe::accept(&pipe, args.client_pid)?;
    let _ = connected.send(());
    let response = handle(&args.operation, &session);
    protocol::write_frame(&mut pipe, &serde_json::to_vec(&response)?)?;
    // Returns once the client has read the response, so closing the pipe cannot discard it.
    pipe.sync_all()
}

/// A release build checks its own location; a debug build runs from a developer's checkout,
/// which only that developer can change, and is never installed.
fn location_problem() -> Option<String> {
    if cfg!(debug_assertions) {
        return None;
    }
    let checked = std::env::current_exe().and_then(|exe| install::check(&exe));
    checked.err().map(|e| e.to_string())
}

fn handle(operation: &Operation, session: &Session) -> Response {
    let refused = |message: String| Response::error(ErrorKind::Refused, message);
    match (operation, &session.unsafe_location) {
        (Operation::Ping, _) => pong(session.elevated),
        _ if !session.same_user => Response::error(ErrorKind::WrongUser, WRONG_USER.into()),
        (_, Some(why)) => refused(format!("{why}; nothing was changed")),
        // Checked before the history folder is touched, so an unelevated helper creates nothing.
        _ if !session.elevated => refused(format!(
            "the helper is not elevated, so it did not {operation}; nothing was changed"
        )),
        _ => with_engine(|engine| perform(engine, operation))
            .unwrap_or_else(|e| Response::error(ErrorKind::of(&e), e.to_string())),
    }
}

fn perform(engine: &Elevated, operation: &Operation) -> io::Result<Response> {
    Ok(match operation {
        Operation::Ping => pong(true),
        Operation::Apply { module, subject_id } => {
            Response::applied(engine.apply(*module, subject_id)?)
        }
        Operation::ApplyMany {
            module,
            subject_ids,
        } => Response::applied_many(engine.apply_many(*module, subject_ids)?),
        Operation::Undo { id } => {
            engine.undo(id)?;
            Response::Undone {}
        }
        Operation::History => Response::history(engine.history()?),
    })
}

fn pong(elevated: bool) -> Response {
    Response::Pong(Pong {
        version: env!("CARGO_PKG_VERSION").into(),
        elevated,
    })
}

/// Runs `run` on the removal engine, with the verified history folders held for its duration.
fn with_engine(run: impl FnOnce(&Elevated) -> io::Result<Response>) -> io::Result<Response> {
    let history = machine_history::open().map_err(|e| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the elevated history cannot be used, so nothing was changed: {e}"),
        )
    })?;
    run(&Elevated::new(history.path().to_owned())?)
}

/// Both SIDs are in canonical `S-1-...` form: the token's from `ConvertSidToStringSidW`, the
/// argument checked by `pipe::validate_sid`.
fn same_user(token_user: &str, started_for: &str) -> bool {
    token_user == started_for
}

/// `--pipe <token> --user-sid <sid> --client-pid <pid>` in any order, then the operation.
fn parse_args(args: impl Iterator<Item = std::ffi::OsString>) -> io::Result<Args> {
    let invalid = |msg: String| io::Error::new(io::ErrorKind::InvalidInput, msg);
    let args = args
        .map(|arg| {
            arg.into_string()
                .map_err(|arg| invalid(format!("{arg:?} is not text")))
        })
        .collect::<io::Result<Vec<String>>>()?;
    let (mut pipe_path, mut user_sid, mut client_pid) = (None, None, None);
    let mut connect_timeout = CONNECT_TIMEOUT;
    let mut rest = args.as_slice();
    while let [flag, value, tail @ ..] = rest
        && flag.starts_with("--")
    {
        match flag.as_str() {
            "--pipe" => pipe_path = Some(protocol::pipe_path(value)?),
            "--user-sid" => {
                pipe::validate_sid(value)?;
                user_sid = Some(value.clone());
            }
            "--client-pid" => {
                client_pid = Some(
                    value
                        .parse()
                        .map_err(|_| invalid(format!("bad pid {value}")))?,
                );
            }
            // For tests; it can only shorten the wait, never extend it.
            "--connect-timeout-ms" => {
                let ms = value
                    .parse()
                    .map_err(|_| invalid(format!("bad timeout {value}")))?;
                connect_timeout = Duration::from_millis(ms).min(CONNECT_TIMEOUT);
            }
            _ => return Err(invalid(format!("unknown argument {flag}"))),
        }
        rest = tail;
    }
    Ok(Args {
        pipe_path: pipe_path.ok_or_else(|| invalid("--pipe is required".into()))?,
        user_sid: user_sid.ok_or_else(|| invalid("--user-sid is required".into()))?,
        client_pid: client_pid.ok_or_else(|| invalid("--client-pid is required".into()))?,
        connect_timeout,
        operation: Operation::parse(rest)?,
    })
}

#[cfg(test)]
mod tests {
    use decruft_core::Module;

    use super::*;

    fn kind(response: Response) -> Option<ErrorKind> {
        match response {
            Response::Error { error, .. } => Some(error),
            _ => None,
        }
    }

    fn operations() -> [Operation; 4] {
        [
            Operation::Apply {
                module: Module::Junk,
                subject_id: r"c:\windows\temp".into(),
            },
            Operation::ApplyMany {
                module: Module::Drivers,
                subject_ids: vec!["oem1.inf".into(), "oem2.inf".into()],
            },
            Operation::Undo {
                id: "20260101T000000.000000Z-0000000000000000".into(),
            },
            Operation::History,
        ]
    }

    const TRUSTED: Session = Session {
        elevated: true,
        same_user: true,
        unsafe_location: None,
    };

    #[test]
    fn a_helper_running_as_another_user_only_answers_ping() {
        let other_user = Session {
            same_user: false,
            ..TRUSTED
        };
        for operation in operations() {
            assert_eq!(
                kind(handle(&operation, &other_user)),
                Some(ErrorKind::WrongUser)
            );
        }
        let pong = handle(&Operation::Ping, &other_user);
        assert!(matches!(pong, Response::Pong(Pong { elevated: true, .. })));
    }

    #[test]
    fn a_helper_in_an_unsafe_location_only_answers_ping() {
        let planted = Session {
            unsafe_location: Some(r"C:\Users\me\Downloads is owned by S-1-5-21-1".into()),
            ..TRUSTED
        };
        for operation in operations() {
            let response = handle(&operation, &planted);
            assert_eq!(kind(response.clone()), Some(ErrorKind::Refused));
            assert!(format!("{response:?}").contains("Downloads"));
        }
        assert!(matches!(
            handle(&Operation::Ping, &planted),
            Response::Pong(_)
        ));
    }

    #[test]
    fn an_unelevated_helper_refuses_before_touching_anything() {
        let unelevated = Session {
            elevated: false,
            ..TRUSTED
        };
        for operation in operations() {
            assert_eq!(
                kind(handle(&operation, &unelevated)),
                Some(ErrorKind::Refused)
            );
        }
        let Response::Error { message, .. } = handle(&Operation::History, &unelevated) else {
            panic!("not refused");
        };
        assert!(message.contains("did not list the history"), "{message}");
    }

    #[test]
    fn the_user_comparison_is_exact() {
        let me = client::current_user_sid().unwrap();
        assert!(same_user(&me, &me));
        for other in ["S-1-5-18", "S-1-5-32-544", &format!("{me}-1"), ""] {
            assert!(!same_user(&me, other), "{other}");
        }
        // Non-canonical spellings never get this far: the argument parser rejects them.
        for spelling in [me.to_lowercase(), format!(" {me}"), format!("{me}\0")] {
            assert!(pipe::validate_sid(&spelling).is_err(), "{spelling:?}");
        }
    }

    #[test]
    fn options_come_first_and_exactly_one_operation_follows() {
        let parse = |args: &[&str]| parse_args(args.iter().map(|arg| arg.into()));
        let options = [
            "--pipe",
            "0123456789abcdef0123456789abcdef",
            "--user-sid",
            "S-1-5-21-1-2-3-1001",
            "--client-pid",
            "42",
        ];
        let with = |operation: &[&str]| parse(&[&options[..], operation].concat());
        let args = with(&["undo", "20260101T000000.000000Z-0000000000000000"]).unwrap();
        assert_eq!(args.client_pid, 42);
        assert!(matches!(args.operation, Operation::Undo { .. }));
        assert!(matches!(
            with(&["ping"]).unwrap().operation,
            Operation::Ping
        ));
        assert!(matches!(
            with(&["apply-many", "drivers", "a", "--pipe"]).unwrap().operation,
            Operation::ApplyMany { subject_ids, .. } if subject_ids == ["a", "--pipe"]
        ));
        for operation in [
            &[][..],
            &["ping", "--pipe", "x"],
            &["--connect-timeout-ms"],
            &["history", "history"],
            &["apply", "junk", "a\u{0}b"],
            &["apply-many", "junk"],
            &["apply-many", "drivers", "a", "--pipe", "a"],
            &["undo", "a\rb"],
        ] {
            assert!(with(operation).is_err(), "{operation:?}");
        }
        assert!(parse(&options[2..]).is_err());
        assert!(parse(&[&options[..], &["--other", "1", "ping"]].concat()).is_err());
    }
}
