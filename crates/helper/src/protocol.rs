//! The helper is started for exactly one operation, named on its command line so that the UAC
//! prompt shows it. It sends exactly one [`Response`] through its pipe and exits; the pipe
//! carries nothing from the client.

use std::fmt;
use std::io::{self, Read, Write};

use decruft_core::Module;
use decruft_core::remediate::{self, Failure, Outcome, Record};
use serde::{Deserialize, Serialize};
use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;

/// Largest accepted frame payload. A larger length prefix is a framing violation.
pub const MAX_MESSAGE_LEN: usize = 64 * 1024;

/// The only rights the pipe DACL grants, and the access clients must request: the client only
/// reads.
pub const PIPE_ACCESS: u32 = FILE_GENERIC_READ.0;

/// Most subjects one `apply-many` names.
pub const MAX_BATCH: usize = 64;
/// Longest `apply-many`, in UTF-16 code units as quoted on the command line. With the options
/// before it, the helper's command line stays far below the 32767 Windows allows.
pub const MAX_BATCH_COMMAND_LINE: usize = 16 * 1024;

const TOKEN_LEN: usize = 32;
/// Longest error message sent. Messages can quote the operation, whose ids may be long.
const MAX_ERROR_MESSAGE: usize = 4096;
/// Longest message of one batch item, in bytes once control characters are escaped: at most
/// twice that in JSON, so that [`MAX_BATCH`] items of the worst kind fit in one frame.
const MAX_ITEM_MESSAGE: usize = 400;

/// The one thing a helper process does. Its arguments are lookup keys only: the helper derives
/// what to act on from the live system. Never add a generic operation such as "delete path".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Ping,
    /// Remove a subject a fresh scan reports, if its removal needs administrator rights.
    Apply {
        module: Module,
        subject_id: String,
    },
    /// [`Operation::Apply`] for each of these subjects of one module, in turn, all resolved
    /// against one fresh scan; nothing else is removed. One to [`MAX_BATCH`] distinct ids.
    ApplyMany {
        module: Module,
        subject_ids: Vec<String>,
    },
    /// Undo a removal recorded in the elevated history.
    Undo {
        id: String,
    },
    /// The elevated history, without undo data.
    History,
}

impl Operation {
    /// The operation as command-line arguments, after the helper's options.
    pub fn args(&self) -> Vec<String> {
        match self {
            Operation::Ping => vec!["ping".into()],
            Operation::Apply { module, subject_id } => {
                vec!["apply".into(), module.id().into(), subject_id.clone()]
            }
            Operation::ApplyMany {
                module,
                subject_ids,
            } => [&["apply-many".into(), module.id().into()], &subject_ids[..]].concat(),
            Operation::Undo { id } => vec!["undo".into(), id.clone()],
            Operation::History => vec!["history".into()],
        }
    }

    /// Exactly one operation with exactly its arguments. Ids must be non-empty and free of control
    /// characters; an `apply-many` must also keep to [`MAX_BATCH`] distinct ids and
    /// [`MAX_BATCH_COMMAND_LINE`].
    pub fn parse(args: &[String]) -> io::Result<Operation> {
        let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
        let text = |text: &String| {
            if text.is_empty() || text.chars().any(char::is_control) {
                return Err(invalid(format!("{text:?} is not an id")));
            }
            Ok(text.clone())
        };
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let operation = match args.as_slice() {
            ["ping"] => Operation::Ping,
            ["apply", module, subject_id] => Operation::Apply {
                module: module.parse().map_err(invalid)?,
                subject_id: text(&subject_id.to_string())?,
            },
            ["apply-many", module, subject_ids @ ..] => {
                if subject_ids.is_empty() || subject_ids.len() > MAX_BATCH {
                    return Err(invalid(format!(
                        "apply-many takes 1 to {MAX_BATCH} subject ids, not {}",
                        subject_ids.len()
                    )));
                }
                let quoted =
                    command_line(&args.iter().map(|&arg| arg.into()).collect::<Vec<String>>());
                if utf16_len(&quoted) > MAX_BATCH_COMMAND_LINE {
                    return Err(invalid(format!(
                        "apply-many is longer than {MAX_BATCH_COMMAND_LINE} characters"
                    )));
                }
                let subject_ids = (subject_ids.iter())
                    .map(|id| text(&id.to_string()))
                    .collect::<io::Result<Vec<_>>>()?;
                if let Some(id) = remediate::repeated(&subject_ids) {
                    return Err(invalid(format!("{id:?} is named more than once")));
                }
                Operation::ApplyMany {
                    module: module.parse().map_err(invalid)?,
                    subject_ids,
                }
            }
            ["undo", id] => Operation::Undo {
                id: text(&id.to_string())?,
            },
            ["history"] => Operation::History,
            _ => return Err(invalid(format!("{args:?} is not an operation"))),
        };
        Ok(operation)
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Operation::Ping => write!(f, "ping"),
            Operation::Apply { module, subject_id } => {
                write!(f, "apply {} `{subject_id}`", module.id())
            }
            Operation::ApplyMany {
                module,
                subject_ids,
            } => write!(
                f,
                "apply {} to {} subject(s)",
                module.id(),
                subject_ids.len()
            ),
            Operation::Undo { id } => write!(f, "undo `{id}`"),
            Operation::History => write!(f, "list the history"),
        }
    }
}

/// Splits `subject_ids` in order into the fewest runs that each fit one `apply-many` of
/// `module`. An id too long for any batch is in a run of its own, which [`Operation::parse`]
/// refuses.
pub fn batches(module: Module, subject_ids: &[String]) -> Vec<&[String]> {
    let base = utf16_len(&command_line(&["apply-many".into(), module.id().into()]));
    let mut batches = Vec::new();
    let (mut start, mut len) = (0, base);
    for (i, id) in subject_ids.iter().enumerate() {
        let added = 1 + utf16_len(&command_line(std::slice::from_ref(id)));
        if i > start && (i - start == MAX_BATCH || len + added > MAX_BATCH_COMMAND_LINE) {
            batches.push(&subject_ids[start..i]);
            (start, len) = (i, base);
        }
        len += added;
    }
    if start < subject_ids.len() {
        batches.push(&subject_ids[start..]);
    }
    batches
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Joins arguments into a command line that `CommandLineToArgvW` and the C runtime split back
/// into exactly these arguments.
pub fn command_line(args: &[String]) -> String {
    let mut line = String::new();
    for arg in args {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push('"');
        let mut backslashes = 0;
        for c in arg.chars() {
            match c {
                '\\' => backslashes += 1,
                '"' => {
                    // Backslashes before a quote are halved, and an odd one escapes the quote.
                    line.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    line.push('"');
                    backslashes = 0;
                }
                c => {
                    line.extend(std::iter::repeat_n('\\', backslashes));
                    line.push(c);
                    backslashes = 0;
                }
            }
        }
        line.extend(std::iter::repeat_n('\\', backslashes * 2));
        line.push('"');
    }
    line
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum Response {
    Pong(Pong),
    Applied(Outcome),
    /// One item per id of the `apply-many`, in its order.
    AppliedMany {
        items: Vec<Item>,
    },
    Undone {},
    /// Newest first; the `omitted` oldest records did not fit in one frame.
    History {
        records: Vec<Record>,
        omitted: usize,
    },
    Error {
        error: ErrorKind,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pong {
    pub version: String,
    /// Whether the helper process token is actually elevated.
    pub elevated: bool,
}

/// What happened to one subject of a batch. Messages are cut and have control characters escaped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Item {
    /// Removed, as history record `record`; `errors` things in it could not be removed, which
    /// the record lists.
    Removed {
        record: String,
        freed_bytes: Option<u64>,
        reversible: bool,
        errors: usize,
    },
    /// Not removed, and nothing was recorded: no longer reported (`not_applicable`) or not
    /// something Decruft removes (`not_removable`).
    Skipped { reason: ErrorKind, message: String },
    /// Not removed. With `record`, the removal had begun and may have changed something;
    /// without, the message says whether anything changed.
    Failed {
        record: Option<String>,
        message: String,
    },
    /// Never sent by the helper: the client did not get as far as this subject, because
    /// administrator approval was declined (`declined`) or an earlier batch failed.
    NotAttempted { declined: bool },
}

impl Item {
    pub fn failed(message: String) -> Item {
        Item::Failed {
            record: None,
            message: item_message(message),
        }
    }
}

impl From<Result<Outcome, Failure>> for Item {
    fn from(result: Result<Outcome, Failure>) -> Item {
        match result {
            Ok(outcome) => Item::Removed {
                record: outcome.id,
                freed_bytes: outcome.freed_bytes,
                reversible: outcome.reversible,
                errors: outcome.errors.len(),
            },
            Err(Failure {
                error,
                record: None,
            }) if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
            ) =>
            {
                Item::Skipped {
                    reason: ErrorKind::of(&error),
                    message: item_message(error.to_string()),
                }
            }
            Err(Failure { error, record }) => Item::Failed {
                record,
                message: item_message(error.to_string()),
            },
        }
    }
}

fn item_message(message: String) -> String {
    let mut message: String = (message.chars())
        .map(|c| {
            if c.is_control() {
                c.escape_debug().to_string()
            } else {
                c.to_string()
            }
        })
        .collect();
    if message.len() > MAX_ITEM_MESSAGE {
        message.truncate(message.floor_char_boundary(MAX_ITEM_MESSAGE));
        message.push('…');
    }
    message
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// The helper runs as another user than the one it was started for, so per-user data would
    /// be the wrong user's; it only answers `ping`.
    WrongUser,
    /// The subject is no longer reported, or there is no such record.
    NotApplicable,
    /// Reported, but not something the helper removes or can undo.
    NotRemovable,
    /// Refused for safety; nothing was changed.
    Refused,
    /// Failed; the message says what, and whether anything was changed.
    Failed,
}

impl ErrorKind {
    /// How the helper reports an error from the removal engine.
    pub fn of(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => ErrorKind::NotApplicable,
            io::ErrorKind::InvalidInput => ErrorKind::NotRemovable,
            io::ErrorKind::PermissionDenied | io::ErrorKind::AlreadyExists => ErrorKind::Refused,
            _ => ErrorKind::Failed,
        }
    }

    fn io_kind(self) -> io::ErrorKind {
        match self {
            ErrorKind::NotApplicable => io::ErrorKind::NotFound,
            ErrorKind::NotRemovable => io::ErrorKind::InvalidInput,
            ErrorKind::WrongUser | ErrorKind::Refused => io::ErrorKind::PermissionDenied,
            ErrorKind::Failed => io::ErrorKind::Other,
        }
    }
}

impl Response {
    pub fn error(error: ErrorKind, mut message: String) -> Response {
        if message.len() > MAX_ERROR_MESSAGE {
            message.truncate(message.floor_char_boundary(MAX_ERROR_MESSAGE));
            message.push('…');
        }
        Response::Error { error, message }
    }

    /// The error this response reports, or `unexpected` when it is not the one asked for.
    pub fn into_error(self) -> io::Error {
        match self {
            Response::Error { error, message } => io::Error::new(error.io_kind(), message),
            other => io::Error::other(format!("unexpected response {other:?}")),
        }
    }

    /// An outcome that fits in one frame however its error lines escape in JSON, leaving out the
    /// first ones if needed.
    pub fn applied(mut outcome: Outcome) -> Response {
        // Room for the note about what was left out.
        const NOTE: usize = 64;
        let mut omitted = 0;
        let fits = |outcome: &Outcome| {
            let response = Response::Applied(outcome.clone());
            serde_json::to_vec(&response).is_ok_and(|json| json.len() + NOTE <= MAX_MESSAGE_LEN)
        };
        while !outcome.errors.is_empty() && !fits(&outcome) {
            outcome.errors.remove(0);
            omitted += 1;
        }
        if omitted > 0 {
            outcome
                .errors
                .insert(0, format!("{omitted} more error line(s) not shown"));
        }
        Response::Applied(outcome)
    }

    pub fn applied_many(results: Vec<Result<Outcome, Failure>>) -> Response {
        Response::AppliedMany {
            items: results.into_iter().map(Item::from).collect(),
        }
    }

    /// A history response that fits in one frame, leaving out the oldest records if needed.
    pub fn history(mut records: Vec<Record>) -> Response {
        // Room for the envelope and the count around the records.
        let mut size = 64;
        let fits = records
            .iter()
            .take_while(|record| {
                size += serde_json::to_vec(record).map_or(MAX_MESSAGE_LEN, |json| json.len() + 1);
                size <= MAX_MESSAGE_LEN
            })
            .count();
        let omitted = records.len() - fits;
        records.truncate(fits);
        Response::History { records, omitted }
    }
}

/// Pipe path for a launch token. Tokens must be 32 lowercase hex characters, so a token
/// can never name an arbitrary pipe.
pub fn pipe_path(token: &str) -> io::Result<String> {
    let valid = token.len() == TOKEN_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe token must be 32 lowercase hex characters",
        ));
    }
    Ok(format!(r"\\.\pipe\decruft-helper-{token}"))
}

pub(crate) fn new_token() -> String {
    let mut bytes = [0u8; TOKEN_LEN / 2];
    // ProcessPrng is documented to always succeed.
    let _ = unsafe { windows::Win32::Security::Cryptography::ProcessPrng(&mut bytes) };
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Reads one frame: a u32 little-endian length followed by that many bytes.
/// Returns `Ok(None)` if the stream ends before a complete length prefix, and an
/// `InvalidData` error, without reading or allocating the payload, if the length exceeds
/// [`MAX_MESSAGE_LEN`].
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut prefix = [0u8; 4];
    match reader.read_exact(&mut prefix) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    let len = u32::from_le_bytes(prefix) as usize;
    if len > MAX_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {len} bytes exceeds {MAX_MESSAGE_LEN}"),
        ));
    }
    let mut payload = vec![0; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Writes one frame. Fails with `InvalidInput` if the payload exceeds [`MAX_MESSAGE_LEN`].
pub fn write_frame(writer: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "message exceeds the frame limit",
        ));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    writer.write_all(&frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(len: u32, payload: &[u8]) -> Vec<u8> {
        [&len.to_le_bytes()[..], payload].concat()
    }

    #[test]
    fn frames_round_trip_until_clean_eof() {
        let mut stream = Vec::new();
        write_frame(&mut stream, b"first").unwrap();
        write_frame(&mut stream, b"").unwrap();
        let mut reader = stream.as_slice();
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), b"first");
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), b"");
        assert_eq!(read_frame(&mut reader).unwrap(), None);
    }

    #[test]
    fn accepts_frame_at_limit() {
        let payload = vec![b'x'; MAX_MESSAGE_LEN];
        let stream = frame(MAX_MESSAGE_LEN as u32, &payload);
        assert_eq!(
            read_frame(&mut stream.as_slice()).unwrap().unwrap(),
            payload
        );
    }

    #[test]
    fn rejects_oversized_prefix_before_reading_payload() {
        // Only the prefix is present: reading the payload would fail with UnexpectedEof instead.
        for len in [MAX_MESSAGE_LEN as u32 + 1, u32::MAX] {
            let err = read_frame(&mut frame(len, &[]).as_slice()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn truncated_payload_is_an_error() {
        let err = read_frame(&mut frame(10, b"short").as_slice()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn refuses_to_write_oversized_payload() {
        let err = write_frame(&mut Vec::new(), &vec![0; MAX_MESSAGE_LEN + 1]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn pipe_path_rejects_anything_but_a_token() {
        assert!(pipe_path(&"0123456789abcdef".repeat(2)).is_ok());
        for token in ["", "..\\other", &"A".repeat(32), &"0".repeat(33)] {
            assert!(pipe_path(token).is_err(), "{token:?}");
        }
        assert!(pipe_path(&new_token()).is_ok());
    }

    #[test]
    fn operations_parse_with_exactly_their_arguments() {
        let parse = |args: &[&str]| {
            Operation::parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
        };
        let apply = Operation::Apply {
            module: Module::Junk,
            subject_id: r"c:\windows\temp".into(),
        };
        assert_eq!(
            parse(&["apply", "junk", r"c:\windows\temp"]).unwrap(),
            apply
        );
        assert_eq!(Operation::parse(&apply.args()).unwrap(), apply);
        assert_eq!(parse(&["ping"]).unwrap(), Operation::Ping);
        assert_eq!(parse(&["history"]).unwrap(), Operation::History);
        for args in [
            &[][..],
            &["delete", r"C:\"],
            &["apply", "registry", "x"],
            &["apply", "junk"],
            &["apply", "junk", ""],
            &["apply", "junk", "a", "b"],
            &["apply", "junk", "a\tb"],
            &["apply", "junk", "a\u{1}b"],
            &["apply", "junk", "a\u{85}b"],
            &["undo"],
            &["undo", "x\ny"],
            &["undo", "x", "y"],
            &["history", "C:\\"],
            &["ping", "x"],
            &["PING"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    fn ids(count: usize) -> Vec<String> {
        (0..count).map(|i| format!("oem{i}.inf")).collect()
    }

    #[test]
    fn apply_many_names_one_module_and_1_to_64_distinct_ids() {
        let many = |ids: &[String]| [&strings(&["apply-many", "drivers"])[..], ids].concat();
        let parsed = Operation::parse(&many(&ids(MAX_BATCH))).unwrap();
        assert_eq!(Operation::parse(&parsed.args()).unwrap(), parsed);
        // Another module's name is only one more id: a batch cannot mix modules.
        assert_eq!(
            Operation::parse(&strings(&["apply-many", "junk", "a", "leftovers", "b"])).unwrap(),
            Operation::ApplyMany {
                module: Module::Junk,
                subject_ids: strings(&["a", "leftovers", "b"]),
            }
        );
        let long = "x".repeat(MAX_BATCH_COMMAND_LINE);
        let rejected: [Vec<String>; 8] = [
            strings(&["apply-many", "drivers"]),
            many(&ids(MAX_BATCH + 1)),
            strings(&["apply-many", "drivers", "a", "b", "a"]),
            strings(&["apply-many", "drivers", "a", ""]),
            strings(&[
                "apply-many",
                "drivers",
                "a",
                "b
c",
            ]),
            strings(&["apply-many", "registry", "a"]),
            strings(&["apply-many", "drivers", &long]),
            strings(&["apply-many"]),
        ];
        for args in rejected {
            let error = Operation::parse(&args).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{args:?}");
        }
        // The length counts the quoting: 64 ids that fit unquoted may not fit quoted.
        let quoted = vec![r#"""#.repeat(MAX_BATCH_COMMAND_LINE / MAX_BATCH / 2); MAX_BATCH];
        let unique: Vec<String> = (quoted.iter().enumerate())
            .map(|(i, id)| format!("{i:02}{id}"))
            .collect();
        assert!(unique.iter().map(String::len).sum::<usize>() < MAX_BATCH_COMMAND_LINE);
        assert!(Operation::parse(&many(&unique)).is_err());
    }

    #[test]
    fn batches_split_in_order_by_count_and_by_length() {
        let all = ids(2 * MAX_BATCH + 2);
        let split = batches(Module::Drivers, &all);
        assert_eq!(
            split.iter().map(|b| b.len()).collect::<Vec<_>>(),
            [MAX_BATCH, MAX_BATCH, 2]
        );
        assert_eq!(split.concat(), all);

        let long: Vec<String> = (0..10)
            .map(|i| format!("{i}{}", "x".repeat(5000)))
            .collect();
        let split = batches(Module::Leftovers, &long);
        assert_eq!(split.concat(), long);
        assert!(split.len() > 1);
        for batch in &split {
            let operation = Operation::ApplyMany {
                module: Module::Leftovers,
                subject_ids: batch.to_vec(),
            };
            Operation::parse(&operation.args()).unwrap();
        }

        let too_long = vec!["a".into(), "x".repeat(MAX_BATCH_COMMAND_LINE), "b".into()];
        let split = batches(Module::Junk, &too_long);
        assert_eq!(split.iter().map(|b| b.len()).collect::<Vec<_>>(), [1, 1, 1]);
        assert!(batches(Module::Junk, &[]).is_empty());
    }

    #[test]
    fn items_say_what_was_removed_skipped_or_failed() {
        let outcome = Outcome {
            id: "20260101T000000.000000Z-00000000000000ff".into(),
            summary: "Deleted.".into(),
            freed_bytes: Some(30),
            reversible: true,
            errors: vec!["x".into(), "y".into()],
        };
        let failure = |kind, record: Option<&str>| {
            Err(Failure {
                error: io::Error::new(kind, "why\x1b[2K"),
                record: record.map(Into::into),
            })
        };
        let items = [
            Ok(outcome.clone()),
            failure(io::ErrorKind::NotFound, None),
            failure(io::ErrorKind::InvalidInput, None),
            failure(io::ErrorKind::PermissionDenied, None),
            failure(io::ErrorKind::NotFound, Some(&outcome.id)),
        ]
        .map(Item::from);
        assert_eq!(
            items[0],
            Item::Removed {
                record: outcome.id.clone(),
                freed_bytes: Some(30),
                reversible: true,
                errors: 2,
            }
        );
        assert!(matches!(
            &items[1],
            Item::Skipped { reason: ErrorKind::NotApplicable, message } if message == r"why\u{1b}[2K"
        ));
        assert!(matches!(
            items[2],
            Item::Skipped {
                reason: ErrorKind::NotRemovable,
                ..
            }
        ));
        assert!(matches!(items[3], Item::Failed { record: None, .. }));
        assert!(matches!(&items[4], Item::Failed { record: Some(id), .. } if *id == outcome.id));
    }

    #[test]
    fn a_full_batch_of_the_longest_failures_fits_one_frame() {
        // The most JSON per byte: control characters escape to `\u{..}` and then double their
        // backslash, and astral characters take four bytes.
        for unit in ["\u{1}", "\"\\", "𝄞", "\u{85}"] {
            let message = unit.repeat(MAX_MESSAGE_LEN);
            let results = (0..MAX_BATCH)
                .map(|_| {
                    Err(Failure {
                        error: io::Error::other(message.clone()),
                        record: Some("20260101T000000.000000Z-00000000000000ff".into()),
                    })
                })
                .collect();
            let response = Response::applied_many(results);
            let json = serde_json::to_vec(&response).unwrap();
            assert!(json.len() <= MAX_MESSAGE_LEN, "{unit:?}: {}", json.len());
            assert_eq!(serde_json::from_slice::<Response>(&json).unwrap(), response);
        }
    }

    #[test]
    fn command_lines_split_back_into_the_same_arguments() {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::UI::Shell::CommandLineToArgvW;
        use windows::core::HSTRING;
        let args: Vec<String> = [
            "plain",
            "",
            "with space",
            "tab\there",
            "quote\"inside",
            "\"",
            r"trailing\",
            r"trailing\\",
            r#"back\"slash"#,
            r#"back\\"slashes"#,
            r"C:\Program Files\App\",
            r"\\server\share\",
            "骰子 ☃ é",
            "--pipe",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 1",
        ]
        .map(String::from)
        .into();
        let line = format!(r#""C:\x\helper.exe" {}"#, command_line(&args));
        let parsed: Vec<String> = unsafe {
            let mut count = 0;
            let argv = CommandLineToArgvW(&HSTRING::from(line.as_str()), &mut count);
            assert!(!argv.is_null());
            let parsed = (0..count as usize)
                .map(|i| (*argv.add(i)).to_string().unwrap())
                .collect();
            LocalFree(Some(HLOCAL(argv.cast())));
            parsed
        };
        assert_eq!(parsed[0], r"C:\x\helper.exe");
        assert_eq!(parsed[1..], args[..], "{line}");
    }

    #[test]
    fn an_outcome_always_fits_a_frame_however_its_errors_escape() {
        // Each control character takes six bytes in JSON.
        let errors: Vec<String> = (0..21).map(|_| "\u{1}".repeat(1000)).collect();
        let outcome = Outcome {
            id: "20260101T000000.000000Z-00000000000000ff".into(),
            summary: "Permanently deleted 3 file(s) from this folder.".into(),
            freed_bytes: Some(30),
            reversible: false,
            errors,
        };
        let response = Response::applied(outcome.clone());
        let json = serde_json::to_vec(&response).unwrap();
        assert!(json.len() <= MAX_MESSAGE_LEN, "{}", json.len());
        let Response::Applied(sent) = response else {
            panic!("not an outcome");
        };
        assert!(sent.errors[0].contains("not shown"), "{}", sent.errors[0]);
        assert!(sent.errors.len() > 1 && sent.errors.len() < outcome.errors.len());
        let small = Outcome {
            errors: vec!["x".into()],
            ..outcome
        };
        assert_eq!(Response::applied(small.clone()), Response::Applied(small));
    }

    #[test]
    fn responses_round_trip() {
        let responses = [
            Response::Applied(Outcome {
                id: "20260101T000000.000000Z-00000000000000ff".into(),
                summary: "Permanently deleted 3 file(s) from this folder.".into(),
                freed_bytes: Some(30),
                reversible: false,
                errors: vec![r"C:\Windows\Temp\x.log: in use".into()],
            }),
            Response::Undone {},
            Response::error(ErrorKind::WrongUser, "elevate as the same user".into()),
        ];
        for response in responses {
            let json = serde_json::to_string(&response).unwrap();
            println!("{json}");
            assert_eq!(serde_json::from_str::<Response>(&json).unwrap(), response);
        }
    }

    #[test]
    fn long_error_messages_are_cut() {
        let Response::Error { message, .. } =
            Response::error(ErrorKind::Failed, "é".repeat(MAX_MESSAGE_LEN))
        else {
            panic!("not an error");
        };
        assert_eq!(message, "é".repeat(MAX_ERROR_MESSAGE / 2) + "…");
    }

    #[test]
    fn a_long_history_is_cut_to_fit_one_frame() {
        let record = |i: usize| Record {
            id: format!("{i:08}"),
            time: time::OffsetDateTime::UNIX_EPOCH,
            module: Module::Junk,
            subject: "x".repeat(500),
            subject_id: "x".into(),
            summary: "Permanently deleted 1 file(s) from this folder.".into(),
            freed_bytes: Some(1),
            reversible: false,
            undone: false,
            errors: vec!["e".repeat(200)],
        };
        let records: Vec<Record> = (0..500).map(record).collect();
        let Response::History {
            records: kept,
            omitted,
        } = Response::history(records.clone())
        else {
            panic!("not a history");
        };
        assert!(omitted > 0 && kept.len() + omitted == records.len());
        assert_eq!(kept, records[..kept.len()]);
        let json = serde_json::to_vec(&Response::History {
            records: kept,
            omitted,
        })
        .unwrap();
        assert!(json.len() <= MAX_MESSAGE_LEN);
        let few = Response::history(records[..3].to_vec());
        assert!(matches!(few, Response::History { records, omitted: 0 } if records.len() == 3));
    }
}
