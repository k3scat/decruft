//! One JSON file per record, named after its id.

use std::fs::{self, File};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use time::{OffsetDateTime, UtcOffset};

use super::{Entry, Record};

/// The UTC time to the microsecond, then 64 random bits.
pub(super) fn new_id(time: OffsetDateTime) -> String {
    let t = time.to_offset(UtcOffset::UTC);
    // `RandomState` keys are seeded from the OS random generator and differ per instance.
    let random = RandomState::new().hash_one(t.unix_timestamp_nanos());
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}.{:06}Z-{random:016x}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.microsecond()
    )
}

/// Writes a new record and flushes it to disk before returning.
pub(super) fn create(dir: &Path, entry: &Entry) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut file = File::create_new(path(dir, &entry.record.id)?)?;
    file.write_all(&serde_json::to_vec_pretty(entry)?)?;
    file.sync_all()
}

/// Replaces a record in one step, so a crash leaves either version whole.
pub(super) fn replace(dir: &Path, entry: &Entry) -> io::Result<()> {
    let path = path(dir, &entry.record.id)?;
    let temp = path.with_extension("tmp");
    let mut file = File::create(&temp)?;
    file.write_all(&serde_json::to_vec_pretty(entry)?)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, path)
}

pub(super) fn load(dir: &Path, id: &str) -> io::Result<Entry> {
    let text = fs::read(path(dir, id)?).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => {
            io::Error::new(error.kind(), format!("no removal {id} in the history"))
        }
        _ => error,
    })?;
    let entry: Entry = serde_json::from_slice(&text)?;
    if entry.record.id != id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("history file {id} holds record {}", entry.record.id),
        ));
    }
    Ok(entry)
}

/// Every record, newest first. A missing folder is an empty history; an unreadable record is an
/// error rather than silently left out.
pub(super) fn list(dir: &Path) -> io::Result<Vec<Record>> {
    let entries = match fs::read_dir(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut records = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "json") {
            let entry: Entry = serde_json::from_slice(&fs::read(&path)?).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: {error}", path.display()),
                )
            })?;
            records.push(entry.record);
        }
    }
    records.sort_by(|a, b| b.id.cmp(&a.id));
    Ok(records)
}

/// Exactly the form [`new_id`] produces, so no id can name another file, leave the folder or
/// be a device name such as `CON` or `COM1`.
pub(super) fn is_id(id: &str) -> bool {
    const FORM: &[u8] = b"00000000T000000.000000Z-ffffffffffffffff";
    id.len() == FORM.len()
        && id.bytes().zip(FORM).all(|(byte, &form)| match form {
            b'0' => byte.is_ascii_digit(),
            b'f' => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            literal => byte == literal,
        })
}

fn path(dir: &Path, id: &str) -> io::Result<PathBuf> {
    if !is_id(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{id}` is not a history id"),
        ));
    }
    Ok(dir.join(format!("{id}.json")))
}
