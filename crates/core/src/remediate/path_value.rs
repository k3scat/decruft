//! Removing one entry from the data of a `PATH` registry value, and putting it back, without
//! changing anything else: the other entries, their order, their separators and whatever follows
//! the string's terminating NUL stay byte for byte as they were.

use std::io;

/// The data without `entry`, and the 0-based position it had among the `;`-separated entries.
/// Refuses unless exactly one entry is `entry`, compared exactly, so the entry removed is never
/// a guess.
pub fn remove(data: &[u8], entry: &str) -> io::Result<(Vec<u8>, usize)> {
    let entry = units(entry)?;
    let (text, rest) = split(data)?;
    let mut entries = entries(&text);
    let found: Vec<usize> = (entries.iter().enumerate())
        .filter(|(_, piece)| **piece == entry.as_slice())
        .map(|(i, _)| i)
        .collect();
    let index = match found.as_slice() {
        [index] => *index,
        [] => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the entry is no longer in PATH; nothing was changed",
            ));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the entry appears {} times in PATH, so which one to remove is ambiguous; \
                     nothing was changed",
                    found.len()
                ),
            ));
        }
    };
    entries.remove(index);
    Ok((join(&entries, rest), index))
}

/// The data with `entry` put back at `index`, or last when there are fewer entries now. Refuses
/// when the value already holds it.
pub fn insert(data: &[u8], entry: &str, index: usize) -> io::Result<Vec<u8>> {
    let entry = units(entry)?;
    let (text, rest) = split(data)?;
    let mut entries = entries(&text);
    if entries.contains(&entry.as_slice()) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the entry is in PATH again; nothing was changed",
        ));
    }
    let index = if index <= entries.len() {
        index
    } else {
        // Before a trailing separator, which would otherwise end up in front of the entry.
        entries.len() - usize::from(entries.last().is_some_and(|last| last.is_empty()))
    };
    entries.insert(index, &entry);
    Ok(join(&entries, rest))
}

/// Whether `entry` can be one entry of a `PATH` value.
pub fn is_entry(entry: &str) -> bool {
    !entry.trim().is_empty() && !entry.contains([';', '\0'])
}

fn units(entry: &str) -> io::Result<Vec<u16>> {
    if !is_entry(entry) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a single PATH entry; nothing was changed",
        ));
    }
    Ok(entry.encode_utf16().collect())
}

/// The UTF-16 text up to the first NUL, and the bytes from that NUL on.
fn split(data: &[u8]) -> io::Result<(Vec<u16>, &[u8])> {
    if !data.len().is_multiple_of(2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PATH holds an odd number of bytes, so it is not UTF-16 text; nothing was changed",
        ));
    }
    let units: Vec<u16> = (data.chunks_exact(2))
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    let rest = &data[units.len() * 2..];
    Ok((units, rest))
}

/// An empty value has no entries; otherwise every `;` separates two, which may be empty.
fn entries(text: &[u16]) -> Vec<&[u16]> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split(|&unit| unit == u16::from(b';')).collect()
}

fn join(entries: &[&[u16]], rest: &[u8]) -> Vec<u8> {
    let text = entries.join(&u16::from(b';'));
    (text.iter().flat_map(|unit| unit.to_le_bytes()))
        .chain(rest.iter().copied())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(text: &str) -> Vec<u8> {
        (text.encode_utf16().chain([0]))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn text(data: &[u8]) -> String {
        let (units, rest) = split(data).unwrap();
        assert_eq!(rest, [0, 0], "the terminator is kept");
        String::from_utf16(&units).unwrap()
    }

    /// Removes `entry` from `value`, checks what is left, then puts it back and checks that the
    /// value is byte for byte what it was.
    fn round_trip(value: &str, entry: &str, left: &str, index: usize) {
        let before = data(value);
        let (removed, at) = remove(&before, entry).unwrap();
        assert_eq!((text(&removed).as_str(), at), (left, index), "{value:?}");
        assert_eq!(insert(&removed, entry, at).unwrap(), before, "{value:?}");
    }

    #[test]
    fn only_the_entry_goes_and_everything_else_stays_as_written() {
        round_trip(r"C:\A;D:\Gone;C:\B", r"D:\Gone", r"C:\A;C:\B", 1);
        round_trip(r"D:\Gone;C:\A", r"D:\Gone", r"C:\A", 0);
        round_trip(r"C:\A;D:\Gone", r"D:\Gone", r"C:\A", 1);
        // Trailing separators and empty entries.
        round_trip(r"C:\A;D:\Gone;", r"D:\Gone", r"C:\A;", 1);
        round_trip(r"C:\A;;D:\Gone;;C:\B;", r"D:\Gone", r"C:\A;;;C:\B;", 2);
        round_trip(r"C:\A;;D:\Gone", r"D:\Gone", r"C:\A;", 2);
        // Quotes, spaces and variables are part of the entry's text.
        round_trip(
            r#"C:\A;"C:\Program Files\Gone";C:\B"#,
            r#""C:\Program Files\Gone""#,
            r"C:\A;C:\B",
            1,
        );
        round_trip(r"C:\A; D:\Gone ;C:\B", r" D:\Gone ", r"C:\A;C:\B", 1);
        round_trip(
            r"%SystemRoot%\system32;%ProgramFiles%\Gone\bin;%SystemRoot%",
            r"%ProgramFiles%\Gone\bin",
            r"%SystemRoot%\system32;%SystemRoot%",
            1,
        );
        round_trip(r"D:\Gone", r"D:\Gone", "", 0);
        // Text that is not valid Unicode elsewhere in the value is kept as it was.
        let mut odd: Vec<u16> = r"C:\A;".encode_utf16().collect();
        odd.push(0xD800);
        odd.extend(r";D:\Gone".encode_utf16().chain([0]));
        let before: Vec<u8> = odd.iter().flat_map(|u| u.to_le_bytes()).collect();
        let (removed, at) = remove(&before, r"D:\Gone").unwrap();
        assert_eq!(insert(&removed, r"D:\Gone", at).unwrap(), before);
    }

    #[test]
    fn spelling_matters_and_a_copy_spelt_differently_is_another_entry() {
        round_trip(r"D:\Gone;C:\A;d:\GONE", r"D:\Gone", r"C:\A;d:\GONE", 0);
        round_trip(r"D:\Gone;D:\Gone\", r"D:\Gone\", r"D:\Gone", 1);
        let value = data(r"C:\A;d:\gone");
        let error = remove(&value, r"D:\Gone").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn an_entry_written_twice_is_ambiguous_and_left_alone() {
        let value = data(r"D:\Gone;C:\A;D:\Gone");
        let error = remove(&value, r"D:\Gone").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("2 times"), "{error}");
    }

    #[test]
    fn undo_puts_the_entry_back_where_it_was_around_what_changed_since() {
        let (removed, at) = remove(&data(r"C:\A;D:\Gone;C:\B"), r"D:\Gone").unwrap();
        // Another program appended an entry since: it stays.
        let appended = data(&format!(r"{};C:\New", text(&removed)));
        assert_eq!(
            text(&insert(&appended, r"D:\Gone", at).unwrap()),
            r"C:\A;D:\Gone;C:\B;C:\New"
        );
        // Fewer entries than the position: it goes last, before a trailing separator.
        assert_eq!(
            text(&insert(&data(r"C:\A"), r"D:\Gone", 5).unwrap()),
            r"C:\A;D:\Gone"
        );
        assert_eq!(
            text(&insert(&data(r"C:\A;"), r"D:\Gone", 5).unwrap()),
            r"C:\A;D:\Gone;"
        );
        assert_eq!(text(&insert(&data(""), r"D:\Gone", 3).unwrap()), r"D:\Gone");
        // Already back: nothing is written twice.
        let back = data(r"C:\A;C:\B;D:\Gone");
        let error = insert(&back, r"D:\Gone", at).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn a_value_made_only_of_the_entry_and_empty_entries_loses_those_separators() {
        // `;` alone and an empty value read the same, so the separator cannot be told back.
        let (removed, at) = remove(&data(r"D:\Gone;"), r"D:\Gone").unwrap();
        assert_eq!(text(&removed), "");
        assert_eq!(text(&insert(&removed, r"D:\Gone", at).unwrap()), r"D:\Gone");
    }

    #[test]
    fn data_after_the_terminator_and_a_missing_terminator_are_kept() {
        let mut value = data(r"C:\A;D:\Gone");
        value.extend([b'x', 0, 0, 0]);
        let (removed, at) = remove(&value, r"D:\Gone").unwrap();
        assert!(removed.ends_with(&[0, 0, b'x', 0, 0, 0]));
        assert_eq!(insert(&removed, r"D:\Gone", at).unwrap(), value);

        let unterminated: Vec<u8> = (r"D:\Gone;C:\A".encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        let (removed, at) = remove(&unterminated, r"D:\Gone").unwrap();
        assert_eq!(removed.len(), r"C:\A".len() * 2);
        assert_eq!(insert(&removed, r"D:\Gone", at).unwrap(), unterminated);
    }

    #[test]
    fn what_is_not_one_entry_of_text_is_refused() {
        let value = data(r"C:\A;D:\Gone");
        for entry in ["", "  ", r"C:\A;D:\Gone", "D:\\Gone\0"] {
            let error = remove(&value, entry).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{entry:?}");
            assert_eq!(
                insert(&value, entry, 0).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let error = remove(&value[1..], r"D:\Gone").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
