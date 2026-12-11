//! Reading, deleting and restoring registry data below a root key (a hive in production, a test
//! key in tests). Every key on the way is opened in the 64-bit view without following registry
//! links, refusing any it meets, so nothing outside the given path is read, deleted or written.

use std::io;
use std::ops::Deref;

use windows::Wdk::System::Registry::NtDeleteKey;
use windows::Win32::Foundation::{HANDLE, LPARAM, WPARAM};
use windows::Win32::Storage::FileSystem::DELETE;
use windows::Win32::System::Registry::{
    HKEY, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, KEY_WRITE,
    REG_CREATE_KEY_DISPOSITION, REG_CREATED_NEW_KEY, REG_LINK, REG_OPTION_NON_VOLATILE,
    REG_OPTION_OPEN_LINK, REG_SAM_FLAGS, REG_VALUE_TYPE, RegCreateKeyExW, RegOpenKeyExW,
    RegSetValueExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows::core::{HSTRING, PCWSTR, w};
use windows_registry::{Key, Type};

use super::{KeyData, ValueData};
use crate::junk::windows::nt;

/// A root removals act below: a predefined key, or one opened for them.
pub enum Root<'a> {
    Borrowed(&'a Key),
    Owned(Key),
}

impl Deref for Root<'_> {
    type Target = Key;

    fn deref(&self) -> &Key {
        match self {
            Root::Borrowed(key) => key,
            Root::Owned(key) => key,
        }
    }
}

/// The root of the current user's own classes hive, `HKEY_USERS\<SID>_Classes`.
/// `HKCU\SOFTWARE\Classes` is a registry link to it, which [`open`] refuses to follow, and
/// `RegOpenUserClassesRoot` gives the view merged with the machine's classes, so neither is used.
pub fn user_classes() -> io::Result<Key> {
    let classes = format!("{}_Classes", crate::security::current_user_sid()?);
    open_child(windows_registry::USERS, &classes, KEY_READ)
}

/// Tells running programs, Explorer among them, that the environment changed, so that programs
/// started from now on get the new one. Best effort: a program that does not answer within the
/// timeout misses it.
pub fn environment_changed() {
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(w!("Environment").as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            5000,
            None,
        );
    }
}

/// The key at `path` with all its values and subkeys.
pub fn read_key(root: &Key, path: &str) -> io::Result<KeyData> {
    let (_, name) = split(path)?;
    read_tree(&open(root, path, KEY_READ)?, name)
}

pub fn read_value(root: &Key, key: &str, name: &str) -> io::Result<ValueData> {
    read(&open(root, key, KEY_READ)?, name.into())
}

/// Deletes the key at `path` with everything in it. Every key of the tree is opened for deletion
/// first, so a link or a key that may not be deleted fails the call before anything is deleted.
pub fn delete_key(root: &Key, path: &str) -> io::Result<()> {
    let (parent, name) = split(path)?;
    let parent = open(root, parent, KEY_READ)?;
    delete_tree(open_child(&parent, name, DELETE_ACCESS)?)
}

fn delete_tree(key: Key) -> io::Result<()> {
    let mut tree = Vec::new();
    open_tree(key, &mut tree)?;
    // Through the handles, deepest first: deleting by name would follow a link planted since.
    for key in tree.iter().rev() {
        nt(unsafe { NtDeleteKey(HANDLE(key.as_raw())) })?;
    }
    Ok(())
}

const DELETE_ACCESS: REG_SAM_FLAGS = REG_SAM_FLAGS(KEY_READ.0 | DELETE.0);

/// Appends `key` and then its subkeys, each before its own subkeys.
fn open_tree(key: Key, tree: &mut Vec<Key>) -> io::Result<()> {
    let subkeys = (key.keys()?)
        .map(|name| open_child(&key, &name, DELETE_ACCESS))
        .collect::<io::Result<Vec<_>>>()?;
    tree.push(key);
    for subkey in subkeys {
        open_tree(subkey, tree)?;
    }
    Ok(())
}

pub fn delete_value(root: &Key, key: &str, name: &str) -> io::Result<()> {
    Ok(open(root, key, KEY_READ | KEY_SET_VALUE)?.remove_value(name)?)
}

/// Recreates the key at `path` exactly as saved, all or nothing: refuses when it exists, and
/// deletes what it created when writing fails part way.
pub fn restore_key(root: &Key, path: &str, data: &KeyData) -> io::Result<()> {
    let (parent, name) = split(path)?;
    let parent = open(root, parent, KEY_READ)?;
    absent(open_child(&parent, name, KEY_READ).map(drop), path)?;
    let key = create_new(&parent, name)?;
    // Everything below `key` was created here, so deleting the tree removes only that.
    fill_tree(&key, data).inspect_err(|_| {
        let _ = delete_tree(key);
    })
}

/// Recreates a value exactly as saved. Refuses when the key already has a value of that name.
pub fn restore_value(root: &Key, key: &str, value: &ValueData) -> io::Result<()> {
    let handle = open(root, key, KEY_READ | KEY_SET_VALUE)?;
    absent(
        handle.get_type(&value.name).map(drop).map_err(Into::into),
        &format!("{key}\\{}", value.name),
    )?;
    write(&handle, value)
}

/// Writes `data` over the value `expected` names, keeping its type, in one write and only if the
/// value still holds what `expected` says. Reads it back and, if that is not what was written,
/// writes `expected` back.
pub fn replace_value(root: &Key, key: &str, expected: &ValueData, data: Vec<u8>) -> io::Result<()> {
    let handle = open(root, key, KEY_READ | KEY_SET_VALUE)?;
    let name = format!(r"{key}\{}", expected.name);
    if read(&handle, expected.name.clone())? != *expected {
        return Err(io::Error::other(format!(
            "{name} changed since it was read; nothing was changed"
        )));
    }
    let wanted = ValueData {
        data,
        ..expected.clone()
    };
    write(&handle, &wanted)?;
    let why = match read(&handle, wanted.name.clone()) {
        Ok(found) if found == wanted => return Ok(()),
        Ok(_) => "read back differently from what was written".to_string(),
        Err(error) => format!("could not be read back ({error})"),
    };
    Err(io::Error::other(match write(&handle, expected) {
        Ok(()) => format!("{name} {why}, so its previous data was written back"),
        Err(error) => format!(
            "{name} {why}, and writing its previous data back failed too ({error}); check it \
             by hand"
        ),
    }))
}

fn read_tree(key: &Key, name: &str) -> io::Result<KeyData> {
    Ok(KeyData {
        name: name.into(),
        values: key
            .values()?
            .map(|(name, _)| read(key, name))
            .collect::<io::Result<_>>()?,
        subkeys: key
            .keys()?
            .map(|name| read_tree(&open_child(key, &name, KEY_READ)?, &name))
            .collect::<io::Result<_>>()?,
    })
}

/// Reading by name also catches a name that did not survive conversion from UTF-16.
fn read(key: &Key, name: String) -> io::Result<ValueData> {
    let value = key.get_value(&name)?;
    Ok(ValueData {
        name,
        kind: value.ty().into(),
        data: value.to_vec(),
    })
}

/// Writes the bytes as saved, even string data that is not NUL-terminated.
fn write(key: &Key, value: &ValueData) -> io::Result<()> {
    unsafe {
        RegSetValueExW(
            HKEY(key.as_raw()),
            &HSTRING::from(value.name.as_str()),
            None,
            REG_VALUE_TYPE(value.kind),
            Some(&value.data),
        )
    }
    .ok()?;
    Ok(())
}

fn fill_tree(key: &Key, data: &KeyData) -> io::Result<()> {
    for value in &data.values {
        write(key, value)?;
    }
    for subkey in &data.subkeys {
        fill_tree(&create_new(key, &subkey.name)?, subkey)?;
    }
    Ok(())
}

/// Creates the subkey `name`; fails, keeping nothing, when it already exists.
fn create_new(parent: &Key, name: &str) -> io::Result<Key> {
    check_name(name)?;
    let mut handle = HKEY::default();
    let mut disposition = REG_CREATE_KEY_DISPOSITION::default();
    unsafe {
        RegCreateKeyExW(
            HKEY(parent.as_raw()),
            &HSTRING::from(name),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            DELETE_ACCESS | KEY_WRITE | KEY_WOW64_64KEY,
            None,
            &mut handle,
            Some(&mut disposition),
        )
    }
    .ok()?;
    // SAFETY: the handle was just opened and nothing else owns it; `Key` closes it on drop.
    let key = unsafe { Key::from_raw(handle.0) };
    if disposition != REG_CREATED_NEW_KEY {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{name} exists again; restoring would overwrite it, so nothing was changed"),
        ));
    }
    Ok(key)
}

/// An empty name would open the parent itself, and a NUL would end the name early.
fn check_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty or truncated registry key name",
        ));
    }
    Ok(())
}

fn absent(found: io::Result<()>, what: &str) -> io::Result<()> {
    match found {
        Ok(()) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{what} exists again; restoring would overwrite it, so nothing was changed"),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn split(path: &str) -> io::Result<(&str, &str)> {
    path.rsplit_once('\\').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{path} is not below a key"),
        )
    })
}

/// Opens `path` below `root` one key at a time, with `access` on the last one.
fn open(root: &Key, path: &str, access: REG_SAM_FLAGS) -> io::Result<Key> {
    let mut names = path.split('\\').peekable();
    let mut key = None;
    while let Some(name) = names.next() {
        let access = if names.peek().is_some() {
            KEY_READ
        } else {
            access
        };
        key = Some(open_child(key.as_ref().unwrap_or(root), name, access)?);
    }
    key.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
}

fn open_child(parent: &Key, name: &str, access: REG_SAM_FLAGS) -> io::Result<Key> {
    check_name(name)?;
    let mut handle = HKEY::default();
    unsafe {
        RegOpenKeyExW(
            HKEY(parent.as_raw()),
            &HSTRING::from(name),
            Some(REG_OPTION_OPEN_LINK.0),
            access | KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut handle,
        )
    }
    .ok()?;
    // SAFETY: the handle was just opened and nothing else owns it; `Key` closes it on drop.
    let key = unsafe { Key::from_raw(handle.0) };
    if matches!(key.get_type("SymbolicLinkValue"), Ok(Type::Other(kind)) if kind == REG_LINK.0) {
        return Err(io::Error::other(format!(
            "{name} is a registry link; nothing was changed"
        )));
    }
    Ok(key)
}
