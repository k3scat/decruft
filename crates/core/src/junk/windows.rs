use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows::Win32::Foundation::{
    ERROR_NO_MORE_FILES, HANDLE, NTSTATUS, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::Win32::UI::Shell::*;
use windows::core::{GUID, PWSTR};

use super::rules::{Folder, Folders};

const USER_FOLDERS: [(Folder, GUID); 11] = [
    (Folder::LocalAppData, FOLDERID_LocalAppData),
    (Folder::LocalAppDataLow, FOLDERID_LocalAppDataLow),
    (Folder::RoamingAppData, FOLDERID_RoamingAppData),
    (Folder::Profile, FOLDERID_Profile),
    (Folder::Users, FOLDERID_UserProfiles),
    (Folder::Documents, FOLDERID_Documents),
    (Folder::Desktop, FOLDERID_Desktop),
    (Folder::Pictures, FOLDERID_Pictures),
    (Folder::Downloads, FOLDERID_Downloads),
    (Folder::Music, FOLDERID_Music),
    (Folder::Videos, FOLDERID_Videos),
];

/// Folders this user's rules resolve against; folders Windows cannot resolve are left out.
pub fn known_folders() -> Folders {
    let mut folders = machine_folders();
    folders.extend(
        USER_FOLDERS
            .iter()
            .filter_map(|(folder, id)| Some((*folder, known_folder(id)?))),
    );
    // Temp has no known folder id; `temp_dir` calls GetTempPath2W, the documented way to get it.
    folders.insert(Folder::Temp, std::env::temp_dir());
    folders
}

/// The machine-wide folders only, from trusted sources: known folder redirection and the
/// environment are the user's to change.
pub fn machine_folders() -> Folders {
    [
        (Folder::Windows, "SystemRoot"),
        (Folder::ProgramData, "ProgramData"),
        (Folder::ProgramFiles, "ProgramFiles"),
        (Folder::ProgramFilesX86, "ProgramFiles(x86)"),
    ]
    .into_iter()
    .filter_map(|(folder, name)| Some((folder, PathBuf::from(crate::machine::variable(name)?))))
    .collect()
}

pub(crate) fn known_folder(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let path = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let result = PathBuf::from(OsString::from_wide(path.as_wide()));
        CoTaskMemFree(Some(path.0 as *const _));
        Some(result)
    }
}

pub(crate) fn nt(status: NTSTATUS) -> io::Result<()> {
    if status.is_ok() {
        return Ok(());
    }
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(io::Error::from_raw_os_error(code as i32))
}

/// A file or directory opened by handle. Everything below works on handles: no path is resolved
/// again once the root is open, so nothing can be redirected between a check and a deletion.
pub(crate) struct Handle(OwnedHandle);

/// An entry as its handle describes it.
pub(crate) struct Info {
    pub reparse: bool,
    pub dir: bool,
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub created: Option<SystemTime>,
}

impl Handle {
    /// Opens the directory `path` without following a link at its last component, and checks
    /// through the handle that it is a real directory whose final path is exactly `path`.
    pub(crate) fn open_root(path: &Path) -> io::Result<Handle> {
        // Not shared for deletion: the root cannot be renamed or replaced while it is walked.
        let file = OpenOptions::new()
            .access_mode((FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE).0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(path)?;
        let root = Handle(file.into());
        let info = root.info()?;
        if info.reparse || !info.dir || root.final_path()? != path {
            return Err(io::Error::other("not a real folder at that path"));
        }
        Ok(root)
    }

    /// Opens the entry `name` of this directory relative to its handle. A link is opened as
    /// itself, never followed. With `dir`, only a directory opens (to list and delete it),
    /// otherwise only a non-directory (to delete it); the file system refuses the other kind.
    pub(crate) fn open_child(&self, name: &OsStr, dir: bool) -> io::Result<Handle> {
        let mut wide: Vec<u16> = name.encode_wide().collect();
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "not a single file name");
        if wide.is_empty() || wide.iter().any(|&c| c == 0 || c == u16::from(b'\\')) {
            return Err(invalid());
        }
        let len = u16::try_from(wide.len() * 2).map_err(|_| invalid())?;
        let name = UNICODE_STRING {
            Length: len,
            MaximumLength: len,
            Buffer: PWSTR(wide.as_mut_ptr()),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: self.raw(),
            ObjectName: &name,
            ..Default::default()
        };
        // A directory is not shared for deletion while open, so it cannot be moved away mid-walk.
        let (access, share, kind) = if dir {
            (
                FILE_LIST_DIRECTORY | DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_DIRECTORY_FILE,
            )
        } else {
            (
                DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_NON_DIRECTORY_FILE,
            )
        };
        let mut handle = HANDLE::default();
        let mut status_block = IO_STATUS_BLOCK::default();
        nt(unsafe {
            NtCreateFile(
                &mut handle,
                access,
                &attributes,
                &mut status_block,
                None,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                share,
                FILE_OPEN,
                FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | kind,
                None,
                0,
            )
        })?;
        Ok(Handle(unsafe { OwnedHandle::from_raw_handle(handle.0) }))
    }

    /// The names in this directory except `.` and `..`, each with whether it was listed as a
    /// directory. The listing is only a hint: an entry can change before it is opened.
    pub(crate) fn list(&self) -> io::Result<Vec<(OsString, bool)>> {
        // u64 elements keep the buffer aligned for FILE_FULL_DIR_INFO.
        let mut buffer = vec![0u64; 8 * 1024];
        let mut names = Vec::new();
        loop {
            let filled = unsafe {
                GetFileInformationByHandleEx(
                    self.raw(),
                    FileFullDirectoryInfo,
                    buffer.as_mut_ptr().cast(),
                    (buffer.len() * 8) as u32,
                )
            };
            match filled {
                Err(error) if error.code() == ERROR_NO_MORE_FILES.to_hresult() => return Ok(names),
                result => result?,
            }
            let mut entry = buffer.as_ptr().cast::<FILE_FULL_DIR_INFO>();
            loop {
                // SAFETY: the system filled the buffer with a chain of aligned entries.
                let (next, attributes, name) = unsafe {
                    let name = std::slice::from_raw_parts(
                        (&raw const (*entry).FileName).cast::<u16>(),
                        (*entry).FileNameLength as usize / 2,
                    );
                    ((*entry).NextEntryOffset, (*entry).FileAttributes, name)
                };
                let dot = u16::from(b'.');
                if name != [dot] && name != [dot, dot] {
                    names.push((
                        OsString::from_wide(name),
                        attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
                    ));
                }
                if next == 0 {
                    break;
                }
                entry = unsafe { entry.byte_add(next as usize) };
            }
        }
    }

    pub(crate) fn info(&self) -> io::Result<Info> {
        let mut basic = FILE_BASIC_INFO::default();
        let mut standard = FILE_STANDARD_INFO::default();
        unsafe {
            GetFileInformationByHandleEx(
                self.raw(),
                FileBasicInfo,
                (&raw mut basic).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )?;
            GetFileInformationByHandleEx(
                self.raw(),
                FileStandardInfo,
                (&raw mut standard).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )?;
        }
        Ok(Info {
            reparse: basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
            dir: standard.Directory != 0,
            len: standard.EndOfFile as u64,
            modified: system_time(basic.LastWriteTime),
            created: system_time(basic.CreationTime),
        })
    }

    /// Deletes the opened entry once its last handle closes; a directory only if it is empty.
    pub(crate) fn delete(self) -> io::Result<()> {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        unsafe {
            SetFileInformationByHandle(
                self.raw(),
                FileDispositionInfo,
                (&raw const disposition).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        }?;
        Ok(())
    }

    fn final_path(&self) -> io::Result<PathBuf> {
        let mut buffer = vec![0u16; 32 * 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(self.raw(), &mut buffer, GETFINALPATHNAMEBYHANDLE_FLAGS(0))
        } as usize;
        if len == 0 || len >= buffer.len() {
            return Err(io::Error::last_os_error());
        }
        Ok(PathBuf::from(OsString::from_wide(&buffer[..len])))
    }

    fn raw(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }
}

/// A FILETIME count of 100 ns intervals since 1601; `None` when unset.
fn system_time(ticks: i64) -> Option<SystemTime> {
    const UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;
    let since_unix = ticks.checked_sub(UNIX_EPOCH_TICKS)?;
    let offset = Duration::from_nanos(since_unix.unsigned_abs()) * 100;
    match ticks {
        ..=0 => None,
        _ if since_unix >= 0 => SystemTime::UNIX_EPOCH.checked_add(offset),
        _ => SystemTime::UNIX_EPOCH.checked_sub(offset),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_folders_are_the_trusted_machine_wide_ones_only() {
        let folders = machine_folders();
        assert_eq!(folders.len(), 4);
        assert!(folders.keys().all(|folder| folder.is_machine_wide()));
        let windows = crate::machine::variable("SystemRoot").unwrap();
        assert_eq!(folders[&Folder::Windows], Path::new(windows));
    }
}
