use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};

use decruft_helper::protocol::{MAX_MESSAGE_LEN, PIPE_ACCESS};
use windows::Win32::Foundation::{ERROR_NO_DATA, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_OUTBOUND};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::core::{HSTRING, Owned, PWSTR};

/// Creates the single pipe instance, readable only by `user_sid`; the helper only writes to it.
/// Fails if any pipe with this name already exists.
pub fn create(path: &str, user_sid: &str) -> io::Result<File> {
    let sddl = HSTRING::from(format!("D:P(A;;{PIPE_ACCESS:#x};;;{user_sid})"));
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &sddl,
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }?;
    let _free = unsafe { Owned::new(HLOCAL(descriptor.0)) };
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let handle = unsafe {
        CreateNamedPipeW(
            &HSTRING::from(path),
            PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            MAX_MESSAGE_LEN as u32,
            0,
            0,
            Some(&attributes),
        )
    };
    if handle.is_invalid() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

/// Blocks until process `expected_pid` is connected, disconnecting any other client.
pub fn accept(pipe: &File, expected_pid: u32) -> io::Result<()> {
    let handle = HANDLE(pipe.as_raw_handle());
    loop {
        // A client that connected before this call yields ERROR_PIPE_CONNECTED; one that also
        // closed again yields ERROR_NO_DATA and must be disconnected before the next wait.
        let connected = match unsafe { ConnectNamedPipe(handle, None) } {
            Ok(()) => true,
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => true,
            Err(e) if e.code() == ERROR_NO_DATA.to_hresult() => false,
            Err(e) => return Err(e.into()),
        };
        let mut pid = 0;
        if connected
            && unsafe { GetNamedPipeClientProcessId(handle, &mut pid) }.is_ok()
            && pid == expected_pid
        {
            return Ok(());
        }
        unsafe { DisconnectNamedPipe(handle) }?;
    }
}

/// Accepts only a SID already in canonical `S-1-...` form, so it can be embedded in SDDL
/// verbatim: no SDDL syntax and no aliases such as `WD`.
pub fn validate_sid(sid: &str) -> io::Result<()> {
    let canonical = unsafe {
        let mut parsed = PSID::default();
        ConvertStringSidToSidW(&HSTRING::from(sid), &mut parsed)?;
        let _free_sid = Owned::new(HLOCAL(parsed.0));
        let mut string = PWSTR::null();
        ConvertSidToStringSidW(parsed, &mut string)?;
        let _free_string = Owned::new(HLOCAL(string.0.cast()));
        string.to_string().ok()
    };
    if canonical.as_deref() != Some(sid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "user SID must be in canonical S-1-... form",
        ));
    }
    Ok(())
}
