use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::Win32::Foundation::{HANDLE, HLOCAL};
use windows::Win32::Security::Authentication::Identity::{GetUserNameExW, NameSamCompatible};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
    GetSecurityDescriptorControl, GetTokenInformation, LookupAccountNameW, LookupAccountSidW,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SID_NAME_USE,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{HSTRING, Owned, PWSTR};

use super::{ALLOWED, Ace, Acl, DENIED};

/// Opens the file or folder at `path` itself, never what a link there points to.
pub fn open(path: &Path, access: u32, share: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(access)
        .share_mode(share)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
}

/// Whether the opened object is a folder (`dir`) or a file, and not a link of any kind.
pub fn is_real(file: &File, dir: bool) -> io::Result<bool> {
    let attributes = file.metadata()?.file_attributes();
    Ok(attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
        && (attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0) == dir)
}

impl Acl {
    /// Needs a handle with `READ_CONTROL`.
    pub fn read(file: &File) -> io::Result<Acl> {
        let mut owner = PSID::default();
        let mut dacl = std::ptr::null_mut::<ACL>();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            GetSecurityInfo(
                HANDLE(file.as_raw_handle()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                Some(&mut dacl),
                None,
                Some(&mut descriptor),
            )
            .ok()?;
            // `owner` and `dacl` point into the descriptor.
            let _free = Owned::new(HLOCAL(descriptor.0));
            let (mut control, mut revision) = (0, 0);
            GetSecurityDescriptorControl(descriptor, &mut control, &mut revision)?;
            let aces = if dacl.is_null() {
                None
            } else {
                let mut aces = Vec::new();
                for index in 0..(*dacl).AceCount {
                    let mut ace = std::ptr::null_mut();
                    GetAce(dacl, index.into(), &mut ace)?;
                    let header = *ace.cast::<ACE_HEADER>();
                    // Allow and deny entries share this layout, the SID starting at `SidStart`.
                    let (mask, sid) = if matches!(header.AceType, ALLOWED | DENIED) {
                        let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                        let sid = PSID((&raw mut (*ace).SidStart).cast());
                        ((*ace).Mask, sid_string(sid)?)
                    } else {
                        (0, String::new())
                    };
                    aces.push(Ace {
                        kind: header.AceType,
                        flags: header.AceFlags,
                        mask,
                        sid,
                    });
                }
                Some(aces)
            };
            Ok(Acl {
                owner: sid_string(owner)?,
                protected: control & SE_DACL_PROTECTED.0 != 0,
                aces,
            })
        }
    }
}

/// `sid` followed by its account name when that is known without asking a domain controller:
/// for well-known and built-in SIDs, and for the current user.
pub fn describe(sid: &str) -> String {
    match account_name(sid) {
        Some(name) => format!("{sid} ({name})"),
        None => sid.to_owned(),
    }
}

/// The account name of `sid` when it is known without asking a domain controller, as for
/// [`describe`].
pub fn account_name(sid: &str) -> Option<String> {
    if current_user_sid().is_ok_and(|me| me == sid) {
        // From the logon session; looking the SID up may need a domain controller.
        let mut name = [0u16; 512];
        let mut len = name.len() as u32;
        let found =
            unsafe { GetUserNameExW(NameSamCompatible, Some(PWSTR(name.as_mut_ptr())), &mut len) };
        return (found != 0).then(|| String::from_utf16_lossy(&name[..len as usize]));
    }
    // Domain and Microsoft Entra ID accounts may need a domain controller; local accounts share
    // the domain prefix and are left out with them.
    if sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-") {
        return None;
    }
    let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
    let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
    unsafe {
        let mut parsed = PSID::default();
        ConvertStringSidToSidW(&HSTRING::from(sid), &mut parsed).ok()?;
        let _free = Owned::new(HLOCAL(parsed.0));
        LookupAccountSidW(
            None,
            parsed,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut SID_NAME_USE::default(),
        )
        .ok()?;
    }
    let name = String::from_utf16_lossy(&name[..name_len as usize]);
    Some(match &domain[..domain_len as usize] {
        [] => name,
        domain => format!(r"{}\{name}", String::from_utf16_lossy(domain)),
    })
}

/// The string SID of an account given by name (`SYSTEM`, `BUILTIN\Users`) or already as a SID.
pub fn account_sid(account: &str) -> Option<String> {
    if account.starts_with("S-1-") {
        return Some(account.to_owned());
    }
    let mut sid = [0u64; 9];
    let mut sid_len = size_of_val(&sid) as u32;
    let mut domain = [0u16; 256];
    let mut domain_len = domain.len() as u32;
    unsafe {
        LookupAccountNameW(
            None,
            &HSTRING::from(account),
            Some(PSID(sid.as_mut_ptr().cast())),
            &mut sid_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut SID_NAME_USE::default(),
        )
        .ok()?;
        sid_string(PSID(sid.as_mut_ptr().cast())).ok()
    }
}

/// The string SID (`S-1-5-21-...`) of the user owning the current process token.
pub fn current_user_sid() -> io::Result<String> {
    unsafe {
        let mut token = Owned::<HANDLE>::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *token)?;
        let mut len = 0;
        let _ = GetTokenInformation(*token, TokenUser, None, 0, &mut len);
        // u64 elements keep the buffer aligned for the pointers inside TOKEN_USER.
        let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
        GetTokenInformation(
            *token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            len,
            &mut len,
        )?;
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        sid_string(user.User.Sid)
    }
}

pub(crate) unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut text = PWSTR::null();
    unsafe {
        ConvertSidToStringSidW(sid, &mut text)?;
        let _free = Owned::new(HLOCAL(text.0.cast()));
        text.to_string()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}
