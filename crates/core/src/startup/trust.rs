//! Authenticode verification, embedded or through the catalogs Windows has installed, without
//! going online.

use std::fs::File;
use std::os::windows::io::AsRawHandle;

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use windows::Win32::Foundation::{
    CERT_E_EXPIRED, CERT_E_REVOCATION_FAILURE, CERT_E_UNTRUSTEDROOT, CRYPT_E_REVOKED, HANDLE, HWND,
    INVALID_HANDLE_VALUE, TRUST_E_BAD_DIGEST, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE,
    TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    CERT_CHAIN_CONTEXT, CERT_CHAIN_POLICY_FLAGS, CERT_CHAIN_POLICY_MICROSOFT_ROOT,
    CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CertGetNameStringW, CertVerifyCertificateChainPolicy,
    MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_WHOLECHAIN,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain,
    WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::core::{HRESULT, HSTRING, PCWSTR, w};

use super::Signature;

/// Microsoft signs third-party drivers it has tested with this certificate. It chains to a
/// Microsoft root but does not make the driver part of Windows.
const HARDWARE_PUBLISHER: &str = "Microsoft Windows Hardware Compatibility Publisher";

/// Catalog administrator contexts for SHA-256 and SHA-1 catalogs, opened once per scan.
pub(super) struct Verifier {
    admins: Vec<isize>,
}

impl Default for Verifier {
    fn default() -> Self {
        let admins = [Some(w!("SHA256")), None]
            .into_iter()
            .filter_map(|algorithm| {
                let mut admin = 0;
                let algorithm = algorithm.unwrap_or(PCWSTR::null());
                unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, None) }
                    .ok()
                    .map(|_| admin)
            })
            .collect();
        Verifier { admins }
    }
}

impl Drop for Verifier {
    fn drop(&mut self) {
        for &admin in &self.admins {
            let _ = unsafe { CryptCATAdminReleaseContext(admin, 0) };
        }
    }
}

impl Verifier {
    /// Checks the embedded signature, and when there is none, the catalogs. Revocation is
    /// checked for the whole chain against cached revocation lists only: nothing is fetched.
    pub(super) fn verify(&self, path: &str) -> Signature {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) => return Signature::Unreadable(error.to_string()),
        };
        let handle = HANDLE(file.as_raw_handle());
        let wide = HSTRING::from(path);
        let mut info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            hFile: handle,
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data = trust_data();
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut info;
        let (status, signer) = unsafe { verify_trust(&mut data) };
        match status {
            status
                if [
                    TRUST_E_NOSIGNATURE,
                    TRUST_E_SUBJECT_FORM_UNKNOWN,
                    TRUST_E_PROVIDER_UNKNOWN,
                ]
                .contains(&status) =>
            {
                self.catalog(handle, &wide)
                    .unwrap_or(if status == TRUST_E_NOSIGNATURE {
                        Signature::Unsigned
                    } else {
                        Signature::NotSignable
                    })
            }
            status => signature(status, signer, None),
        }
    }

    fn catalog(&self, handle: HANDLE, path: &HSTRING) -> Option<Signature> {
        let mut last = None;
        for &admin in &self.admins {
            let mut len = 0;
            let _ = unsafe {
                CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, None, None)
            };
            let mut hash = vec![0u8; len as usize];
            if len == 0
                || unsafe {
                    CryptCATAdminCalcHashFromFileHandle2(
                        admin,
                        handle,
                        &mut len,
                        Some(hash.as_mut_ptr()),
                        None,
                    )
                }
                .is_err()
            {
                continue;
            }
            let tag = HSTRING::from(hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
            let mut context = 0;
            loop {
                context = unsafe {
                    CryptCATAdminEnumCatalogFromHash(admin, &hash, None, Some(&mut context))
                };
                if context == 0 {
                    break;
                }
                let mut catalog = CATALOG_INFO {
                    cbStruct: size_of::<CATALOG_INFO>() as u32,
                    ..Default::default()
                };
                if unsafe { CryptCATCatalogInfoFromContext(context, &mut catalog, 0) }.is_err() {
                    continue;
                }
                let catalog_path = PCWSTR(catalog.wszCatalogFile.as_ptr());
                let mut info = WINTRUST_CATALOG_INFO {
                    cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    pcwszCatalogFilePath: catalog_path,
                    pcwszMemberTag: PCWSTR(tag.as_ptr()),
                    pcwszMemberFilePath: PCWSTR(path.as_ptr()),
                    hMemberFile: handle,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: len,
                    hCatAdmin: admin,
                    ..Default::default()
                };
                let mut data = trust_data();
                data.dwUnionChoice = WTD_CHOICE_CATALOG;
                data.Anonymous.pCatalog = &mut info;
                let (status, signer) = unsafe { verify_trust(&mut data) };
                let name = unsafe { catalog_path.to_string() }.ok();
                let result = signature(status, signer, name);
                if matches!(result, Signature::Valid { .. }) {
                    let _ = unsafe { CryptCATAdminReleaseCatalogContext(admin, context, 0) };
                    return Some(result);
                }
                last = Some(result);
            }
        }
        last
    }
}

fn trust_data() -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

/// The signer's name and whether the chain ends in a Microsoft root.
struct Signer {
    name: String,
    microsoft_root: bool,
}

/// Runs the verification, reads the first signer, and closes the state it opened.
unsafe fn verify_trust(data: &mut WINTRUST_DATA) -> (HRESULT, Option<Signer>) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let window = HWND(INVALID_HANDLE_VALUE.0);
    unsafe {
        let status = HRESULT(WinVerifyTrust(
            window,
            &mut action,
            (data as *mut WINTRUST_DATA).cast(),
        ));
        let signer = signer(data.hWVTStateData);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(window, &mut action, (data as *mut WINTRUST_DATA).cast());
        (status, signer)
    }
}

unsafe fn signer(state: HANDLE) -> Option<Signer> {
    unsafe {
        if state.is_invalid() || state.0.is_null() {
            return None;
        }
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0).as_ref()?;
        if signer.csCertChain == 0 || signer.pasCertChain.is_null() {
            return None;
        }
        let cert = (*signer.pasCertChain).pCert;
        let mut name = [0u16; 512];
        let len = CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut name),
        );
        Some(Signer {
            name: String::from_utf16_lossy(&name[..(len as usize).saturating_sub(1)]),
            microsoft_root: microsoft_root(signer.pChainContext),
        })
    }
}

/// The chain ends in one of Microsoft's product roots or, checked apart because the flag
/// accepts only that one, its application root (2011).
unsafe fn microsoft_root(chain: *mut CERT_CHAIN_CONTEXT) -> bool {
    !chain.is_null()
        && [
            CERT_CHAIN_POLICY_FLAGS::default(),
            MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
        ]
        .into_iter()
        .any(|flags| {
            let para = CERT_CHAIN_POLICY_PARA {
                cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
                dwFlags: flags,
                pvExtraPolicyPara: std::ptr::null_mut(),
            };
            let mut status = CERT_CHAIN_POLICY_STATUS {
                cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
                ..Default::default()
            };
            let policy = CERT_CHAIN_POLICY_MICROSOFT_ROOT;
            unsafe { CertVerifyCertificateChainPolicy(policy, chain, &para, &mut status) }.as_bool()
                && status.dwError == 0
        })
}

/// A revocation list that is not cached is not a reason to call a signature invalid.
fn signature(status: HRESULT, signer: Option<Signer>, catalog: Option<String>) -> Signature {
    match signer {
        Some(signer) if status.is_ok() || status == CERT_E_REVOCATION_FAILURE => Signature::Valid {
            microsoft: signer.microsoft_root && signer.name != HARDWARE_PUBLISHER,
            signer: signer.name,
            catalog,
        },
        signer => Signature::Invalid {
            signer: signer.map(|signer| signer.name),
            reason: reason(status),
        },
    }
}

fn reason(status: HRESULT) -> String {
    let known = [
        (
            TRUST_E_BAD_DIGEST,
            "the file was changed after it was signed",
        ),
        (
            CERT_E_EXPIRED,
            "the certificate expired and the signature has no timestamp",
        ),
        (
            CERT_E_UNTRUSTEDROOT,
            "the certificate chain ends in a root this machine does not trust",
        ),
        (
            TRUST_E_EXPLICIT_DISTRUST,
            "the certificate is marked as distrusted on this machine",
        ),
        (CRYPT_E_REVOKED, "the certificate was revoked"),
    ];
    match known.iter().find(|(code, _)| *code == status) {
        Some((_, text)) => text.to_string(),
        None => format!("{} ({:#010x})", status.message().trim(), status.0 as u32),
    }
}

/// SHA-256, size and times of a file, for evidence; what cannot be read is left out.
pub(super) fn facts(path: &str) -> Value {
    let mut facts = json!({ "path": path });
    let Ok(meta) = std::fs::metadata(path) else {
        return facts;
    };
    let time = |time: std::io::Result<std::time::SystemTime>| {
        time.ok()
            .and_then(|time| OffsetDateTime::from(time).format(&Rfc3339).ok())
    };
    facts["size"] = json!(meta.len());
    facts["created"] = json!(time(meta.created()));
    facts["modified"] = json!(time(meta.modified()));
    facts["sha256"] = json!(crate::sha256::file(path).ok());
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system32(name: &str) -> String {
        format!(
            r"{}\System32\{name}",
            crate::machine::variable("SystemRoot").unwrap()
        )
    }

    #[test]
    fn windows_files_signed_by_catalog_and_embedded_are_valid() {
        let verifier = Verifier::default();
        // notepad.exe carries no signature of its own; Windows' catalogs list it. ntoskrnl.exe
        // carries one, although Get-AuthenticodeSignature reports the catalog first.
        match verifier.verify(&system32("notepad.exe")) {
            Signature::Valid {
                microsoft: true,
                catalog: Some(catalog),
                ..
            } => assert!(catalog.to_lowercase().ends_with(".cat"), "{catalog}"),
            other => panic!("{other:?}"),
        }
        match verifier.verify(&system32("ntoskrnl.exe")) {
            Signature::Valid {
                signer,
                microsoft: true,
                catalog: None,
            } => assert!(signer.starts_with("Microsoft"), "{signer}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_fresh_script_is_unsigned_and_its_facts_are_read() {
        let dir = std::env::temp_dir().join(format!("decruft-startup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // PowerShell scripts can carry a signature, so this one lacks it rather than being of a
        // kind that cannot have one.
        let script = dir.join("fresh.ps1");
        let text = dir.join("fresh.txt");
        std::fs::write(&script, b"Write-Output 1\r\n").unwrap();
        std::fs::write(&text, b"decruft fixture, not a driver\n").unwrap();
        let verifier = Verifier::default();
        let unsigned = verifier.verify(script.to_str().unwrap());
        let not_signable = verifier.verify(text.to_str().unwrap());
        let facts = facts(text.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(unsigned, Signature::Unsigned);
        assert_eq!(not_signable, Signature::NotSignable);
        assert_eq!(
            facts["sha256"],
            "84e7d37254c052a18f360efc625dc668029e117ba24715e5b75133fee5a6a292"
        );
        assert_eq!(facts["size"], 30);
    }
}
