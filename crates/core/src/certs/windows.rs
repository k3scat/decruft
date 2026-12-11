use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io;

use time::OffsetDateTime;
use windows::Win32::Foundation::CRYPT_E_EXISTS;
use windows::Win32::Foundation::FILETIME;
use windows::Win32::Security::Cryptography::*;
use windows::core::{HSTRING, w};
use windows_registry::LOCAL_MACHINE;

use super::{Location, Origin, RootCert, TrustList};
use crate::Scope;

const LOCATIONS: [(Location, u32); 2] = [
    (Location::LocalMachine, CERT_SYSTEM_STORE_LOCAL_MACHINE_ID),
    (Location::CurrentUser, CERT_SYSTEM_STORE_CURRENT_USER_ID),
];

const ORIGINS: [(Origin, &str); 6] = [
    (Origin::Registry, ".Default"),
    (Origin::ThirdParty, ".AuthRoot"),
    (Origin::GroupPolicy, ".GroupPolicy"),
    (Origin::Enterprise, ".Enterprise"),
    (Origin::SmartCard, ".SmartCard"),
    (Origin::Flight, ".Flight"),
];

const DISABLED_OID: &str = "1.3.6.1.4.1.311.10.11.104";
const DISABLED_EKUS_OID: &str = "1.3.6.1.4.1.311.10.11.122";

const ENCODING: CERT_QUERY_ENCODING_TYPE =
    CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);

/// A certificate store, closed on drop.
pub struct Store(HCERTSTORE);

impl Store {
    /// The local machine's physical root store `origin`, opened for changes.
    pub fn machine(origin: Origin) -> io::Result<Store> {
        open_physical(
            CERT_SYSTEM_STORE_LOCAL_MACHINE_ID,
            origin,
            CERT_STORE_OPEN_EXISTING_FLAG.0,
        )
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        unsafe {
            let _ = CertCloseStore(Some(self.0), 0);
        }
    }
}

/// A certificate in a store, freed on drop.
pub struct Cert(*const CERT_CONTEXT);

impl Drop for Cert {
    fn drop(&mut self) {
        unsafe {
            let _ = CertFreeCertificateContext(Some(self.0));
        }
    }
}

impl Cert {
    /// The certificate with all its properties, in the form [`restore`] takes.
    pub fn serialize(&self) -> io::Result<Vec<u8>> {
        let mut len = 0;
        unsafe {
            CertSerializeCertificateStoreElement(self.0, 0, None, &mut len)?;
            let mut element = vec![0; len as usize];
            CertSerializeCertificateStoreElement(self.0, 0, Some(element.as_mut_ptr()), &mut len)?;
            element.truncate(len as usize);
            Ok(element)
        }
    }

    /// Deletes the certificate from the store it was found in. A private key it refers to is
    /// left where it is.
    pub fn delete(self) -> io::Result<()> {
        let context = std::mem::ManuallyDrop::new(self).0;
        // Frees the context whether or not the deletion succeeds.
        unsafe { CertDeleteCertificateFromStore(context) }?;
        Ok(())
    }
}

/// The certificate in `store` whose encoding has this SHA-256 (uppercase hex). Stored hash
/// properties are ignored: whoever wrote the store entry could have set them to anything.
pub fn find(store: &Store, sha256: &str) -> io::Result<Cert> {
    let mut context = std::ptr::null_mut::<CERT_CONTEXT>();
    loop {
        context = unsafe { CertEnumCertificatesInStore(store.0, Some(context)) };
        if context.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no certificate with SHA-256 {sha256} in the store"),
            ));
        }
        // Stopping the enumeration leaves the current context to the caller to free.
        match unsafe { hash(context) } {
            Ok(hash) if hash == sha256 => return Ok(Cert(context)),
            Ok(_) => {}
            Err(error) => {
                drop(Cert(context));
                return Err(error);
            }
        }
    }
}

/// Adds back a certificate saved by [`Cert::serialize`], with its properties, after checking it is
/// the one with this SHA-256. Refuses when `store` already holds it.
pub fn restore(store: &Store, element: &[u8], sha256: &str) -> io::Result<()> {
    const CERTIFICATE_CONTEXT_FLAG: u32 = 1 << CERT_STORE_CERTIFICATE_CONTEXT;
    let mut context = std::ptr::null_mut::<c_void>();
    // Without a store, this only decodes the element into a free-standing context.
    unsafe {
        CertAddSerializedElementToStore(
            None,
            element,
            CERT_STORE_ADD_ALWAYS,
            0,
            CERTIFICATE_CONTEXT_FLAG,
            None,
            Some(&mut context),
        )
    }?;
    let cert = Cert(context.cast());
    if unsafe { hash(cert.0) }? != sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the saved certificate is not the one that was removed; nothing was changed",
        ));
    }
    let exists = || {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("the certificate {sha256} is in the store again; nothing was changed"),
        )
    };
    match find(store, sha256) {
        Ok(_) => return Err(exists()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    unsafe { CertAddCertificateContextToStore(Some(store.0), cert.0, CERT_STORE_ADD_NEW, None) }
        .map_err(|error| {
            if error.code() == CRYPT_E_EXISTS {
                exists()
            } else {
                error.into()
            }
        })
}

/// Reads each physical store separately: the logical `Root` store merges them, and the
/// current-user view also inherits every machine root, which would hide where a root came from.
pub fn roots(scope: Scope) -> io::Result<Vec<RootCert>> {
    let mut roots = Vec::new();
    for (location, location_id) in LOCATIONS {
        if scope == Scope::Machine && location != Location::LocalMachine {
            continue;
        }
        for (origin, _) in ORIGINS {
            let flags = CERT_STORE_READONLY_FLAG.0 | CERT_STORE_OPEN_EXISTING_FLAG.0;
            let Ok(store) = open_physical(location_id, origin, flags) else {
                continue;
            };
            let mut context = std::ptr::null_mut::<CERT_CONTEXT>();
            loop {
                context = unsafe { CertEnumCertificatesInStore(store.0, Some(context)) };
                if context.is_null() {
                    break;
                }
                match unsafe { read_cert(context, location, origin) } {
                    Ok(cert) => roots.push(cert),
                    Err(error) => {
                        unsafe {
                            let _ = CertFreeCertificateContext(Some(context));
                        }
                        return Err(error);
                    }
                }
            }
        }
    }
    Ok(roots)
}

fn open_physical(location_id: u32, origin: Origin, flags: u32) -> io::Result<Store> {
    let (_, physical) = ORIGINS
        .iter()
        .find(|(known, _)| *known == origin)
        .expect("every origin has a physical store");
    let name = HSTRING::from(format!("Root\\{physical}"));
    let flags = (location_id << CERT_SYSTEM_STORE_LOCATION_SHIFT) | flags;
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_PHYSICAL_W,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(flags),
            Some(name.as_ptr() as *const c_void),
        )
    }?;
    Ok(Store(store))
}

unsafe fn read_cert(
    context: *const CERT_CONTEXT,
    location: Location,
    origin: Origin,
) -> io::Result<RootCert> {
    unsafe {
        let info = &*(*context).pCertInfo;
        let key = &info.SubjectPublicKeyInfo;
        let oid = key.Algorithm.pszObjId.to_string().unwrap_or_default();
        Ok(RootCert {
            subject: display_name(context),
            sha1: hex(&property(context, CERT_SHA1_HASH_PROP_ID)?),
            sha256: hash(context)?,
            location,
            origin,
            not_before: to_datetime(info.NotBefore),
            not_after: to_datetime(info.NotAfter),
            key_algorithm: match oid.as_str() {
                "1.2.840.113549.1.1.1" => "RSA".into(),
                "1.2.840.10045.2.1" => "ECC".into(),
                _ => oid,
            },
            key_bits: CertGetPublicKeyLength(X509_ASN_ENCODING, key),
            has_private_key: property(context, CERT_KEY_PROV_INFO_PROP_ID).is_ok(),
            disabled_since: property(context, CERT_DISALLOWED_FILETIME_PROP_ID)
                .ok()
                .and_then(|bytes| from_le_filetime(&bytes)),
        })
    }
}

unsafe fn display_name(context: *const CERT_CONTEXT) -> String {
    let mut buffer = [0u16; 256];
    let len = unsafe {
        CertGetNameStringW(
            context,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut buffer),
        )
    };
    String::from_utf16_lossy(&buffer[..(len as usize).saturating_sub(1)])
}

/// SHA-256 of the encoded certificate, in uppercase hex.
unsafe fn hash(context: *const CERT_CONTEXT) -> io::Result<String> {
    let mut hash = [0u8; 32];
    let mut len = hash.len() as u32;
    unsafe {
        let encoded = slice((*context).pbCertEncoded, (*context).cbCertEncoded);
        CryptHashCertificate2(
            w!("SHA256"),
            0,
            None,
            Some(encoded),
            Some(hash.as_mut_ptr()),
            &mut len,
        )?;
    }
    Ok(hex(&hash[..len as usize]))
}

unsafe fn property(context: *const CERT_CONTEXT, id: u32) -> io::Result<Vec<u8>> {
    unsafe {
        let mut len = 0u32;
        CertGetCertificateContextProperty(context, id, None, &mut len)?;
        let mut data = vec![0u8; len as usize];
        CertGetCertificateContextProperty(context, id, Some(data.as_mut_ptr().cast()), &mut len)?;
        data.truncate(len as usize);
        Ok(data)
    }
}

/// Windows caches the signed Microsoft root list in the registry whenever it syncs with
/// Windows Update, so the comparison needs no network access. `None` if it was never synced.
pub fn trust_list() -> io::Result<Option<TrustList>> {
    let Ok(encoded) = LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate")
        .and_then(|key| key.get_value("EncodedCtl"))
    else {
        return Ok(None);
    };
    unsafe {
        let context = CertCreateCTLContext(ENCODING.0, &encoded);
        if context.is_null() {
            return Err(io::Error::last_os_error());
        }
        let info = &*(*context).pCtlInfo;
        let mut thumbprints = HashSet::new();
        let mut disabled = HashMap::new();
        for entry in slice(info.rgCTLEntry, info.cCTLEntry) {
            let sha1 = hex(blob(&entry.SubjectIdentifier));
            if let Some(since) = disabled_since(slice(entry.rgAttribute, entry.cAttribute)) {
                disabled.insert(sha1.clone(), since);
            }
            thumbprints.insert(sha1);
        }
        let issued = to_datetime(info.ThisUpdate);
        let _ = CertFreeCTLContext(Some(context));
        Ok(Some(TrustList {
            thumbprints,
            disabled,
            issued,
        }))
    }
}

/// Entry attributes are certificate properties keyed by `szOID_CERT_PROP_ID_PREFIX` + property id.
/// The disable date is a DER OCTET STRING holding a FILETIME; an empty one means not disabled, and
/// a disallowed-EKU attribute narrows the disable to those usages.
unsafe fn disabled_since(attributes: &[CRYPT_ATTRIBUTE]) -> Option<OffsetDateTime> {
    let value = |oid: &str| {
        attributes
            .iter()
            .find(|attribute| unsafe { attribute.pszObjId.as_bytes() } == oid.as_bytes())
            .and_then(|attribute| unsafe { slice(attribute.rgValue, attribute.cValue) }.first())
            .map(|value| unsafe { blob(value) })
    };
    if value(DISABLED_EKUS_OID).is_some() {
        return None;
    }
    match value(DISABLED_OID)? {
        [0x04, 0x08, filetime @ ..] => from_le_filetime(filetime),
        _ => None,
    }
}

unsafe fn slice<'a, T>(data: *const T, len: u32) -> &'a [T] {
    if data.is_null() {
        return &[];
    }
    unsafe { std::slice::from_raw_parts(data, len as usize) }
}

unsafe fn blob(blob: &CRYPT_INTEGER_BLOB) -> &[u8] {
    unsafe { slice(blob.pbData, blob.cbData) }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn to_datetime(filetime: FILETIME) -> OffsetDateTime {
    from_ticks((u64::from(filetime.dwHighDateTime) << 32) | u64::from(filetime.dwLowDateTime))
}

fn from_le_filetime(bytes: &[u8]) -> Option<OffsetDateTime> {
    Some(from_ticks(u64::from_le_bytes(bytes.try_into().ok()?)))
}

fn from_ticks(ticks: u64) -> OffsetDateTime {
    const UNIX_EPOCH_IN_FILETIME_SECONDS: i64 = 11_644_473_600;
    OffsetDateTime::from_unix_timestamp(
        (ticks / 10_000_000) as i64 - UNIX_EPOCH_IN_FILETIME_SECONDS,
    )
    .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

#[cfg(test)]
impl Store {
    pub fn memory() -> Store {
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_MEMORY,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(0),
                None,
            )
        };
        Store(store.unwrap())
    }

    /// Another handle to the same store.
    pub fn duplicate(&self) -> Store {
        Store(unsafe { CertDuplicateStore(self.0) })
    }

    pub fn add(&self, encoded: &[u8]) -> Cert {
        let mut context = std::ptr::null_mut();
        unsafe {
            CertAddEncodedCertificateToStore(
                Some(self.0),
                X509_ASN_ENCODING,
                encoded,
                CERT_STORE_ADD_NEW,
                Some(&mut context),
            )
        }
        .unwrap();
        Cert(context)
    }

    pub fn count(&self) -> usize {
        let mut count = 0;
        let mut context = std::ptr::null_mut::<CERT_CONTEXT>();
        loop {
            context = unsafe { CertEnumCertificatesInStore(self.0, Some(context)) };
            if context.is_null() {
                return count;
            }
            count += 1;
        }
    }
}

#[cfg(test)]
impl Cert {
    pub fn sha256(&self) -> String {
        unsafe { hash(self.0) }.unwrap()
    }

    pub fn set_property(&self, id: u32, data: *const c_void) {
        unsafe { CertSetCertificateContextProperty(self.0, id, 0, Some(data)) }.unwrap();
    }

    pub fn property(&self, id: u32) -> io::Result<Vec<u8>> {
        unsafe { property(self.0, id) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads this machine's real stores; it only reads.
    #[test]
    fn the_machine_scope_reads_only_machine_stores() {
        let roots = roots(Scope::Machine).unwrap();
        assert!(!roots.is_empty());
        assert!(
            roots
                .iter()
                .all(|root| root.location == Location::LocalMachine)
        );
    }
}
