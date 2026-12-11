//! SHA-256 through CNG, streamed so that a large file is never held in memory whole.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use windows::Win32::Security::Cryptography::{
    BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash, BCryptDestroyHash,
    BCryptFinishHash, BCryptHashData,
};

/// How much is read at a time.
pub(crate) const CHUNK: usize = 1 << 20;

pub(crate) struct Sha256(BCRYPT_HASH_HANDLE);

impl Sha256 {
    pub(crate) fn new() -> io::Result<Self> {
        let mut handle = BCRYPT_HASH_HANDLE::default();
        unsafe { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut handle, None, None, 0) }.ok()?;
        Ok(Self(handle))
    }

    pub(crate) fn update(&mut self, data: &[u8]) -> io::Result<()> {
        unsafe { BCryptHashData(self.0, data, 0) }.ok()?;
        Ok(())
    }

    /// The digest as lowercase hex.
    pub(crate) fn finish(self) -> io::Result<String> {
        let mut hash = [0u8; 32];
        unsafe { BCryptFinishHash(self.0, &mut hash, 0) }.ok()?;
        Ok(hash.iter().map(|byte| format!("{byte:02x}")).collect())
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        let _ = unsafe { BCryptDestroyHash(self.0) };
    }
}

/// The SHA-256 of a file's contents, as lowercase hex.
pub(crate) fn file(path: impl AsRef<Path>) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new()?;
    let mut buffer = vec![0; CHUNK];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return hash.finish();
        }
        hash.update(&buffer[..read])?;
    }
}
