//! Owners and access entries of files and folders, read through handles that never follow a link.

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::sid_string;
#[cfg(windows)]
pub use windows::{account_name, account_sid, current_user_sid, describe, is_real, open};

pub const SYSTEM: &str = "S-1-5-18";
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
pub const TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
pub const ALLOWED: u8 = 0;
pub const DENIED: u8 = 1;
/// The entry only passes on to objects created inside; it grants nothing on the object itself.
pub const INHERIT_ONLY: u8 = 0x8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acl {
    pub owner: String,
    pub protected: bool,
    /// `None` for a null DACL, which grants everyone everything.
    pub aces: Option<Vec<Ace>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub kind: u8,
    pub flags: u8,
    pub mask: u32,
    /// Empty for entry kinds other than allow and deny.
    pub sid: String,
}
