use std::io;
use std::path::PathBuf;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::Owned;

use super::{
    Failure, Outcome, Record, Roots, Scope, apply_each, apply_in, history, scan_for, undo_in,
};
use crate::Module;

/// Removals that need administrator rights, for Decruft's elevated helper only.
///
/// It cannot be created in a process that is not elevated, so the unelevated app never carries
/// these out, and it carries out nothing else, so the helper is never used for what needs no
/// administrator rights.
pub struct Elevated {
    history: PathBuf,
}

impl Elevated {
    /// Fails unless this process is elevated. `history` must be a folder that only
    /// administrators and SYSTEM can change: undo data is read back from it and restored
    /// machine-wide.
    pub fn new(history: PathBuf) -> io::Result<Self> {
        if !is_elevated()? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "this process is not elevated; nothing was changed",
            ));
        }
        Ok(Self { history })
    }

    /// Like [`super::apply`], for subjects whose removal needs administrator rights; refuses
    /// every other subject.
    pub fn apply(&self, module: Module, subject_id: &str) -> io::Result<Outcome> {
        apply_in(
            &self.history,
            Scope::Machine,
            &Roots::system(),
            module,
            subject_id,
        )
    }

    /// Like [`super::apply_many`], for subjects whose removal needs administrator rights; each
    /// other subject is refused on its own. The scan reads only machine-wide sources.
    pub fn apply_many(
        &self,
        module: Module,
        subject_ids: &[String],
    ) -> io::Result<Vec<Result<Outcome, Failure>>> {
        apply_each(
            &self.history,
            Scope::Machine,
            &Roots::system(),
            module,
            subject_ids,
            || scan_for(module, Scope::Machine),
        )
    }

    /// Like [`super::undo`], for records in the elevated history; restores only machine-wide
    /// data Decruft removes with administrator rights.
    pub fn undo(&self, id: &str) -> io::Result<()> {
        undo_in(&self.history, Scope::Machine, &Roots::system(), id)
    }

    /// The elevated history, newest first.
    pub fn history(&self) -> io::Result<Vec<Record>> {
        history::list(&self.history)
    }
}

/// Whether this process's token is elevated.
pub fn is_elevated() -> io::Result<bool> {
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0;
    unsafe {
        let mut token = Owned::<HANDLE>::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *token)?;
        GetTokenInformation(
            *token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )?;
    }
    Ok(elevation.TokenIsElevated != 0)
}
