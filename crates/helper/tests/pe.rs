//! The built helper loads its DLLs only from System32 and depends on no DLL that ships outside
//! Windows, so nothing planted beside it is loaded when it starts elevated.
#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use decruft_helper::client;
use decruft_helper::protocol::{Operation, Response};
use windows::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SetErrorMode};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u16 = 0x800;

struct Pe(Vec<u8>);

impl Pe {
    fn u16(&self, at: usize) -> u16 {
        u16::from_le_bytes(self.0[at..at + 2].try_into().unwrap())
    }

    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.0[at..at + 4].try_into().unwrap())
    }

    fn headers(&self) -> (usize, usize, usize) {
        let pe = self.u32(0x3c) as usize;
        assert_eq!(&self.0[pe..pe + 4], b"PE\0\0");
        let coff = pe + 4;
        let optional = coff + 20;
        assert_eq!(self.u16(optional), 0x20b, "not a 64-bit image");
        let sections = optional + self.u16(coff + 16) as usize;
        (coff, optional, sections)
    }

    /// The file offset of a relative virtual address.
    fn offset(&self, rva: u32) -> usize {
        let (coff, _, sections) = self.headers();
        (0..self.u16(coff + 2) as usize)
            .map(|i| sections + i * 40)
            .find_map(|s| {
                let (start, size) = (self.u32(s + 12), self.u32(s + 8).max(self.u32(s + 16)));
                (start..start + size)
                    .contains(&rva)
                    .then(|| (rva - start + self.u32(s + 20)) as usize)
            })
            .expect("address outside every section")
    }

    /// (address, size) of data directory `index`.
    fn directory(&self, index: usize) -> (u32, u32) {
        let (_, optional, _) = self.headers();
        let at = optional + 112 + index * 8;
        (self.u32(at), self.u32(at + 4))
    }

    fn c_string(&self, at: usize) -> String {
        let end = at + self.0[at..].iter().position(|&b| b == 0).unwrap();
        String::from_utf8_lossy(&self.0[at..end]).to_lowercase()
    }

    /// DLL names in the import or delay-import directory, whose descriptors are `size` bytes
    /// with the name address at `name`.
    fn dlls(&self, index: usize, size: usize, name: usize) -> Vec<String> {
        let (rva, _) = self.directory(index);
        if rva == 0 {
            return Vec::new();
        }
        let start = self.offset(rva);
        (0..)
            .map(|i| start + i * size)
            .take_while(|&d| self.0[d..d + size].iter().any(|&b| b != 0))
            .map(|d| self.c_string(self.offset(self.u32(d + name))))
            .collect()
    }

    /// Where `DependentLoadFlags` is in the file: offset 78 of IMAGE_LOAD_CONFIG_DIRECTORY64.
    fn dependent_load_flags_at(&self) -> Option<usize> {
        let (rva, _) = self.directory(10);
        let config = self.offset(rva);
        (self.u32(config) as usize >= 80).then_some(config + 78)
    }

    fn dependent_load_flags(&self) -> Option<u16> {
        self.dependent_load_flags_at().map(|at| self.u16(at))
    }

    fn imports(&self) -> Vec<String> {
        let mut dlls = self.dlls(1, 20, 12);
        dlls.extend(self.dlls(13, 32, 4));
        dlls
    }
}

fn helper() -> Pe {
    Pe(fs::read(env!("CARGO_BIN_EXE_decruft-helper")).unwrap())
}

#[test]
fn the_helper_loads_only_system_dlls_and_only_from_system32() {
    let pe = helper();
    assert_eq!(
        pe.dependent_load_flags(),
        Some(LOAD_LIBRARY_SEARCH_SYSTEM32)
    );
    let dlls = pe.imports();
    println!("imports: {dlls:?}");
    let system32 = Path::new(&std::env::var("SystemRoot").unwrap()).join("System32");
    for dll in &dlls {
        assert!(
            !dll.starts_with("vcruntime") && !dll.starts_with("msvcp") && dll != "ktmw32.dll",
            "{dll}"
        );
        assert!(
            dll.starts_with("api-ms-win-") || system32.join(dll).is_file(),
            "{dll} is not in System32"
        );
    }
}

/// A copy of the helper in `dir` with an unloadable file beside it under the name of every DLL
/// it imports, as someone able to write to its folder would plant them.
fn planted(dir: &Path, image: &[u8]) -> PathBuf {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).unwrap();
    for dll in helper().imports() {
        fs::write(dir.join(dll), b"MZ planted").unwrap();
    }
    let exe = dir.join("decruft-helper.exe");
    fs::write(&exe, image).unwrap();
    exe
}

/// Starts `exe` for a ping and returns its answer, or how it exited without one.
fn ping(exe: &Path) -> Result<Response, Option<i32>> {
    let token = format!("{:016x}{:016x}", std::process::id(), 0x5e);
    let sid = client::current_user_sid().unwrap();
    let parameters = client::parameters(&token, &sid, std::process::id(), &Operation::Ping);
    let mut child =
        std::os::windows::process::CommandExt::raw_arg(&mut Command::new(exe), parameters)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let result = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Err(status.code());
        }
        if let Ok(response) = client::receive(&token, child.id(), Duration::from_millis(200)) {
            break Ok(response);
        }
        assert!(
            Instant::now() < deadline,
            "helper neither answered nor exited"
        );
    };
    let _ = child.kill();
    let _ = child.wait();
    result
}

#[test]
fn dlls_planted_beside_the_helper_are_never_loaded() {
    // No "unable to start" message box for the control copy, which fails to load.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };
    let base = std::env::temp_dir().join(format!("decruft-planted-{}", std::process::id()));
    let mut image = helper().0;
    let protected = ping(&planted(&base.join("protected"), &image));
    let at = helper().dependent_load_flags_at().unwrap();
    image[at..at + 2].copy_from_slice(&0u16.to_le_bytes());
    let unprotected = ping(&planted(&base.join("unprotected"), &image));
    fs::remove_dir_all(&base).unwrap();
    assert!(matches!(protected, Ok(Response::Pong(_))), "{protected:?}");
    // The same image without the flag loads a planted file and cannot start, which shows the
    // planted files would be found if the flag did not stop it.
    assert!(
        matches!(unprotected, Err(Some(code)) if code != 0),
        "{unprotected:?}"
    );
}
