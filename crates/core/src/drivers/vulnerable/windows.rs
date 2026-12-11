use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;

use windows::Win32::Foundation::ERROR_MORE_DATA;
use windows::Win32::System::Services::{
    ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_DRIVER,
};
use windows::core::{Owned, PCWSTR};
use windows_registry::LOCAL_MACHINE;

use super::{DriverFile, DriverService, Protection, authenticode_ranges};
use crate::drivers::Package;
use crate::leftovers::{self, MachineScope, Target};
use crate::sha256::{CHUNK, Sha256};

/// Enough for the PE headers up to the certificate table's directory entry.
const HEAD: u64 = 4096;

/// Every driver file Windows loads or could be told to load: the images of driver services,
/// running or not, the `.sys` files in `System32\drivers` and in the third-party driver-store
/// `packages`. Each is hashed once; a file that cannot be read is left out.
pub(crate) fn files(packages: &[Package]) -> io::Result<Vec<DriverFile>> {
    Ok(candidates(packages)?
        .into_iter()
        .filter_map(hashed)
        .collect())
}

fn candidates(packages: &[Package]) -> io::Result<Vec<DriverFile>> {
    let root = crate::machine::variable("SystemRoot")
        .ok_or_else(|| io::Error::other("the Windows folder is unknown"))?;
    let loaded = loaded_drivers()?;
    let mut files: BTreeMap<String, DriverFile> = BTreeMap::new();
    let host = MachineScope(&leftovers::windows::System);
    let keys = LOCAL_MACHINE.open(r"SYSTEM\CurrentControlSet\Services")?;
    for service in leftovers::windows::services() {
        if !service.driver {
            continue;
        }
        if let Target::Present(path) = leftovers::service_target(&service, &host) {
            // Windows records the packages whose INF installed a service as its `Owners`.
            let owners = (keys.open(&service.name))
                .and_then(|key| key.get_multi_string("Owners"))
                .unwrap_or_default();
            let owner = packages.iter().find(|package| {
                (owners.iter()).any(|owner| owner.eq_ignore_ascii_case(&package.published_name))
            });
            let entry = file(&mut files, path);
            entry.package = entry.package.take().or(owner.cloned());
            entry.services.push(DriverService {
                running: loaded.contains(&service.name.to_lowercase()),
                name: service.name,
                display_name: service.display_name,
                start: service.start,
            });
        }
    }
    for path in sys_files(&Path::new(root).join(r"System32\drivers"), false)? {
        file(&mut files, path);
    }
    for package in packages {
        for path in sys_files(Path::new(&package.store_folder), true)? {
            file(&mut files, path).package = Some(package.clone());
        }
    }
    Ok(files.into_values().collect())
}

fn file(files: &mut BTreeMap<String, DriverFile>, path: String) -> &mut DriverFile {
    files.entry(path.to_lowercase()).or_insert(DriverFile {
        path,
        sha256: String::new(),
        authenticode: None,
        services: Vec::new(),
        package: None,
    })
}

fn hashed(file: DriverFile) -> Option<DriverFile> {
    let (sha256, authenticode) = hashes(Path::new(&file.path)).ok()?;
    Some(DriverFile {
        sha256,
        authenticode,
        ..file
    })
}

/// `.sys` files in `dir`, and with `recursive` in its subfolders, not following links.
fn sys_files(dir: &Path, recursive: bool) -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let (path, kind) = (entry.path(), entry.file_type()?);
        if kind.is_dir() && recursive {
            found.extend(sys_files(&path, true)?);
        } else if kind.is_file()
            && (path.extension()).is_some_and(|extension| extension.eq_ignore_ascii_case("sys"))
        {
            found.push(path.to_string_lossy().into_owned());
        }
    }
    Ok(found)
}

/// SHA-256 of the file and, for a PE image, its Authenticode SHA-256, in one read.
fn hashes(path: &Path) -> io::Result<(String, Option<String>)> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut head = Vec::new();
    (&mut file).take(HEAD).read_to_end(&mut head)?;
    let ranges = authenticode_ranges(&head, len);
    file.rewind()?;
    let mut whole = Sha256::new()?;
    let mut image = ranges.as_ref().map(|_| Sha256::new()).transpose()?;
    let mut buffer = vec![0; CHUNK];
    let mut offset = 0;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        whole.update(chunk)?;
        if let (Some(image), Some(ranges)) = (&mut image, &ranges) {
            for range in ranges {
                let start = range.start.max(offset);
                let end = range.end.min(offset + read as u64);
                if start < end {
                    image.update(&chunk[(start - offset) as usize..(end - offset) as usize])?;
                }
            }
        }
        offset += read as u64;
    }
    Ok((whole.finish()?, image.map(Sha256::finish).transpose()?))
}

/// Lowercase names of the driver services loaded now, as the service control manager reports them.
fn loaded_drivers() -> io::Result<HashSet<String>> {
    let manager = unsafe {
        Owned::new(OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        )?)
    };
    // Typed storage keeps the entries aligned; the API fills it as bytes.
    let mut entries: Vec<ENUM_SERVICE_STATUS_PROCESSW> = Vec::new();
    loop {
        let (mut needed, mut count) = (0, 0);
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(
                entries.as_mut_ptr().cast::<u8>(),
                entries.capacity() * size_of::<ENUM_SERVICE_STATUS_PROCESSW>(),
            )
        };
        let result = unsafe {
            EnumServicesStatusExW(
                *manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_DRIVER,
                SERVICE_ACTIVE,
                Some(bytes),
                &mut needed,
                &mut count,
                None,
                PCWSTR::null(),
            )
        };
        match result {
            Ok(()) => {
                return (0..count as usize)
                    .map(|i| {
                        let entry = unsafe { &*entries.as_ptr().add(i) };
                        let name = unsafe { entry.lpServiceName.to_string() };
                        Ok(name.map_err(io::Error::other)?.to_lowercase())
                    })
                    .collect();
            }
            Err(error) if error.code() == ERROR_MORE_DATA.to_hresult() => {
                // `needed` covers only the entries that did not fit, and the first estimate can
                // fall short, so the buffer grows from its current size.
                let more = needed as usize / size_of::<ENUM_SERVICE_STATUS_PROCESSW>() + 1;
                entries.reserve(entries.capacity() + more);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// Memory integrity's documented setting, and the vulnerable driver blocklist's switch in
/// Windows Security, which Microsoft does not document.
pub(crate) fn protection() -> Protection {
    let flag = |key: &str, value: &str| {
        (LOCAL_MACHINE.open(key))
            .and_then(|key| key.get_u32(value))
            .ok()
            .map(|value| value != 0)
    };
    Protection {
        memory_integrity: flag(
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        ),
        vulnerable_driver_blocklist: flag(
            r"SYSTEM\CurrentControlSet\Control\CI\Config",
            "VulnerableDriverBlocklistEnable",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use time::macros::date;

    use super::*;
    use crate::Severity;
    use crate::drivers::vulnerable::{KnownList, audit};

    /// SHA-256 of `FIXTURE`, computed independently.
    const FIXTURE_SHA256: &str = "84e7d37254c052a18f360efc625dc668029e117ba24715e5b75133fee5a6a292";
    const FIXTURE: &[u8] = b"decruft fixture, not a driver\n";

    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_listed_file_in_a_folder_is_hashed_and_reported() {
        let dir = std::env::temp_dir().join(format!("decruft-drivers-{}", std::process::id()));
        let dir = TempDir(dir);
        std::fs::create_dir_all(dir.0.join("sub")).unwrap();
        std::fs::write(dir.0.join("Listed.SYS"), FIXTURE).unwrap();
        std::fs::write(dir.0.join("sub").join("nested.sys"), FIXTURE).unwrap();
        std::fs::write(dir.0.join("listed.dll"), FIXTURE).unwrap();
        std::fs::write(dir.0.join("other.sys"), b"other").unwrap();
        let list = format!("list 2026-01-01 abc\ndriver m 1 - fixture.sys\n{FIXTURE_SHA256} f 0\n");
        let list = KnownList::parse(&list).unwrap();

        let mut paths = sys_files(&dir.0, false).unwrap();
        paths.sort();
        assert_eq!(paths.len(), 2, "{paths:?}");
        let files: Vec<_> = (paths.into_iter())
            .map(|path| DriverFile {
                path,
                sha256: String::new(),
                authenticode: None,
                services: Vec::new(),
                package: None,
            })
            .filter_map(hashed)
            .collect();
        assert_eq!(files[0].sha256, FIXTURE_SHA256);
        assert_eq!(files[0].authenticode, None, "not a PE image");
        let findings = audit(
            &files,
            &list,
            date!(2026 - 01 - 02),
            Protection::default(),
            &[],
        );
        assert_eq!(findings.len(), 2, "the match and what was checked");
        assert!(findings[0].subject.ends_with("Listed.SYS"));
        assert_eq!(findings[0].severity, Severity::High, "malicious");
        assert_eq!(sys_files(&dir.0, true).unwrap().len(), 3);
    }

    #[test]
    fn this_machines_driver_files_are_found_and_hashed() {
        let packages = crate::drivers::windows::packages().unwrap();
        let started = Instant::now();
        let candidates = candidates(&packages).unwrap();
        let (hashed, unreadable): (Vec<_>, Vec<_>) = (candidates.into_iter())
            .map(|file| hashed(file.clone()).ok_or(file.path))
            .partition(Result::is_ok);
        let elapsed = started.elapsed();
        let hashed: Vec<_> = hashed.into_iter().map(Result::unwrap).collect();
        let services: usize = hashed.iter().map(|file| file.services.len()).sum();
        let running = (hashed.iter().flat_map(|file| &file.services))
            .filter(|service| service.running)
            .count();
        let in_packages = hashed.iter().filter(|file| file.package.is_some()).count();
        let images = hashed.iter().filter(|f| f.authenticode.is_some()).count();
        eprintln!(
            "{} files hashed in {elapsed:?} ({images} PE images; {services} driver services, \
             {running} loaded; {in_packages} in packages); unreadable: {unreadable:?}",
            hashed.len(),
        );
        assert!(running > 0 && services > running && in_packages > 0);
        assert!(hashed.iter().all(|file| file.sha256.len() == 64));
    }
}
