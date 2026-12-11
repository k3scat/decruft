use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};

use windows::Win32::Devices::DeviceAndDriverInstallation::*;
use windows::Win32::Devices::Properties::*;
use windows::Win32::Foundation::{
    DEVPROPKEY, ERROR_FILE_NOT_FOUND, ERROR_GEN_FAILURE, ERROR_INSUFFICIENT_BUFFER,
    INVALID_HANDLE_VALUE,
};
use windows::core::{HSTRING, PCWSTR, w};
use windows_registry::LOCAL_MACHINE;

use super::{Package, is_published_name};

/// Every `oemNN.inf` in the system INF directory, read from its copy in the driver store.
pub fn packages() -> io::Result<Vec<Package>> {
    let names = wide_buffer(|buffer, required| unsafe {
        SetupGetInfFileListW(PCWSTR::null(), INF_STYLE_WIN4, buffer, Some(required))
    })?;
    strings(&names)
        .into_iter()
        .filter(|name| is_published_name(name))
        .map(package)
        .collect()
}

fn package(published_name: String) -> io::Result<Package> {
    let name = HSTRING::from(published_name.as_str());
    let store_inf = wide_buffer(|buffer, required| unsafe {
        SetupGetInfDriverStoreLocationW(&name, None, PCWSTR::null(), buffer, Some(required))
    })?;
    let store_inf = HSTRING::from_wide(until_nul(&store_inf));
    let path = PathBuf::from(store_inf.to_os_string());
    let folder = path.parent().unwrap_or(&path);
    let inf = Inf::open(&store_inf)?;
    let version_entry = |key, index| inf.field(w!("Version"), key, index).unwrap_or_default();
    Ok(Package {
        original_name: path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        provider: version_entry(w!("Provider"), 1),
        class: version_entry(w!("Class"), 1),
        class_guid: version_entry(w!("ClassGuid"), 1),
        date: version_entry(w!("DriverVer"), 1),
        version: version_entry(w!("DriverVer"), 2),
        signer: signer(&store_inf),
        store_folder: folder.to_string_lossy().into_owned(),
        device_installable: inf.has_lines(w!("Manufacturer")),
        size_bytes: folder_size(folder).ok(),
        published_name,
    })
}

/// Deletes the package `oemNN.inf` from the driver store as `pnputil /delete-driver` does without
/// `/force`: Windows refuses while the package is installed on a device.
pub fn delete_package(published_name: &str) -> io::Result<()> {
    if !is_published_name(published_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{published_name}` is not a driver package name"),
        ));
    }
    // Flags 0: without SUOI_FORCEDELETE, an INF in use by a device is not removed.
    unsafe { SetupUninstallOEMInfW(&HSTRING::from(published_name), 0, None) }.ok()?;
    Ok(())
}

struct Inf(*mut c_void);

impl Inf {
    fn open(path: &HSTRING) -> io::Result<Self> {
        let handle = unsafe { SetupOpenInfFileW(path, PCWSTR::null(), INF_STYLE_WIN4, None) };
        if handle == INVALID_HANDLE_VALUE.0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    /// The field of the first line with `key` in `section`, with `%strtkey%` tokens substituted.
    fn field(&self, section: PCWSTR, key: PCWSTR, index: u32) -> Option<String> {
        let mut context = INFCONTEXT::default();
        unsafe { SetupFindFirstLineW(self.0, section, key, &mut context) }.ok()?;
        let text = wide_buffer(|buffer, required| unsafe {
            SetupGetStringFieldW(&context, index, Some(buffer), Some(required))
        })
        .ok()?;
        Some(String::from_utf16_lossy(until_nul(&text)).trim().to_owned())
    }

    fn has_lines(&self, section: PCWSTR) -> bool {
        let mut context = INFCONTEXT::default();
        unsafe { SetupFindFirstLineW(self.0, section, PCWSTR::null(), &mut context) }.is_ok()
    }
}

impl Drop for Inf {
    fn drop(&mut self) {
        unsafe { SetupCloseInfFile(self.0) }
    }
}

fn signer(inf: &HSTRING) -> Option<String> {
    let mut info = SP_INF_SIGNER_INFO_V2_W {
        cbSize: size_of::<SP_INF_SIGNER_INFO_V2_W>() as u32,
        ..Default::default()
    };
    // Authenticode-signed INFs fail with ERROR_AUTHENTICODE_* but still report their signer.
    let _ = unsafe { SetupVerifyInfFileW(inf, None, &mut info) };
    let signer = String::from_utf16_lossy(until_nul(&info.DigitalSigner));
    (!signer.is_empty()).then_some(signer)
}

fn folder_size(folder: &Path) -> io::Result<u64> {
    let mut total = 0;
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let metadata = entry.metadata()?;
        total += if metadata.is_dir() {
            folder_size(&entry.path())?
        } else {
            metadata.len()
        };
    }
    Ok(total)
}

/// Maps the lowercase published name of every package in use to the device instances (present
/// or not) that have it as their driver or an extension, and to services that run from its store
/// folder. Any device that cannot be read fails the whole call.
pub fn in_use(packages: &[Package]) -> io::Result<HashMap<String, Vec<String>>> {
    let mut users: HashMap<String, Vec<String>> = HashMap::new();
    let ids = device_ids()?;
    if ids.is_empty() {
        return Err(io::Error::other("no device instances found"));
    }
    for id in ids {
        let mut node = 0;
        check(unsafe {
            CM_Locate_DevNodeW(
                &mut node,
                &HSTRING::from(id.as_str()),
                CM_LOCATE_DEVNODE_PHANTOM,
            )
        })?;
        let mut infs = property(node, &DEVPKEY_Device_DriverInfPath)?;
        // Entries look like `oem12.inf:<hardware id>,<section>,<date>,<version>`.
        infs.extend(
            property(node, &DEVPKEY_Device_ExtendedConfigurationIds)?
                .into_iter()
                .filter_map(|entry| Some(entry.split_once(':')?.0.to_owned())),
        );
        for inf in infs {
            users
                .entry(inf.to_ascii_lowercase())
                .or_default()
                .push(id.clone());
        }
    }
    let by_folder: HashMap<String, &str> = packages
        .iter()
        .filter_map(|package| {
            let folder = Path::new(&package.store_folder).file_name()?;
            Some((
                folder.to_string_lossy().to_ascii_lowercase(),
                package.published_name.as_str(),
            ))
        })
        .collect();
    let services = LOCAL_MACHINE.open(r"SYSTEM\CurrentControlSet\Services")?;
    for name in services.keys()? {
        let image = match services.open(&name)?.get_string("ImagePath") {
            Ok(image) => image.to_ascii_lowercase(),
            Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => continue,
            Err(error) => return Err(error.into()),
        };
        let folder = image
            .split_once(r"\filerepository\")
            .and_then(|(_, rest)| rest.split('\\').next());
        if let Some(published) = folder.and_then(|folder| by_folder.get(folder)) {
            users
                .entry(published.to_ascii_lowercase())
                .or_default()
                .push(format!("service {name}"));
        }
    }
    Ok(users)
}

/// All device instances in the registry, including devices that are not connected.
fn device_ids() -> io::Result<Vec<String>> {
    loop {
        let mut len = 0;
        check(unsafe {
            CM_Get_Device_ID_List_SizeW(&mut len, PCWSTR::null(), CM_GETIDLIST_FILTER_NONE)
        })?;
        let mut buffer = vec![0; len as usize];
        match unsafe {
            CM_Get_Device_ID_ListW(PCWSTR::null(), &mut buffer, CM_GETIDLIST_FILTER_NONE)
        } {
            CR_SUCCESS => return Ok(strings(&buffer)),
            // A device appeared between the two calls.
            CR_BUFFER_SMALL => continue,
            result => return Err(cr_error(result)),
        }
    }
}

/// A string or string-list device property; empty when the device does not have it.
fn property(node: u32, key: &DEVPROPKEY) -> io::Result<Vec<String>> {
    let mut kind = DEVPROPTYPE::default();
    let mut size = 0;
    match unsafe { CM_Get_DevNode_PropertyW(node, key, &mut kind, None, &mut size, 0) } {
        CR_NO_SUCH_VALUE => return Ok(Vec::new()),
        CR_BUFFER_SMALL => {}
        result => return Err(cr_error(result)),
    }
    let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
    check(unsafe {
        CM_Get_DevNode_PropertyW(
            node,
            key,
            &mut kind,
            Some(buffer.as_mut_ptr().cast()),
            &mut size,
            0,
        )
    })?;
    if kind != DEVPROP_TYPE_STRING && kind != DEVPROP_TYPE_STRING_LIST {
        return Err(io::Error::other(format!(
            "unexpected device property type {}",
            kind.0
        )));
    }
    Ok(strings(&buffer))
}

fn check(result: CONFIGRET) -> io::Result<()> {
    if result == CR_SUCCESS {
        Ok(())
    } else {
        Err(cr_error(result))
    }
}

fn cr_error(result: CONFIGRET) -> io::Error {
    let code = unsafe { CM_MapCrToWin32Err(result, ERROR_GEN_FAILURE.0) };
    io::Error::other(format!(
        "Configuration Manager error {}: {}",
        result.0,
        io::Error::from_raw_os_error(code as i32)
    ))
}

/// Calls an API that fills a UTF-16 buffer and reports the size it needs, growing the buffer
/// until the result fits.
fn wide_buffer(
    mut call: impl FnMut(&mut [u16], &mut u32) -> windows::core::Result<()>,
) -> io::Result<Vec<u16>> {
    let mut buffer = vec![0; 260];
    loop {
        let mut required = 0;
        match call(&mut buffer, &mut required) {
            Ok(()) => return Ok(buffer),
            Err(error)
                if error.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult()
                    && required as usize > buffer.len() =>
            {
                buffer.resize(required as usize, 0);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn until_nul(text: &[u16]) -> &[u16] {
    text.split(|&c| c == 0).next().unwrap_or_default()
}

/// Splits a buffer of NUL-separated strings, as in a `REG_MULTI_SZ`.
fn strings(buffer: &[u16]) -> Vec<String> {
    buffer
        .split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}
