//! The CLI starts on a clean Windows installation: it imports no DLL that ships outside Windows.
#![cfg(windows)]

fn u32_at(image: &[u8], at: usize) -> usize {
    u32::from_le_bytes(image[at..at + 4].try_into().unwrap()) as usize
}

/// The file offset of a relative virtual address.
fn offset(image: &[u8], rva: usize) -> usize {
    let coff = u32_at(image, 0x3c) + 4;
    let sections = coff + 20 + u16::from_le_bytes([image[coff + 16], image[coff + 17]]) as usize;
    let count = u16::from_le_bytes([image[coff + 2], image[coff + 3]]) as usize;
    (0..count)
        .map(|i| sections + i * 40)
        .find_map(|s| {
            let (start, size) = (u32_at(image, s + 12), u32_at(image, s + 8));
            (start..start + size)
                .contains(&rva)
                .then(|| rva - start + u32_at(image, s + 20))
        })
        .expect("address outside every section")
}

fn imports(image: &[u8]) -> Vec<String> {
    let import_directory = u32_at(image, 0x3c) + 24 + 112 + 8;
    let start = offset(image, u32_at(image, import_directory));
    (0..)
        .map(|i| start + i * 20)
        .take_while(|&d| image[d..d + 20].iter().any(|&b| b != 0))
        .map(|d| {
            let name = offset(image, u32_at(image, d + 12));
            let end = name + image[name..].iter().position(|&b| b == 0).unwrap();
            String::from_utf8_lossy(&image[name..end]).to_lowercase()
        })
        .collect()
}

#[test]
fn the_cli_does_not_need_the_vc_runtime() {
    let dlls = imports(&std::fs::read(env!("CARGO_BIN_EXE_decruft")).unwrap());
    assert!(dlls.contains(&"kernel32.dll".to_string()), "{dlls:?}");
    for dll in &dlls {
        assert!(
            !dll.starts_with("vcruntime") && !dll.starts_with("msvcp"),
            "{dll}"
        );
    }
}
