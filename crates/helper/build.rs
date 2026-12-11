// The elevated helper must not load code from the folder it runs in: its imports load only from
// System32 (LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800), and the VC++ runtime, which is not part of
// Windows and so not guaranteed in System32, is linked in statically. The universal C runtime
// stays dynamic: it is part of Windows. This is the "hybrid" CRT linking Windows itself uses.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    let args = [
        "/DEPENDENTLOADFLAG:0x800",
        "/NODEFAULTLIB:msvcrt.lib",
        "/NODEFAULTLIB:msvcrtd.lib",
        "/NODEFAULTLIB:vcruntime.lib",
        "/NODEFAULTLIB:vcruntimed.lib",
        "/NODEFAULTLIB:libucrt.lib",
        "/DEFAULTLIB:libcmt.lib",
        "/DEFAULTLIB:libvcruntime.lib",
        "/DEFAULTLIB:ucrt.lib",
    ];
    for arg in args {
        println!("cargo:rustc-link-arg-bin=decruft-helper={arg}");
    }
}
