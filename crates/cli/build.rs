// The VC++ runtime is not part of Windows, so a clean installation cannot start a binary that
// imports it: link it statically and keep the universal C runtime, which Windows ships, dynamic.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    let args = [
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
        println!("cargo:rustc-link-arg-bin=decruft={arg}");
    }
}
