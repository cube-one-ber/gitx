// Gives the `gitx` binary an 8 MiB main-thread stack on Windows, matching Linux.
// Windows defaults to 1 MiB, which debug builds of the CLI overflow.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let arg = match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => "/STACK:8388608",
        _ => "-Wl,--stack,8388608",
    };
    println!("cargo:rustc-link-arg-bins={arg}");
}
