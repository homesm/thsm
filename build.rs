//! The number of this build. A release's job gives it (`MODULE_VERSION`, such as
//! `0.1.0-dev.1`); a build without it has the version in `Cargo.toml`. The program reads one
//! name for both, `CARGO_PKG_VERSION`.

fn main() {
    println!("cargo:rerun-if-env-changed=MODULE_VERSION");
    if let Some(version) = std::env::var("MODULE_VERSION").ok().filter(|v| !v.is_empty()) {
        println!("cargo:rustc-env=CARGO_PKG_VERSION={version}");
    }
}
