//! Linking of the unwinder of GCC, which the standard library needs, as a part of programs. It
//! is small, and loading of a shared library costs more than everything a client does.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|e| e == "gnu") {
        // The standard library is linked later and the linker looks for symbols which are
        // missing at that time, so the whole archive is taken now.
        println!("cargo:rustc-link-lib=static:-bundle,+whole-archive=gcc_eh");
    }
}
