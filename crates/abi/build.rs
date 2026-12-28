// Emit a relocatable install_name (macOS) / SONAME (Linux) on `libhiram_client` cdylib
// builds so consumers do not embed absolute build-tree paths.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libhiram_client.dylib");
    } else if target_os == "linux" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libhiram_client.so");
    }
}
