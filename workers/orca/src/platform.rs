pub use hiram_runtime::platform::*;
#[cfg(target_os = "macos")]
use std::process::Command;

/// Check the selected file without starting the slicer or opening a GUI.
pub fn check_launcher(path: &std::path::Path) -> crate::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = path.metadata().map_err(|_| "pack_missing")?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err("engine_unavailable");
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::Stdio;
        let bundle = path.ancestors().find(|p| p.extension().is_some_and(|ext| ext == "app"));
        let mut verify = Command::new("/usr/bin/codesign");
        verify.args(["--verify", "--strict"]);
        if bundle.is_some() { verify.arg("--deep"); }
        let status = verify.arg(bundle.unwrap_or(path))
            .stdin(Stdio::null()).stdout(Stdio::null()).status();
        if !status.is_ok_and(|s| s.success()) { return Err("engine_untrusted"); }
    }
    Ok(())
}
