fn asset(os: &str, arch: &str) -> Option<(&'static str, &'static str)> {
    let name = match (os, arch) {
        ("macos", "aarch64" | "x86_64") => "OrcaSlicer_Mac_universal_V2.5.3.dmg",
        ("linux", "x86_64") => "OrcaSlicer_Linux_AppImage_Ubuntu2404_V2.5.3.AppImage",
        ("linux", "aarch64") => "OrcaSlicer_Linux_AppImage_Ubuntu2404_aarch64_V2.5.3.AppImage",
        _ => return None,
    };
    include_str!("images.sha256").lines().find_map(|line| {
        let (digest, file) = line.split_once("  ")?;
        (file == name).then_some((file, digest))
    })
}
