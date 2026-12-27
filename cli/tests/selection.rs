use std::process::Command;

#[test]
fn short_flags_match_the_cli_and_both_workers() {
    for name in ["", "orca", "cam"] {
        let invoke = |flag| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_hiram"));
            if !name.is_empty() {
                cmd.arg(name);
            }
            let output = cmd.env_clear().arg(flag).output().unwrap();
            assert!(output.status.success(), "{name} {flag}");
            output.stdout
        };
        assert_eq!(invoke("-h"), invoke("--help"));
        assert_eq!(invoke("-V"), invoke("--version"));
    }
}

#[test]
fn worker_selection_never_falls_back_to_path() {
    for name in ["cam", "orca"] {
        let var = format!("HIRAM_{}_SOURCE_ROOT", name.to_ascii_uppercase());
        let mut command = Command::new(env!("CARGO_BIN_EXE_hiram"));
        command.env_clear().args([name, "--version"]);
        assert_eq!(command.env(&var, "relative").output().unwrap().status.code(), Some(2));
        assert_eq!(command.env(&var, "/absent").output().unwrap().status.code(), Some(127));
    }
}

#[test]
fn renamed_executable_runs_both_workers_in_an_empty_directory() {
    use std::fs;
    use std::os::unix::process::CommandExt;

    let dir = std::env::temp_dir().join(format!("hiram-cli-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let exe = dir.join("renamed");
    fs::copy(env!("CARGO_BIN_EXE_hiram"), &exe).unwrap();
    let invoke = || {
        let mut cmd = Command::new(&exe);
        cmd.env_clear().env("PATH", "/nonexistent").env("HOME", &dir).current_dir(&dir);
        cmd
    };
    for (worker, other) in [("orca", "CAM"), ("cam", "ORCA")] {
        let alias = format!("hiram-{worker}");
        let expected = format!("{alias} {}\n", env!("CARGO_PKG_VERSION"));
        let output = invoke().args([worker, "--version"]).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, expected.as_bytes());
        let output = invoke().arg0(&alias).arg("--version").output().unwrap();
        assert_eq!(output.stdout, expected.as_bytes());
        let output = invoke()
            .env(format!("HIRAM_{other}_SOCKET"), "/absent")
            .args([worker, "--version"])
            .output()
            .unwrap();
        assert_eq!(output.stdout, expected.as_bytes());
        // Read service capabilities even without a compute pack.
        let output = invoke().args([worker, "serve", "--stdio"]).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let caps = String::from_utf8(output.stderr).unwrap();
        assert!(caps.contains(if worker == "orca" { "slice.v1" } else { "analyze.v1" }));
        assert!(caps.contains("\"ready\":false"));
    }
    let fdm = fs::read(dir.join(".hiram/orca/data/authority")).unwrap();
    let cam = fs::read(dir.join(".hiram/cam/data/authority")).unwrap();
    assert_ne!(fdm, cam);
    fs::remove_dir_all(dir).unwrap();
}
