use std::process::Command;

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
