fn main() -> std::process::ExitCode {
    hiram_cam_contract::cli::entry(std::env::args().skip(1).collect())
}
