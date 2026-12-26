fn main() -> std::process::ExitCode {
    hiram_orca::cli::entry(std::env::args().skip(1).collect(), hiram_orca::tools::Layout::Separate)
}
