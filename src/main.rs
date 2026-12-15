//! Synapse Check CLI 진입점 (`synapse-check.exe`)

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = synapse_check::cli::run_cli(&args);
    std::process::exit(code);
}
