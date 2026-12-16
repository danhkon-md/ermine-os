//! Punto de entrada del binario `eft` (`crates/eft-cli`).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use eft_cli::execute_cli;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let out = execute_cli(&args);
    if !out.stdout.is_empty() {
        print!("{}", out.stdout);
    }
    if !out.stderr.is_empty() {
        eprint!("{}", out.stderr);
    }
    ExitCode::from(out.exit_code)
}
