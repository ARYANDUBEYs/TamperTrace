#![forbid(unsafe_code)]

mod baseline;
mod cli;
mod error;
mod scan;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Commands};
use crate::error::{TamperTraceError, exit_codes};

fn run() -> Result<u8, TamperTraceError> {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            let code = if err.use_stderr() {
                exit_codes::USAGE_OR_OPERATIONAL
            } else {
                exit_codes::NO_CHANGES
            };
            let _ = err.print();
            return Ok(code);
        }
    };

    match cli.command {
        Commands::Init {
            dir,
            baseline,
            force,
        } => {
            baseline::cmd_init(&dir, &baseline, force)?;
            Ok(exit_codes::NO_CHANGES)
        }
        Commands::Check { .. } => Err(TamperTraceError::Operational(
            "'check' is not implemented yet (coming in Phase 4)".to_string(),
        )),
        Commands::Show { baseline } => {
            baseline::cmd_show(&baseline)?;
            Ok(exit_codes::NO_CHANGES)
        }
        Commands::Export { .. } => Err(TamperTraceError::Operational(
            "'export' is not implemented yet (coming in Phase 5)".to_string(),
        )),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}
