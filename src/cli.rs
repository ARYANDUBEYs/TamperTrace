use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "tampertrace",
    version,
    about = "Tamper-evident file-integrity verification tool using SHA-256 and HMAC-SHA256"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan a folder and create a tamper-evident baseline file
    Init {
        /// Folder to scan
        dir: PathBuf,

        /// Path to write the baseline JSON file
        #[arg(long, value_name = "FILE")]
        baseline: PathBuf,

        /// Overwrite an existing baseline file
        #[arg(long)]
        force: bool,
    },

    /// Compare a folder against a saved baseline and optionally write reports
    Check {
        /// Folder to scan
        dir: PathBuf,

        /// Path to the saved baseline JSON file
        #[arg(long, value_name = "FILE")]
        baseline: PathBuf,

        /// Optional JSON file listing planned changes
        #[arg(long, value_name = "FILE")]
        expected: Option<PathBuf>,

        /// Optional path to write a JSON report
        #[arg(long, value_name = "FILE")]
        json: Option<PathBuf>,

        /// Optional path to write a printable HTML report
        #[arg(long, value_name = "FILE")]
        html: Option<PathBuf>,
    },

    /// Verify and display the contents of a saved baseline
    Show {
        /// Path to the saved baseline JSON file
        #[arg(long, value_name = "FILE")]
        baseline: PathBuf,
    },

    /// Verify a baseline and export hashes in standard sha256sum format
    Export {
        /// Path to the saved baseline JSON file
        #[arg(long, value_name = "FILE")]
        baseline: PathBuf,

        /// Output file path for sha256sum-compatible hashes
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
}
