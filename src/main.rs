use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::Colorize;

use soro_replay::cassette::Cassette;

#[derive(Parser)]
#[command(
    name = "soro-replay",
    version,
    about = "Record a live Soroban transaction and replay it forever in cargo test"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Record a transaction by hash into a cassette file.
    Record {
        /// Transaction hash to record.
        hash: String,

        /// Cassette name (also the output filename stem).
        #[arg(long, short)]
        name: String,

        /// Soroban RPC endpoint.
        #[arg(long, default_value = "https://soroban-testnet.stellar.org")]
        rpc: String,

        /// Network passphrase.
        #[arg(long, default_value = "Test SDF Network ; September 2015")]
        passphrase: String,

        /// Output directory for cassettes (default: ./cassettes).
        #[arg(long, default_value = "cassettes")]
        out_dir: PathBuf,
    },
    /// Generate a Rust test module from an existing cassette.
    GenTest {
        /// Path to the cassette JSON file.
        cassette: PathBuf,

        /// Output file for the generated test (default: stdout).
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Verify a cassette's integrity digest without replaying.
    Verify {
        /// Path to the cassette JSON file.
        cassette: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Record { hash, name, rpc, passphrase, out_dir } => {
            let recorder = soro_replay::recorder::Recorder::new(&rpc);
            let cassette = recorder.record(&hash, &name, &passphrase).await?;

            std::fs::create_dir_all(&out_dir)?;
            let path = out_dir.join(format!("{}.cassette.json", name.replace(['/', '\\'], "_")));
            std::fs::write(&path, cassette.to_json()?)?;

            println!(
                "✓ {} {} (ledger {}, {} entries, {} invocations, {} events)",
                "recorded".green().bold(),
                path.display(),
                cassette.ledger_sequence,
                cassette.entries.len(),
                cassette.invocations.len(),
                cassette.events.len()
            );
            println!("  {} {}", "run:".dimmed(), format!("soro-replay gen-test {}", path.display()).cyan());
        }

        Commands::GenTest { cassette, out } => {
            let loaded = Cassette::from_path(&cassette)?;
            let test_src = soro_replay::generator::generate_test(&loaded)?;
            match out {
                Some(p) => {
                    std::fs::write(&p, test_src)?;
                    println!("✓ {} {}", "wrote".green().bold(), p.display());
                }
                None => print!("{}", test_src),
            }
        }

        Commands::Verify { cassette } => {
            Cassette::from_path(&cassette)?;
            println!("✓ {} integrity verified", cassette.display().to_string().green());
        }
    }

    Ok(())
}
