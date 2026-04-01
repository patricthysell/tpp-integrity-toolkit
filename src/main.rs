use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod crypto;
use crypto::{generate_keypair, sign_file, verify_file};

#[derive(Parser)]
#[command(name = "edsign")]
#[command(about = "Ed25519 & Ed25519ph signing tool (RFC 8032)", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new Ed25519 keypair
    GenKey {
        /// Output path (will create .pem and .pub.pem files)
        #[arg(short = 'o', long)]
        output: PathBuf,
    },
    /// Sign a file
    Sign {
        /// Algorithm: ed25519 or ed25519ph
        #[arg(long, default_value = "ed25519")]
        alg: String,

        /// Path to secret key file (.pem)
        #[arg(short = 'k', long)]
        private_key: PathBuf,

        /// Input file to sign
        #[arg(short = 'i', long)]
        input: PathBuf,

        /// Output signature file (.sig). Defaults to input + .sig
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Verify a file signature
    Verify {
        /// Algorithm: ed25519 or ed25519ph
        #[arg(long, default_value = "ed25519")]
        alg: String,

        /// Input file to verify
        #[arg(short = 'i', long)]
        input: PathBuf,

        /// Path to signature file (.sig)
        #[arg(short = 's', long)]
        signature: PathBuf,

        /// Path to public PEM file (.pub.pem)
        #[arg(short = 'k', long)]
        public_key: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::GenKey { output } => {
            generate_keypair(&output)?;
            println!(
                "edsign: Keypair generated {} (PKCS#8) and {} (SPKI)",
                output.display(),
                output.with_extension("pub.pem").display()
            );
            Ok(())
        }
        Commands::Sign {
            alg,
            private_key,
            input,
            output,
        } => {
            let sig_path = output.unwrap_or_else(|| {
                let mut p = input.clone();
                p.set_extension("sig");
                p
            });
            sign_file(&alg, &private_key, &input, &sig_path)?;
            println!("edsign: Signature: {}", sig_path.display());
            Ok(())
        }
        Commands::Verify {
            alg,
            input,
            signature,
            public_key,
        } => {
            verify_file(&alg, &input, &signature, &public_key)?;
            println!("edsign: Signature verified successfully");
            Ok(())
        }
    }
}
