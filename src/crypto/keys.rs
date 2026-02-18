use anyhow::Result;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::fs;
use std::path::Path;

/// Generate a new Ed25519 keypair and save as PEM files
pub fn generate_keypair(output: &Path) -> Result<()> {
    // --- Generate Ed25519 keypair ---
    let mut csprng = OsRng;
    let signing_key: SigningKey = SigningKey::generate(&mut csprng);
    let verify_key = signing_key.verifying_key();

    // --- Encode to PEM formats ---
    let private_pem = signing_key.to_pkcs8_pem(Default::default())?;
    let public_pem = verify_key.to_public_key_pem(Default::default())?;

    // --- Write to file as UTF-8 ---
    let private_path = output.with_extension("pem");
    let public_path = output.with_extension("pub.pem");
    fs::write(&private_path, private_pem.as_bytes())?;
    fs::write(&public_path, public_pem.as_bytes())?;

    Ok(())
}
