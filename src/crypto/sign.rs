use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use ed25519_dalek::pkcs8::DecodePublicKey;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pem::parse as parse_pem;
use pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha512};
use std::fs;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

/// Sign a file with the specified algorithm
pub fn sign_file(alg: &str, private_key: &Path, input: &Path, sig: &Path) -> Result<()> {
    match alg {
        "" | "ed25519" => sign_ed25519(private_key, input, sig),
        "ed25519ph" => sign_ed25519ph(private_key, input, sig),
        _ => Err(anyhow!("Unknown algorithm: {}", alg)),
    }
}

/// Sign file contents with Ed25519
fn sign_ed25519(private_key: &Path, input: &Path, sig: &Path) -> Result<()> {
    // --- Read PEM private key ---
    let private_key_pem = fs::read_to_string(private_key)?;

    // --- Produce signature ---
    let signature = sign_file_sha512(input, &private_key_pem)?;

    // --- Encode as Base64 ---
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());

    // --- Write signature ---
    let sig_path = sig.with_extension("sig");
    fs::write(&sig_path, &sig_b64)?;

    Ok(())
}

/// Sign file Ed25519 (prehashed with SHA-512)
fn sign_file_sha512<P: AsRef<Path>>(file_path: P, private_key_pem: &str) -> Result<Signature> {
    // --- Load PKCS#8 Ed25519 private key from PEM ---
    let signing_key = SigningKey::from_pkcs8_pem(private_key_pem)?;

    // --- Read file ---
    let data = fs::read(file_path)?;

    // --- Compute SHA-512 digest ---
    let mut hasher = Sha512::new();
    hasher.update(&data);
    let digest = hasher.finalize();

    // --- Sign the digest ---
    Ok(signing_key.sign(&digest))
}

/// Sign file with Ed25519ph (prehashed with SHA-512)
/// Note: This is a placeholder and not yet implemented. Remove the underscore from the function name and implement
/// the actual verification logic.
fn sign_ed25519ph(_sk_path: &Path, _input_path: &Path, _output_path: &Path) -> Result<()> {
    Err(anyhow!("Ed25519ph signing not yet implemented"))
}

/// Verify a file signature using Public Key PEM SPKI signature format in file is base64.
pub fn verify_file(alg: &str, input: &Path, signature: &Path, public_key: &Path) -> Result<()> {
    match alg {
        "" | "ed25519" => verify_ed25519(input, signature, public_key),
        "ed25519ph" => verify_ed25519ph(input, signature, public_key),
        _ => Err(anyhow!("Unknown algorithm: {}", alg)),
    }
}

fn verify_ed25519(input: &Path, signature: &Path, public_key: &Path) -> Result<()> {
    // Compute SHA-512(file)
    let mut hasher = Sha512::new();
    let file =
        File::open(input).context(format!("Failed to open input file: {}", input.display()))?;
    let mut r = BufReader::new(file);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();

    // Decode Base64 signature
    let signature_b64 = std::fs::read_to_string(signature).context(format!(
        "Failed to read signature from {}",
        signature.display()
    ))?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .map_err(|e| anyhow!("invalid base64 signature: {e}"))?;
    let signature = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| anyhow!("invalid signature length/content: {e}"))?;

    // Parse PEM → DER (SPKI)
    let public_key_pem_spki = std::fs::read_to_string(public_key).context(format!(
        "Failed to read public key from {}",
        public_key.display()
    ))?;
    let pem_block =
        parse_pem(public_key_pem_spki.as_bytes()).map_err(|e| anyhow!("invalid PEM: {e}"))?;
    if pem_block.tag() != "PUBLIC KEY" {
        return Err(anyhow!("expected SPKI 'PUBLIC KEY' PEM"));
    }

    // Build VerifyingKey from DER SPKI
    let vk = VerifyingKey::from_public_key_der(pem_block.contents())
        .map_err(|e| anyhow!("failed to parse SPKI DER as Ed25519 key: {e}"))?;

    // Verify over the digest bytes
    vk.verify_strict(digest.as_slice(), &signature)
        .context("signature verification failed")?;
    Ok(())
}

/// Verify Ed25519ph signature (prehashed with SHA-512) using Public Key PEM SPKI signature format in file is base64.
/// Note: This is a placeholder and not yet implemented. Remove the underscore from the function name and implement
/// the actual verification logic.
fn verify_ed25519ph(_input: &Path, _signature: &Path, _public_key: &Path) -> Result<()> {
    Err(anyhow!("Ed25519ph verification not yet implemented"))
}
