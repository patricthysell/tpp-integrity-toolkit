use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{SigningKey, VerifyingKey};
use edsign::crypto::generate_keypair;
use std::fs;
use tempfile::tempdir;

/// Test generate a keypair
#[test]
fn test_generate_keypair_writes_pem_files_should_pass() {
    let dir = tempdir().unwrap();
    let base_path = dir.path().join("keypair");

    generate_keypair(&base_path).unwrap();

    let private_path = base_path.with_extension("pem");
    let public_path = base_path.with_extension("pub.pem");

    assert!(private_path.exists());
    assert!(public_path.exists());

    let private_pem = fs::read_to_string(&private_path).unwrap();
    let public_pem = fs::read_to_string(&public_path).unwrap();

    assert!(private_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert!(public_pem.starts_with("-----BEGIN PUBLIC KEY-----"));

    let signing_key = SigningKey::from_pkcs8_pem(&private_pem).unwrap();
    let verifying_key = VerifyingKey::from_public_key_pem(&public_pem).unwrap();

    assert_eq!(signing_key.to_bytes().len(), 32);
    assert_eq!(verifying_key.to_bytes().len(), 32);
    assert_eq!(
        verifying_key.to_bytes(),
        signing_key.verifying_key().to_bytes()
    );
}
