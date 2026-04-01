use edsign::crypto::{generate_keypair, sign::sign_file, sign::verify_file};
use tempfile::tempdir;

/// Test signing with algorithm as "" defaults to ed25519
#[test]
fn test_default_rfc8032_vector_should_pass() {
    let dir = tempdir().unwrap();
    let key_base = dir.path().join("keypair");

    generate_keypair(&key_base).unwrap();

    let private_path = key_base.with_extension("pem");
    let public_path = key_base.with_extension("pub.pem");
    let input_path = std::path::Path::new("./tests/payload/node_payload.bin");
    let sig_base = dir.path().join("node_payload");

    sign_file("", &private_path, input_path, &sig_base).unwrap();

    let sig_path = sig_base.with_extension("sig");
    assert!(sig_path.exists());

    verify_file("", input_path, &sig_path, &public_path).unwrap();
}

/// Test signing with algorithm as ed25519
#[test]
fn test_ed25519_rfc8032_vector_should_pass() {
    let dir = tempdir().unwrap();
    let key_base = dir.path().join("keypair");

    generate_keypair(&key_base).unwrap();

    let private_path = key_base.with_extension("pem");
    let public_path = key_base.with_extension("pub.pem");
    let input_path = std::path::Path::new("./tests/payload/node_payload.bin");
    let sig_base = dir.path().join("node_payload");

    sign_file("ed25519", &private_path, input_path, &sig_base).unwrap();

    let sig_path = sig_base.with_extension("sig");
    assert!(sig_path.exists());

    verify_file("ed25519", input_path, &sig_path, &public_path).unwrap();
}

/// Test signing with ed25519ph should fail because it's not implemented yet
#[test]
fn test_ed25519ph_rfc8032_vector_should_fail() {
    let dir = tempdir().unwrap();
    let key_base = dir.path().join("keypair");

    generate_keypair(&key_base).unwrap();

    let private_path = key_base.with_extension("pem");
    let input_path = std::path::Path::new("./tests/payload/node_payload.bin");
    let sig_base = dir.path().join("node_payload");

    // Code should fail because ed25519ph is not yet implemented
    let result = sign_file("ed25519pk", &private_path, input_path, &sig_base);
    result.expect_err("");
}
