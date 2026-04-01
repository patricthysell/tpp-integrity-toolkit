use std::process::Command;
use tempfile::tempdir;

/// Test CLI: gen-key command with long flags --output
#[test]
fn test_cli_genkey_long_flags_should_pass() {
    let dir = tempdir().unwrap();
    let key_path = dir.path().join("mykey");

    let output = Command::new("cargo")
        .args(["run", "--", "gen-key"])
        .arg("--output")
        .arg(&key_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute gen-key");

    assert!(
        output.status.success(),
        "gen-key failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(key_path.with_extension("pem").exists());
    assert!(key_path.with_extension("pub.pem").exists());
}

/// Test CLI: gen-key command with short flag -o
#[test]
fn test_cli_genkey_short_flags_should_pass() {
    let dir = tempdir().unwrap();
    let key_path = dir.path().join("mykey");

    let output = Command::new("cargo")
        .args(["run", "--", "gen-key"])
        .arg("-o")
        .arg(&key_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute gen-key");

    assert!(
        output.status.success(),
        "gen-key failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(key_path.with_extension("pem").exists());
    assert!(key_path.with_extension("pub.pem").exists());
}

/// Test CLI: sign command with long flags --private-key, --input, --output
#[test]
fn test_cli_sign_long_flags_should_pass() {
    let dir = tempdir().unwrap();
    let key_path = dir.path().join("mykey");
    let input_path = std::path::Path::new("./tests/payload/node_payload.bin");
    let sig_path = dir.path().join("output.sig");

    Command::new("cargo")
        .args(["run", "--", "gen-key"])
        .arg("--output")
        .arg(&key_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute gen-key");

    let output = Command::new("cargo")
        .args(["run", "--", "sign"])
        .arg("--private-key")
        .arg(key_path.with_extension("pem"))
        .arg("--input")
        .arg(input_path)
        .arg("--output")
        .arg(&sig_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute sign");

    assert!(
        output.status.success(),
        "sign failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(sig_path.exists());
}

/// Test CLI: sign command with short flags -k, -i, -o
#[test]
fn test_cli_sign_short_flags_should_pass() {
    let dir = tempdir().unwrap();
    let key_path = dir.path().join("mykey");
    let input_path = std::path::Path::new("./tests/payload/node_payload.bin");
    let sig_path = dir.path().join("output.sig");

    Command::new("cargo")
        .args(["run", "--", "gen-key"])
        .arg("-o")
        .arg(&key_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute gen-key");

    let output = Command::new("cargo")
        .args(["run", "--", "sign"])
        .arg("-k")
        .arg(key_path.with_extension("pem"))
        .arg("-i")
        .arg(input_path)
        .arg("-o")
        .arg(&sig_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute sign");

    assert!(
        output.status.success(),
        "sign failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(sig_path.exists());
}

/// Test CLI: verify command with long flags --input, --signature, --public-key
#[test]
fn test_cli_verify_long_flags_should_pass() {
    let dir = tempdir().unwrap();
    let key_path = dir.path().join("mykey");
    let input_path = std::path::Path::new("./tests/payload/node_payload.bin");
    let sig_path = dir.path().join("output.sig");

    Command::new("cargo")
        .args(["run", "--", "gen-key"])
        .arg("--output")
        .arg(&key_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute gen-key");

    Command::new("cargo")
        .args(["run", "--", "sign"])
        .arg("--private-key")
        .arg(key_path.with_extension("pem"))
        .arg("--input")
        .arg(input_path)
        .arg("--output")
        .arg(&sig_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute sign");

    let output = Command::new("cargo")
        .args(["run", "--", "verify"])
        .arg("--input")
        .arg(input_path)
        .arg("--signature")
        .arg(&sig_path)
        .arg("--public-key")
        .arg(key_path.with_extension("pub.pem"))
        .current_dir(".")
        .output()
        .expect("Failed to execute verify");

    assert!(
        output.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Test CLI: verify command with short flags -i, -s, -k
#[test]
fn test_cli_verify_short_flags_should_pass() {
    let dir = tempdir().unwrap();
    let key_path = dir.path().join("mykey");
    let input_path = std::path::Path::new("./tests/payload/node_payload.bin");
    let sig_path = dir.path().join("output.sig");

    Command::new("cargo")
        .args(["run", "--", "gen-key"])
        .arg("-o")
        .arg(&key_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute gen-key");

    Command::new("cargo")
        .args(["run", "--", "sign"])
        .arg("-k")
        .arg(key_path.with_extension("pem"))
        .arg("-i")
        .arg(input_path)
        .arg("-o")
        .arg(&sig_path)
        .current_dir(".")
        .output()
        .expect("Failed to execute sign");

    let output = Command::new("cargo")
        .args(["run", "--", "verify"])
        .arg("-i")
        .arg(input_path)
        .arg("-s")
        .arg(&sig_path)
        .arg("-k")
        .arg(key_path.with_extension("pub.pem"))
        .current_dir(".")
        .output()
        .expect("Failed to execute verify");

    assert!(
        output.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
