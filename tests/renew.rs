use nix::unistd::mkdtemp;
use std::fs;
use std::os::unix::fs::symlink;
use std::process::Command;

#[test]
fn renew_skip_cleanup() {
    let dir = mkdtemp(&std::env::temp_dir().join("acme-redirect-XXXXXX")).unwrap();
    let config = dir.join("config.toml");
    fs::write(&config, "").unwrap();

    let old = dir.join("certs/old");
    let current = dir.join("certs/current");
    for path in [&old, &current] {
        fs::create_dir_all(path).unwrap();
        fs::copy("tests/fixtures/expired.pem", path.join("fullchain")).unwrap();
    }
    fs::create_dir(dir.join("live")).unwrap();
    symlink(&current, dir.join("live/example.com")).unwrap();

    let renew = |args: &[&str]| {
        let status = Command::new(env!("CARGO_BIN_EXE_acme-redirect"))
            .env_clear()
            .env("ACME_CONFIG", &config)
            .env("ACME_CONFIG_DIR", &dir)
            .env("ACME_DATA_DIR", &dir)
            .arg("renew")
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    };

    renew(&["--skip-cleanup"]);
    assert!(old.exists());
    renew(&["--dry-run"]);
    assert!(old.exists());
    renew(&[]);
    assert!(!old.exists());
    assert!(dir.join("live/example.com/fullchain").is_file());

    fs::remove_dir_all(dir).unwrap();
}
