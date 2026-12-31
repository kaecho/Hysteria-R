use std::{fs, process::Command};
const BIN: &str = env!("CARGO_BIN_EXE_hysteria-r");

#[test]
fn share_and_syntax_check() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("client.yaml"),
        "server: example.org\nauth: 'abc:def'\nsocks5: {listen: '127.0.0.1:1080'}\n",
    )
    .unwrap();
    for (cmd, expected) in [
        ("share", "hysteria2://abc%3Adef@example.org:443/"),
        ("check", "valid"),
    ] {
        let res = Command::new(BIN)
            .current_dir(dir.path())
            .args([cmd, "-c", "client.yaml"])
            .output()
            .unwrap();
        assert!(res.status.success(), "{:?}", res.stderr);
        assert!(String::from_utf8(res.stdout).unwrap().contains(expected));
    }
}

#[test]
fn cert_does_not_overwrite_keys() {
    let dir = tempfile::tempdir().unwrap();
    let generate = || {
        Command::new(BIN)
            .current_dir(dir.path())
            .args([
                "cert",
                "--name",
                "localhost",
                "--cert",
                "out.crt",
                "--key",
                "out.key",
            ])
            .output()
            .unwrap()
    };
    assert!(generate().status.success());
    let original = fs::read(dir.path().join("out.key")).unwrap();
    assert!(!generate().status.success());
    assert_eq!(original, fs::read(dir.path().join("out.key")).unwrap());
}

#[test]
fn distributed_profiles_validate_without_internet() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(BIN)
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    fs::write(
        dir.path().join("client.yaml"),
        include_str!("../examples/client.yaml"),
    )
    .unwrap();
    fs::write(
        dir.path().join("server.yaml"),
        include_str!("../examples/server.yaml"),
    )
    .unwrap();
    run(&["cert", "--host", "localhost"]);
    run(&["check", "-c", "client.yaml"]);
    run(&["check", "--server", "-c", "server.yaml"]);
}
