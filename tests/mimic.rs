//! End-to-end checks for the Mimic wrapper using a fake `mimic` executable.
//! Real Mimic is an external eBPF program; these tests cover process
//! management, filter derivation and readiness/lock handling without it.

#![cfg(target_os = "linux")]

use std::{fs, net::SocketAddr, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use hysteria_r::{
    config::Mimic,
    mimic::{self, Role},
};

fn fake_mimic(dir: &Path, runtime: &Path) -> std::path::PathBuf {
    let bin = dir.join("mimic");
    let script = format!(
        r#"#!/bin/sh
set -e
# mimic run <iface> -f ... | mimic show <iface>
if [ "$1" = "show" ]; then
  printf '%s\n' 'Filter: local=0.0.0.0:58000,handshake=0:3'
  printf '%s\n' 'Filter: local=[::]:58000,handshake=0:3'
  exit 0
fi
IFACE="$2"
IDX=$(cat "/sys/class/net/$IFACE/ifindex")
mkdir -p "{runtime}"
printf 'pid=%s\n' "$$" > "{runtime}/fake_${{IDX}}.lock"
trap 'rm -f "{runtime}/fake_${{IDX}}.lock"; exit 0' INT TERM
while :; do sleep 0.2; done
"#,
        runtime = runtime.display()
    );
    fs::write(&bin, script).unwrap();
    let mut perms = fs::metadata(&bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&bin, perms).unwrap();
    bin
}

#[tokio::test]
async fn starts_waits_for_lock_and_stops() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    let bin = fake_mimic(dir.path(), &runtime);
    // SAFETY: only this test touches the variable, and it runs in its own
    // process; no other test in this file reads it.
    unsafe {
        std::env::set_var("HYSTERIA_MIMIC_RUNTIME_DIR", &runtime);
    }
    let cfg = Mimic {
        enabled: true,
        interface: "lo".into(),
        xdp_mode: "skb".into(),
        path: bin.to_string_lossy().into_owned(),
        extra_args: vec!["--keepalive".into(), "10".into()],
    };
    let addr: SocketAddr = "127.0.0.1:58000".parse().unwrap();
    let mut instance = mimic::start(&cfg, Role::Server, &[addr])
        .await
        .expect("start mimic")
        .expect("enabled mimic returns an instance");
    assert_eq!(instance.interface(), "lo");
    assert_eq!(
        instance.filters(),
        &["local=127.0.0.1:58000,handshake=0:3".to_string(),]
    );
    assert!(runtime.exists());
    instance.close().await;
    // The fake removes its lock on SIGTERM; wait briefly for it to exit.
    for _ in 0..20 {
        if !runtime.exists() || fs::read_dir(&runtime).unwrap().next().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        fs::read_dir(&runtime).unwrap().next().is_none(),
        "fake mimic lock file was not cleaned up"
    );
}

#[tokio::test]
async fn rejects_missing_binary() {
    let cfg = Mimic {
        enabled: true,
        path: "/definitely/not/mimic".into(),
        ..Default::default()
    };
    let addr: SocketAddr = "127.0.0.1:58000".parse().unwrap();
    let err = match mimic::start(&cfg, Role::Server, &[addr]).await {
        Ok(_) => panic!("expected missing mimic binary to fail"),
        Err(err) => err,
    };
    assert!(format!("{err:#}").contains("mimic not found"), "{err:#}");
}
