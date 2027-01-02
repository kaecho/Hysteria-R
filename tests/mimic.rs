//! End-to-end checks for the Mimic wrapper using a fake `mimic` executable.
//! Real Mimic is an external eBPF program; these tests cover process
//! management, filter derivation and readiness/lock handling without it.

#![cfg(target_os = "linux")]

use std::{fs, net::SocketAddr, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use hysteria_r::{
    Client,
    config::{ClientConfig, Mimic},
    mimic::{self, Role},
};

/// Tests in this file share the process-wide `HYSTERIA_MIMIC_RUNTIME_DIR`
/// environment variable, so serialize them.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

/// Fake mimic that also records its command-line arguments for assertions.
fn fake_mimic_recording(dir: &Path, runtime: &Path, args_file: &Path) -> std::path::PathBuf {
    let bin = dir.join("mimic");
    let script = format!(
        r#"#!/bin/sh
set -e
if [ "$1" = "show" ]; then
  exit 0
fi
printf '%s\n' "$@" > "{args}"
IFACE="$2"
IDX=$(cat "/sys/class/net/$IFACE/ifindex")
mkdir -p "{runtime}"
printf 'pid=%s\n' "$$" > "{runtime}/fake_${{IDX}}.lock"
trap 'rm -f "{runtime}/fake_${{IDX}}.lock"; exit 0' INT TERM
while :; do sleep 0.2; done
"#,
        runtime = runtime.display(),
        args = args_file.display()
    );
    fs::write(&bin, script).unwrap();
    let mut perms = fs::metadata(&bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&bin, perms).unwrap();
    bin
}

#[tokio::test]
async fn starts_waits_for_lock_and_stops() {
    let _guard = ENV_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    let bin = fake_mimic(dir.path(), &runtime);
    // SAFETY: serialized by ENV_LOCK; no other test in this process reads or
    // writes the variable concurrently.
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
async fn client_starts_mimic_with_share_uri_server() {
    let _guard = ENV_LOCK.lock().await;
    for scheme in ["hysteria2", "hy2"] {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("run");
        let args_file = dir.path().join("args");
        let bin = fake_mimic_recording(dir.path(), &runtime, &args_file);
        // SAFETY: serialized by ENV_LOCK.
        unsafe {
            std::env::set_var("HYSTERIA_MIMIC_RUNTIME_DIR", &runtime);
        }
        let cfg = ClientConfig {
            server: format!("{scheme}://pw@127.0.0.1:58000/?sni=localhost&insecure=1"),
            mimic: Mimic {
                enabled: true,
                interface: "lo".into(),
                xdp_mode: "skb".into(),
                path: bin.to_string_lossy().into_owned(),
                extra_args: Vec::new(),
            },
            lazy: true,
            ..Default::default()
        };
        // Upstream #1768: a share URI must be expanded before Mimic derives
        // its filter, otherwise the client fails to start.
        let client = Client::new(cfg)
            .await
            .unwrap_or_else(|error| panic!("{scheme}: client failed to start: {error:#}"));
        let recorded = fs::read_to_string(&args_file)
            .unwrap_or_else(|error| panic!("{scheme}: mimic args not recorded: {error}"));
        assert!(
            recorded.contains("remote=127.0.0.1:58000"),
            "{scheme}: unexpected mimic args:\n{recorded}"
        );
        drop(client);
    }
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
