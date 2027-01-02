# Library API

Hysteria-R can also be used as a Rust library. [Client](https://github.com/kaecho/Hysteria-R/blob/main/src/client.rs) is cloneable. TCP tunnels implement Tokio's asynchronous read/write interfaces; each UDP association is managed by [UdpSession](https://github.com/kaecho/Hysteria-R/blob/main/src/udp.rs), and dropping the object removes the session.

The server uses `Server::bind(config).await?.run().await` (use `run_with_shutdown(shutdown)` when graceful shutdown or client notification is needed); when embedding into an existing listener, you can call `serve_proxy`. v0.4.0 also exposes `tun::TunServer`, `outbound::Engine` (the Resolver→ACL→Outbound pipeline and `acl_test`), `ech::{generate,load_keys}`, `policy::translate_legacy_acl`, and the `firewall` and `transparent` helper APIs.

## Example

```rust
use hysteria_r::{Client, config};
use std::path::Path;

async fn open() -> anyhow::Result<hysteria_r::Tunnel> {
    let cfg = config::load(Path::new("examples/client.yaml"))?;
    let client = Client::new(cfg).await?;
    client.tcp("127.0.0.1:9000").await
}
```

## Public API overview

| Item | Source | Summary |
| --- | --- | --- |
| `Client` | [src/client.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/client.rs) | Cloneable client used to open TCP streams and UDP associations. |
| `Tunnel` | [src/client.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/client.rs) | TCP tunnel returned by `Client::tcp`; implements Tokio's asynchronous read/write interfaces. |
| `UdpSession` | [src/udp.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/udp.rs) | Manages a UDP association; dropping it removes the session. |
| `Server` | [src/server.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/server.rs) | Started with `Server::bind(config).await?.run().await`; `run_with_shutdown(shutdown)` supports graceful shutdown and client notification. |
| `serve_proxy` | [src/proxy.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/proxy.rs) | Entry point for embedding the proxy in an existing listener. |
| `config` | [src/config.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/config.rs) | Strict configuration types and `config::load`, used in the example above. |
| `tun::TunServer` | [src/tun.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/tun.rs) | TUN server API exposed since v0.4.0. |
| `outbound::Engine` | [src/outbound.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/outbound.rs) | Resolver→ACL→Outbound pipeline and `acl_test`. |
| `ech::{generate,load_keys}` | [src/ech.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/ech.rs) | ECH key generation and loading helpers exposed since v0.4.0. |
| `policy::translate_legacy_acl` | [src/policy.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/policy.rs) | Legacy ACL translation helper exposed since v0.4.0. |
| `firewall`, `transparent` | [src/firewall.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/firewall.rs), [src/transparent.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/transparent.rs) | Helper APIs exposed since v0.4.0. |

## Related resources

- [Configuration](configuration.md)
- [Compatibility record](compatibility.md)
- [Crate source](https://github.com/kaecho/Hysteria-R/tree/main/src)
- [Cargo.toml](https://github.com/kaecho/Hysteria-R/blob/main/Cargo.toml)
- [README](https://github.com/kaecho/Hysteria-R/blob/main/README.md)

The upstream license notice is in [LICENSE.upstream.md](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md). For the early investigation and effort estimate, see the [feasibility report](feasibility.md).
