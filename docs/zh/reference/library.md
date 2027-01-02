# 库接口

Hysteria-R 也可以作为 Rust 库使用。[Client](https://github.com/kaecho/Hysteria-R/blob/main/src/client.rs) 可克隆。TCP 隧道实现 Tokio 的异步读写接口；每个 UDP 关联由 [UdpSession](https://github.com/kaecho/Hysteria-R/blob/main/src/udp.rs) 管理，丢弃该对象即移除会话。

服务端使用 `Server::bind(config).await?.run().await`（需要优雅关闭或通知客户端时使用 `run_with_shutdown(shutdown)`）；嵌入已有监听器时可调用 `serve_proxy`。v0.4.0 还公开了 `tun::TunServer`、`outbound::Engine`（Resolver→ACL→Outbound 管线与 `acl_test`）、`ech::{generate,load_keys}`、`policy::translate_legacy_acl` 以及 `firewall` 与 `transparent` 辅助接口。

## 示例

```rust
use hysteria_r::{Client, config};
use std::path::Path;

async fn open() -> anyhow::Result<hysteria_r::Tunnel> {
    let cfg = config::load(Path::new("examples/client.yaml"))?;
    let client = Client::new(cfg).await?;
    client.tcp("127.0.0.1:9000").await
}
```

## 公开 API 概览

| 条目 | 源码 | 摘要 |
| --- | --- | --- |
| `Client` | [src/client.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/client.rs) | 可克隆的客户端，用于打开 TCP 流与 UDP 关联。 |
| `Tunnel` | [src/client.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/client.rs) | `Client::tcp` 返回的 TCP 隧道；实现 Tokio 的异步读写接口。 |
| `UdpSession` | [src/udp.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/udp.rs) | 管理一个 UDP 关联；丢弃即移除会话。 |
| `Server` | [src/server.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/server.rs) | 通过 `Server::bind(config).await?.run().await` 启动；`run_with_shutdown(shutdown)` 支持优雅关闭与客户端通知。 |
| `serve_proxy` | [src/proxy.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/proxy.rs) | 将代理嵌入已有监听器的入口。 |
| `config` | [src/config.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/config.rs) | 严格配置类型与 `config::load`，用于上方示例。 |
| `tun::TunServer` | [src/tun.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/tun.rs) | 自 v0.4.0 起公开的 TUN 服务端 API。 |
| `outbound::Engine` | [src/outbound.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/outbound.rs) | Resolver→ACL→Outbound 管线与 `acl_test`。 |
| `ech::{generate,load_keys}` | [src/ech.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/ech.rs) | 自 v0.4.0 起公开的 ECH 密钥生成与加载辅助函数。 |
| `policy::translate_legacy_acl` | [src/policy.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/policy.rs) | 自 v0.4.0 起公开的 legacy ACL 转换辅助函数。 |
| `firewall`, `transparent` | [src/firewall.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/firewall.rs), [src/transparent.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/transparent.rs) | 自 v0.4.0 起公开的辅助接口。 |

## 相关资源

- [配置说明](configuration.md)
- [兼容性与测试记录](compatibility.md)
- [crate 源码](https://github.com/kaecho/Hysteria-R/tree/main/src)
- [Cargo.toml](https://github.com/kaecho/Hysteria-R/blob/main/Cargo.toml)
- [README](https://github.com/kaecho/Hysteria-R/blob/main/README.zh-CN.md)

上游许可声明见 [LICENSE.upstream.md](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md)。早期调查与工作量估算见[可行性报告](feasibility.md)。
