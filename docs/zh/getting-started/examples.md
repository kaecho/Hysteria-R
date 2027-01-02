# 示例配置

全部 24 个示例配置位于 [`examples/`](https://github.com/kaecho/Hysteria-R/tree/main/examples)，均不含真实凭据；部署前请替换口令、域名、证书、token 与 rendezvous 地址。

| 示例 | 用途 | 指南 |
| --- | --- | --- |
| [`client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/client.yaml) / [`server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server.yaml) | 回环基线配置 | [快速开始](quick-start.md) |
| [`tun.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/tun.yaml) | TUN 模式 | [TUN 模式](../guides/tun.md) |
| [`realm-client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-client.yaml) / [`realm-server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-server.yaml) | Realms UDP 打洞 | [Realms](../guides/realm.md) |
| [`ech-client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/ech-client.yaml) / [`ech-server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/ech-server.yaml) | 客户端 ECH / 服务端 ECH 终止 | [ECH](../guides/ech.md) |
| [`mimic.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/mimic.yaml) | 外部 eBPF Mimic 集成 | [Mimic](../guides/mimic.md) |
| [`chrome-parrot.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/chrome-parrot.yaml) | 关闭 ChromeParrot（默认启用） | [ChromeParrot](../guides/chrome-parrot.md) |
| [`bbr-profile.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/bbr-profile.yaml) | BBR 三档 / Brutal 带宽 | [BBR 与 Brutal](../guides/bbr.md) |
| [`acl-rules.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/acl-rules.yaml) / [`outbounds.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/outbounds.yaml) | 表达式 ACL / resolver + 嗅探 + 出站 | [ACL](../guides/acl.md) |
| [`geoip.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/geoip.yaml) | GeoIP/GeoSite ACL | [GeoIP/GeoSite](../guides/geoip.md) |
| [`masq-proxy.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/masq-proxy.yaml) | 反向代理 masquerade + HTTP/HTTPS 监听 | [Masquerade](../guides/masq.md) |
| [`sni-guard.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/sni-guard.yaml) | SNI Guard `strict` | [TLS 与 SNI Guard](../guides/tls.md) |
| [`port-hopping.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/port-hopping.yaml) / [`server-port-range.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server-port-range.yaml) | 客户端端口跳跃 / 服务端端口段与自动防火墙 | [端口跳跃](../guides/port-hopping.md) |
| [`gecko.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko.yaml) / [`gecko-server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko-server.yaml) | Gecko 混淆 | [Gecko](../guides/gecko.md) |
| [`tproxy.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/tproxy.yaml) / [`transparent-auto.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/transparent-auto.yaml) / [`redirect.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/redirect.yaml) | 手动 TProxy / 自动防火墙 TProxy / TCP Redirect | [透明代理](../guides/transparent.md) |
| [`acme.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme.yaml) / [`acme-dns01.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme-dns01.yaml) | ACME HTTP-01 / DNS-01 通配符 | [ACME](../guides/acme.md) |

## 校验示例

`check` 只校验配置，不绑定端口，也不访问网络：

```sh
# 生成自签示例使用的回环证书
hysteria-r cert --host localhost

# 客户端示例
hysteria-r check -c examples/client.yaml
hysteria-r check -c examples/tun.yaml

# 服务端示例
hysteria-r check --server -c examples/server.yaml
```

部分示例在通过校验前还需要额外文件或取值：

- `ech-server.yaml` 需要由 `hysteria-r ech --public-name ...` 生成的 `ech.pem`。
- `geoip.yaml` 使用显式 `geoip.dat`/`geosite.dat` 路径；请先下载数据文件，或删除 `acl.geoip`/`acl.geosite` 两行以启用自动下载。
- `acme.yaml` 与 `acme-dns01.yaml` 不需要证书，但必须把域名、邮箱与凭据替换为真实值。
- `realm-client.yaml` 与 `realm-server.yaml` 需要可用的 rendezvous 服务与 STUN 服务器。
- `mimic.yaml` 运行时需要外部 `mimic` 二进制；`check --server` 只校验字段。

上述指南分别说明了对应示例的字段、前置条件与限制。
