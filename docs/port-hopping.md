# 端口跳跃

端口跳跃让客户端在一条 QUIC 连接上周期性地更换服务端 UDP 端口，用于缓解运营商或中间设备针对单个 UDP 端口的限速与阻断。若限制针对 UDP 本身而非某个端口，端口跳跃无效，需要改用混淆或其它传输方式（Mimic 尚未实现，见[兼容性记录](compatibility.md)）。

Hysteria-R 的客户端支持与上游 [Hysteria v2.14.1 端口跳跃](https://v2.hysteria.network/zh/docs/advanced/Port-Hopping/)一致的地址格式和 `transport.udp` 选项。**服务端只监听单个地址**，端口段由运维通过 iptables/nftables 重定向到监听端口；Rust 服务端不提供内置端口范围或自动防火墙管理。

相关示例：[examples/port-hopping.yaml](../examples/port-hopping.yaml)。服务端可直接使用 [examples/server.yaml](../examples/server.yaml)。

## 客户端配置

`server` 的端口部分支持以下写法（可带 IPv6 方括号，省略端口时默认 443）。以下为可选项示例，实际配置只写一行：

```yaml
# 单端口（不启用跳跃）
server: example.com:443
# 端口范围
# server: example.com:20000-50000
# 多个端口与范围的并集
# server: example.com:443,8443,9000-9100
# IPv6
# server: "[2001:db8::1]:20000-20002"
```

规则：

- 范围 `a-b` 要求 `a <= b` 且两端都不为 0；逗号并集按配置顺序解析并去重，最多 65536 个端口。
- 端口列表超过一个时自动启用端口跳跃；只配置一个端口时不会跳跃。
- `server` 也可以直接写 `hy2://` / `hysteria2://` 分享 URI，端口段同样受支持；`hysteria-r share` 生成的 URI 会保留端口并集，但**不包含**跳跃间隔（接收方需自行配置，未配置时按默认 30s）。

### 跳跃间隔

```yaml
transport:
  type: udp            # 可省略；当前只接受 udp 或空
  udp:
    hopInterval: 30s   # 固定间隔，默认 30s
```

或使用随机间隔：

```yaml
transport:
  udp:
    minHopInterval: 15s
    maxHopInterval: 45s
```

校验规则（配置加载和 `check` 时执行）：

- `hopInterval` 与 `minHopInterval`/`maxHopInterval` 不能同时设置。
- `minHopInterval` 和 `maxHopInterval` 必须成对出现，且 `min <= max`。
- 每个间隔必须在 `5s` 到 `3600s` 之间。
- 多端口且未设置任何间隔时，按固定 `30s` 处理。

### 切换行为

- **初始端口**：Rust 客户端固定使用配置中的**第一个端口**；上游官方客户端则在端口并集中随机选择初始端口。
- **后续切换**：每次跳跃从并集中随机选择一个**与当前端口不同**的端口（先随机尝试，失败时回退到第一个不同端口）。官方客户端可能选到当前端口，但仍会更换本地源端口。
- **实现方式**：每次跳跃绑定一个新的临时本地 UDP socket，并保留上一个 socket 直到下一次跳跃，以接收在途回包；收到的数据报都会以逻辑服务端地址（首个端口）交给 Quinn，因此 Quinn 将其视为路径迁移，已有 QUIC 连接、TCP 流和 UDP 会话可以继续使用，不会重放已发送的数据。
- **超时与失败**：跳跃本身不保证穿透所有 NAT；若网络丢弃旧映射，QUIC 会按自身的路径迁移和重传机制处理，可能造成短暂卡顿或连接断开。
- 跳跃由客户端单方面执行，服务端无需配置间隔；两端不需要相同的端口顺序。

## 服务端：防火墙重定向

Rust 服务端只监听 `listen` 指定的单个地址（例如 `127.0.0.1:8443` 或 `:8443`）。要接收端口段内的流量，需要把该端口段的 UDP 流量重定向到监听端口。以下规则假设服务端监听 `8443`，客户端使用 `20000-50000`。

### iptables（IPv4）

```sh
# 生产环境：按入接口重定向（把 eth0 换成实际网卡）
sudo iptables -t nat -A PREROUTING -i eth0 -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443

# 本机回环测试：重定向本机发出的 UDP（规则只影响本机）
sudo iptables -t nat -A OUTPUT -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443
```

### iptables（IPv6）

```sh
sudo ip6tables -t nat -A PREROUTING -i eth0 -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443
```

### nftables

```nft
define INGRESS_INTERFACE = "eth0"
define PORT_RANGE = 20000-50000
define SERVER_PORT = 8443

table inet hysteria_porthopping {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname $INGRESS_INTERFACE udp dport $PORT_RANGE counter redirect to :$SERVER_PORT
  }
}
```

保存为 `porthopping.nft` 后执行 `sudo nft -f porthopping.nft`；删除用 `sudo nft delete table inet hysteria_porthopping`。iptables 规则可用 `iptables -t nat -D ...` 删除，或按发行版方式持久化。

注意：

- `REDIRECT` 把目标地址改写为本机、目标端口改写为监听端口，仅适用于服务端本机监听；若服务端在另一台主机或容器后，需要改为 DNAT 并保证回包路由。
- 服务端监听 `:8443` 时当前 `listen` 解析为 IPv4 `0.0.0.0:8443`；IPv6 客户端需服务端监听 `[::]:8443` 并配置 ip6tables 规则（监听地址语义见[透明代理](transparent.md)的说明）。
- 云防火墙/安全组也要放行整个 UDP 端口段，而不仅是监听端口。
- 若服务端使用官方 Hysteria v2.14.1，它支持在 Linux 上写 `listen: :20000-50000` 自动配置 nftables/iptables；Rust 服务端不支持该写法，请使用上述手动规则。

## 本地验证

`tests/features.rs` 用进程内 UDP 前端模拟端口段重定向，验证跳跃后同一连接和流继续可用：

```sh
cargo test --release --locked --test features -- --nocapture
```

官方互通测试（需要 `/tmp/hysteria-official` 和可用的 `unshare`/iptables，见 [tests/interop.rs](../tests/interop.rs)）在独立 netns 内用 `OUTPUT` 链的 `REDIRECT` 规则验证两个方向：

```sh
HYSTERIA_OFFICIAL=/tmp/hysteria-official cargo test --release --locked --test interop -- --ignored --nocapture
```

手工回环验证（在仓库根目录，先生成证书，并另起一个监听 `127.0.0.1:9000` 的 HTTP 服务）：

```sh
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r server -c examples/server.yaml
# 另一个终端，添加回环重定向后启动客户端
sudo iptables -t nat -A OUTPUT -p udp --dport 20000:20002 -j REDIRECT --to-ports 8443
./target/release/hysteria-r client -c examples/port-hopping.yaml
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9000/
# 清理
sudo iptables -t nat -D OUTPUT -p udp --dport 20000:20002 -j REDIRECT --to-ports 8443
```

[examples/port-hopping.yaml](../examples/port-hopping.yaml) 使用 `20000-20002` 三个端口和 `hopInterval: 10s`，便于观察切换；生产环境可改为 `20000-50000` 并设置更长的随机间隔。

## 与其它功能组合

- **Gecko / Salamander**：混淆层包裹在跳跃 socket 之上，实现上可以同时启用（每个分片仍按当前端口发送）。已验证 Rust 客户端（Gecko + 端口段）→ 官方服务端在 netns iptables `REDIRECT` 下跳前/跳后 TCP 通过；官方客户端与 Rust 服务端的 Gecko + 端口跳跃组合未纳入自动化测试，使用前建议实测。
- **ECH**：ECH 只影响 TLS 握手内容，与端口跳跃互不冲突；本次未单独验证两者组合。
- **Mimic**：尚未实现；上游要求 Mimic 不能与端口跳跃同时使用。
- **分享 URI**：`hysteria-r share -c examples/port-hopping.yaml` 输出类似 `hysteria2://...@127.0.0.1:20000-20002/?sni=localhost`，不含 `hopInterval`。

## 限制

- Rust 服务端不支持内置端口范围（`listen: :20000-50000`）、自动防火墙规则或退出时清理。
- 客户端初始端口固定为首个端口（与官方随机初始端口不同）；官方客户端 ↔ Rust 服务端、Rust 客户端 ↔ 官方服务端均已实测互通。
- 端口跳跃不改变 QUIC 的加密身份；若网络直接阻断 UDP 或识别 QUIC，需要混淆（Salamander/Gecko）而非仅端口跳跃。
- 端口并集很大时会在加载配置时展开为端口列表（最多 65536 个），内存占用很小；跳跃间隔与端口选择不保证与官方客户端逐包一致。
