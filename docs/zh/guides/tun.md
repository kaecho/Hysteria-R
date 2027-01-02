# TUN 模式

TUN 模式在客户端创建一块虚拟网卡，把系统流量（TCP、UDP、ICMP echo）从虚拟网卡接入 Hysteria-R 的 QUIC 隧道，实现全局或按网段代理。配置字段与语义对齐上游 Hysteria v2.14.2（`tun` 段），用户态 TCP/UDP 协议栈基于 `netstack-smoltcp`。

示例：[examples/tun.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/tun.yaml)。

## 平台支持

| 平台 | 状态 | 说明 |
| --- | --- | --- |
| Linux | **完整支持，已端到端验证** | 用 `ip`（iproute2）配置地址、MTU 与策略路由；需要 `/dev/net/tun`、root 或 `CAP_NET_ADMIN` |
| macOS | 实验性（代码已实现，未在 CI/本仓库验证） | 设备创建、`ifconfig` 地址与 `route` 路由已实现；`tun.name` 必须形如 `utunN`；需 root |
| Windows | 仅编译/实验性 | 通过 `tun` crate 创建 wintun 并配置 IPv4 地址/掩码/MTU；**不支持 IPv6 与自动路由**，`tun.route` 会明确报错，需手工配置路由；需管理员权限 |
| 其他平台 | 不支持 | 启动/`check` 报 `TUN is not supported on this platform` |

TUN 是**客户端**特性；服务端无需也不支持 `tun` 配置。

## 配置

```yaml
tun:
  name: hytun0                 # 必填，Linux 下不超过 15 字符
  mtu: 1500                    # 可选，默认 1500（68–65535；0 表示默认）
  timeout: 5m                  # 可选，TCP 流 / UDP 会话空闲超时，默认 5m（0 表示默认）
  address:
    ipv4: 100.100.100.101/30   # 可选，默认 100.100.100.101/30
    ipv6: "2001::ffff:ffff:ffff:fff1/126"  # 可选，默认该值；前缀必须至少容纳 2 个地址
  route:                       # 可选；省略 = 不自动配置路由，由用户手工配置
    ipv4: []                   # 空列表 = 该地址族的完整默认路由（0.0.0.0/0）
    ipv6: []                   # 空列表 = 完整默认路由（::/0）
    ipv4Exclude:               # 从路由范围中扣除的前缀
      - 127.0.0.0/8
      - 224.0.0.0/4
    ipv6Exclude:
      - "::1/128"
      - "fe80::/10"
      - "ff00::/8"
```

字段说明：

| 字段 | 默认 | 约束与语义 |
| --- | --- | --- |
| `tun.name` | 无（必填） | Linux：≤15 字符，仅可打印字符，不能含 `/`、`:`；macOS：`utunN`；Windows：≤128 字符 |
| `tun.mtu` | `1500` | 68–65535；`0` 使用默认值 |
| `tun.timeout` | `5m` | TCP 流与 UDP 会话的空闲超时；`0` 使用默认值；接受 humantime 时长（如 `30s`、`5m`） |
| `tun.address.ipv4` | `100.100.100.101/30` | CIDR；前缀长度必须 `< 32`；空字符串使用默认值 |
| `tun.address.ipv6` | `2001::ffff:ffff:ffff:fff1/126` | CIDR；前缀长度必须 `< 128`；空字符串使用默认值 |
| `tun.route.ipv4` / `ipv6` | 无（不启用自动路由） | 路由前缀列表；空列表表示该地址族的完整默认路由；条目可为 CIDR 或裸 IP（按 /32 或 /128） |
| `tun.route.ipv4Exclude` / `ipv6Exclude` | 空 | 从路由范围中扣除的前缀；适合排除服务端地址、回环、组播与保留网段 |

`tun.route` 存在即启用自动路由；`tun.route` 完全省略时不安装任何策略规则或路由（但会清理上一次自动路由遗留的、属于本模块的规则）。`check` 只做纯配置校验，不创建网卡、不修改路由。

## 路由与策略路由（Linux）

Linux 实现使用独立的策略路由表，**不修改宿主的主路由表或默认路由**：

- 表 `2022`（与 sing-tun 默认一致）保存指向 TUN 网卡的路由；
- 规则优先级 `9000`：`iif <tun> lookup main`，保证从 TUN 进入的包不会被再次路由回 TUN；
- 规则优先级 `9001`：`lookup 2022`，本机发出的流量优先查 TUN 表；未命中或被 `Exclude` 扣除的前缀继续走主表；
- 启动时若发现优先级 `9000–9010` 或 `lookup 2022` 已被其他规则占用，会在修改任何内容前报错；若冲突规则正是本模块上次异常退出遗留的，会自动清理；
- 停止/`Ctrl-C`/`SIGTERM`/future 被丢弃时，按逆序删除本模块添加的路由与规则。

注意：

- 使用完整默认路由（`ipv4: []`、`ipv6: []`）时，必须把 Hysteria 服务端地址（或整个上游网段）放进 `Exclude`，或让客户端 QUIC socket 绑定到物理网卡，否则服务端流量会被再次捕获形成环路。这与上游 Hysteria 的要求一致。
- 若在已有 VPN/代理的环境中运行，请检查 `ip rule` 与 `ip route show table 2022` 的优先级关系。
- 需要 iproute2 的 `ip` 命令；缺少时启动报错并提示安装。

## 转发行为

- **TCP**：用户态协议栈接受 TUN 上的 TCP 连接，按目标地址通过 `Client::tcp` 建立 Hysteria 流；支持半关闭与大数据传输。每个 TUN 实例最多 256 个并发 TCP 流。
- **UDP**：按 TUN 源地址复用 `Client::udp` 关联，每个源地址对应一个 UDP 会话；回包按会话写回 TUN。最多 128 个并发 UDP 会话（与客户端 UDP 关联上限一致）。
- **ICMP**：本地回复 ICMPv4/ICMPv6 echo request（ping 通 TUN 虚拟地址/目标地址），不做 ICMP 转发或其它 ICMP 类型处理。
- **UDP 大小**：Hysteria 数据报上限为 4096 字节（含目标地址与协议头），超过上限的 UDP 数据报被丢弃；需要传大 UDP 包时把 TUN MTU 调到约 4000 以下。
- **分片**：用户态协议栈不重组 IP 分片；请保持 UDP 数据报不超过 TUN MTU（MTU 1500 时 IPv4 约 1472 字节、IPv6 约 1452 字节），避免内核分片。
- **调试**：`--log-level debug`（或未显式指定级别时设置 `HYSTERIA_TUN_DEBUG=1` 提升默认级别）会输出每个 TCP/UDP 请求与正常关闭事件（`TUN TCP request`、`TUN TCP closed`、`TUN UDP request`、`TUN UDP closed`，字段 `addr`/`reqAddr`）；错误以 warn 输出（`TUN TCP error`、`TUN UDP error`，含 `error` 字段）。库调用方可通过 `TunServer::with_logger` 注入自定义 `TunEventLogger`。

启动成功后会打印（官方 zap 兼容日志格式）：

```text
2027-01-01T04:35:10+01:00	INFO	TUN listening	{"interface": "hytun0"}
```

`tun` 单独配置即视为有效监听器，`client` 可以只启用 TUN 而不配置 SOCKS5/HTTP/转发/透明代理。

## 启动与验证

```sh
# 生成证书并校验配置（不创建网卡/路由）
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check -c examples/tun.yaml

# 需要 root（或 CAP_NET_ADMIN + 可读写 /dev/net/tun）
sudo ./target/release/hysteria-r client -c examples/tun.yaml

# 另一个终端
curl http://example.com/          # 走 TUN
ping 1.1.1.1                     # 由 TUN 本地回复 echo
```

`examples/tun.yaml` 默认只把 `198.51.100.0/24` 与 `2001:db8::/64` 路由进 TUN，并排除服务端 `127.0.0.1` 与回环、私有与组播地址，适合回环实验；部署时按需改成 `[]` 并加入服务端排除项。该示例假定服务端运行在 `127.0.0.1:8443`，且 `198.51.100.10` 等目标由服务端可达。

## 测试

`tests/tun.rs` 在 Linux 上用 `unshare -Urn` 创建嵌套网络命名空间与 veth 对，使 TUN 自动路由不会捕获测试服务端自身流量；缺少非特权 user/netns、`/dev/net/tun`、veth、`ip`/`nsenter` 或 ping 能力时自动跳过：

```sh
cargo test --release --locked --test tun -- --nocapture
```

本机实测：**6 passed; 0 failed; 1 ignored**（ignored 为进入服务端 netns 的辅助函数；约 2.5s）。覆盖：

- `tun_config_validation`、`tun_config_validated_by_client_new`：默认值、MTU/超时/地址/路由校验、冲突与非法输入；
- `tun_tcp_udp_icmp_end_to_end`：MTU 1400 下 IPv4/IPv6 TCP 128 KiB（含半关闭）、UDP、ICMP echo，验证接口/规则/表 2022 路由；
- `tun_route_exclude_and_cleanup`：空路由列表=默认路由、排除项、IPv4/IPv6 路由与规则安装/清理；
- `tun_manual_route_end_to_end`：不配置 `tun.route` 时仅创建/拉起网卡，并清理上次遗留规则；
- `tun_client_run_end_to_end`：仅 TUN 配置时 `Client::run` 正常启动、转发并在退出时清理路由。
- 官方互通：`interop_v04::tun_official_server`（需 `HYSTERIA_OFFICIAL`、`/dev/net/tun`、netns/veth/策略路由；见[兼容性记录](../reference/compatibility.md)）。

## 限制

- 仅客户端；服务端不支持 TUN。
- Linux 之外未做端到端验证：macOS 为实验性实现；Windows 仅 IPv4/手工路由；其他平台不支持。
- 不重组 IP 分片；UDP 超过 4096 字节丢弃；仅处理 TCP/UDP 与 ICMP echo；最多 256 TCP 流 / 128 UDP 会话。
- 自动路由只管理表 2022 与优先级 9000–9010；与现有策略路由冲突时会报错而不是覆盖。
- 需要系统权限与 iproute2；容器中需额外授予 `/dev/net/tun` 与 `CAP_NET_ADMIN`。
- 与 Mimic、Realms、端口跳跃、透明代理等客户端特性的组合未纳入自动化测试；生产使用前请自行验证。
- 与官方 v2.14.2 服务端的互通由 `tests/interop_v04.rs::tun_official_server` 覆盖（嵌套 netns：官方服务端 + Rust TUN 客户端 TCP/UDP + SIGTERM 后路由清理）。
