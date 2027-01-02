# Mimic（eBPF 流量伪装）

[Mimic](https://github.com/hack3ric/mimic) 是一个外部 eBPF 程序，把 Hysteria 的 UDP 流在内核中改写为看起来像 TCP 的连接（TCP 握手/状态机伪装）。Hysteria-R 集成 Mimic 的方式与上游 Hysteria v2.14.2 一致：根据已知的服务端/客户端地址生成过滤器，启动 `mimic` 子进程、等待其挂载完成，并在 Hysteria-R 退出时停止它。

> **Mimic 二进制与内核支持由运维负责**：Hysteria-R 不包含、不下载也不编译 Mimic。使用前请按 Mimic 项目文档安装 `mimic` 可执行文件（并确保所需 eBPF/内核模块/权限可用）。本仓库的自动化测试只使用假 `mimic` 脚本验证进程管理与过滤器生成，**未对真实 Mimic 做端到端验证**。

示例：[examples/mimic.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/mimic.yaml)（需先安装 Mimic；`check` 客户端配置时会尝试启动 Mimic）。

## 配置

客户端与服务端使用相同的 `mimic` 段：

```yaml
mimic:
  enabled: true
  interface: eth0          # 可选；省略时按路由自动选择（服务端通配监听取默认路由网卡）
  xdpMode: native          # 可选：native 或 skb；省略使用 Mimic 默认
  path: /usr/local/bin/mimic  # 可选；省略时在 PATH 中查找 `mimic`
  extraArgs:               # 可选；追加到 `mimic run` 命令末尾
    - --keepalive
    - "10"
```

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `mimic.enabled` | `false` | 是否启用；非 Linux 平台启用会报错 |
| `mimic.interface` | 空（自动） | 网卡名；显式指定时启动前用 `if_nametoindex` 校验存在；空时按到对端（客户端）或默认路由（服务端）的网卡自动推断，失败会提示显式设置 |
| `mimic.xdpMode` | 空（Mimic 默认） | `native` 或 `skb`；其他值在 `check`/启动时报错 |
| `mimic.path` | 空 | `mimic` 可执行文件路径；非空时必须是存在的文件；为空时从 `PATH` 查找，找不到报 `mimic not found in PATH; install it from https://github.com/hack3ric/mimic or set mimic.path` |
| `mimic.extraArgs` | 空 | 原样追加到 `mimic run` 的参数（不转义、不做 shell 解析） |

## 过滤器与启动流程

Hysteria-R 根据当前角色与地址生成 Mimic 白名单过滤器（`-f`）：

| 角色 | 过滤器 |
| --- | --- |
| 客户端 | 每个解析到的服务端地址：`remote=<peer-ip>:<peer-port>`（去重） |
| 服务端（具体监听地址） | `local=<listen-ip>:<port>,handshake=0:3` |
| 服务端（通配 `:port` / `[::]:port`） | `local=0.0.0.0:<port>,handshake=0:3`，并额外生成 `local=[::]:<port>,handshake=0:3` |

实际执行的命令形如：

```text
mimic run <interface> -f <filter> [-f <filter>...] [--xdp-mode native|skb] [extraArgs...]
```

启动与生命周期：

1. 解析客户端/服务端地址（客户端 `server` 为 `hysteria2://`/`hy2://` 分享链接时先展开 URI，v0.4.2 起与上游 #1768 一致），再解析 `mimic.path`/`PATH` 与网卡；若 `HYSTERIA_MIMIC_RUNTIME_DIR`（默认 `/run/mimic`）下已有存活实例的锁文件且其过滤器覆盖本次所需过滤器，则直接复用该实例（不重复启动）；若已有实例但不覆盖所需过滤器则报错。
2. 启动子进程，stderr 逐行以 `mimic: ...` 记录；最多等待 10 秒，直到运行时目录出现该 PID 的锁文件（`*_<ifindex>.lock`）。
3. 启动失败（二进制缺失、立即退出、超时、过滤器不覆盖）会清理并返回错误；运行中意外退出会记录 `mimic: exited unexpectedly: ...`。
4. 停止时先发送 `SIGINT` 让 Mimic 卸载 BPF 程序，等待最多 5 秒后强制终止；`Instance` 被丢弃时也会尝试终止子进程。服务端/客户端退出流程会显式关闭 Mimic。

测试可用 `HYSTERIA_MIMIC_RUNTIME_DIR` 指向临时目录，避免触碰 `/run/mimic`。

## 与其它功能的关系

- **端口跳跃**：Mimic 需要稳定匹配远端/本地端口；客户端多端口（`server: host:20000-50000` 或逗号并集）与 Mimic 互斥，配置会报错。
- **Realms**：打洞后的对端地址在运行时才确定，Mimic 与 Realms 互斥（客户端与服务端均校验）。
- **服务端端口范围**：`listen: :20000-50000` 与 Mimic 互斥（`mimic cannot be used with a server port range`）。
- **ChromeParrot / ECH / Gecko**：相互独立；Mimic 只在内核层伪装 TCP 外观，不改变 QUIC/TLS 握手内容。组合未纳入自动化测试。
- **TUN / 透明代理**：可同时配置（Mimic 作用于客户端/服务端的 UDP socket），但未验证组合。

## 验证

```sh
# 先安装 mimic 并确保可执行；客户端 check 会实际尝试启动 mimic
./target/release/hysteria-r check -c examples/mimic.yaml
./target/release/hysteria-r client -c examples/mimic.yaml

# 单元/进程管理测试（使用假 mimic 脚本，不需要真实 Mimic）
cargo test --release --locked --test mimic -- --nocapture
```

本机实测 `tests/mimic.rs` **3 passed**（约 0.4s）：`starts_waits_for_lock_and_stops` 用假 `mimic` 验证过滤器推导、锁文件等待、stderr 转发、`SIGINT` 停止与锁清理；`rejects_missing_binary` 验证缺失二进制报错；`client_starts_mimic_with_share_uri_server` 验证 `server` 为 `hysteria2://`/`hy2://` 分享链接时客户端可启动并生成 `remote=127.0.0.1:58000` 过滤器（v0.4.2）。未安装真实 Mimic，因此没有真实 eBPF 挂载/流量伪装测试。

## 限制

- 仅 Linux；非 Linux 平台 `mimic.enabled: true` 在 `check`/启动时报错。
- 依赖外部 `mimic` 二进制、内核 eBPF 能力与足够权限（通常 root 或 `CAP_BPF`/`CAP_NET_ADMIN`/`CAP_SYS_ADMIN`，具体以 Mimic 文档为准）；Hysteria-R 不校验内核模块或 Mimic 版本。
- 不能与端口跳跃、Realms、服务端端口范围同时使用。
- 未做真实 Mimic 端到端测试；Mimic 自身的兼容性、内核版本与网络环境问题需按 Mimic 项目排查。
- 服务端通配监听会生成 IPv4+IPv6 两个过滤器；客户端只按启动时解析到的服务端地址生成过滤器，服务端地址变化（DNS 轮换/重连到新地址）不会自动更新过滤器。
- Mimic 伪装的是 UDP 流的 TCP 外观，不提供 TLS 层伪装；若 DPI 能识别 QUIC 内容或流量时序，仍需配合混淆/ECH/ChromeParrot 等。
