# ACME 自动证书

Hysteria-R 服务端可选启用 ACME（RFC 8555），自动向证书颁发机构申请并续期 QUIC 使用的 TLS 证书。支持 **HTTP-01** 与 **TLS-ALPN-01** 两种挑战，使用 `rustls-acme` 完成订单与续期，证书通过动态 resolver 交给 QUIC，无需重启服务。

ACME 是服务端特性，客户端不需要任何配置；客户端仍按常规方式用 `tls.ca`、系统根证书、`pinSHA256` 或 `tls.insecure` 验证服务端证书。示例：[examples/acme.yaml](../examples/acme.yaml)。

## 前置条件

- 一个或多个可被 ACME CA 验证的域名（或 IP 字面量；Let's Encrypt 对 IP 证书有额外要求，Pebble 可直接测试）。
- CA 能访问挑战端口：
  - `type: http`（HTTP-01，默认）：默认 TCP 80，可用 `http.altPort` 修改；CA 必须能访问该端口。
  - `type: tls`（TLS-ALPN-01）：默认 TCP 443，可用 `tls.altPort` 修改；CA 必须能访问该端口。TLS-ALPN 的 TCP 443 与 Hysteria 的 QUIC UDP 443 可以共存。
- 服务端 `listen`（默认 UDP `:443`）保持可达；ACME 挑战监听是独立的 TCP listener，与 QUIC 监听互不影响。
- 缓存目录（默认 `acme`）可写；建议持久化以复用账号和证书。
- 启用 `acme` 时**不能**同时配置 `tls.cert`/`tls.key`；未启用 `acme` 时二者必填。不支持「ACME 优先、静态证书兜底」的混用。
- 不需要（也不支持）DNS-01、通配符证书或 ZeroSSL/EAB。

## 配置

```yaml
listen: :443
acme:
  domains:
    - example.com
    - www.example.com
  email: admin@example.com
  ca: letsencrypt        # letsencrypt（默认）/ staging / 自定义 ACME directory URL
  dir: acme              # 账号与证书缓存目录，默认 acme
  type: http             # http（HTTP-01，默认）或 tls（TLS-ALPN-01）
  listenHost: ""         # 挑战监听地址；默认所有接口
  http:
    altPort: 80          # HTTP-01 端口，默认 80
  # tls:
  #   altPort: 443       # TLS-ALPN-01 端口，默认 443
  # caFile: /path/to/pebble.minica.pem   # 私有 ACME directory 的信任根
  # insecure: false                      # 仅测试用：跳过 ACME directory 证书校验
auth:
  type: password
  password: "replace-with-a-strong-password"
acl:
  inline:
    - direct(all)
```

字段说明：

| 字段 | 默认 | 说明与约束 |
| --- | --- | --- |
| `acme.domains` | 无（必填） | 非空、去重；用于证书 SAN 与挑战标识。支持 DNS 名与 IP 字面量；含 `*` 的通配符会明确报错（需 DNS-01，不支持）；长度 ≤253，标签仅字母数字和连字符，不能以连字符开头/结尾 |
| `acme.email` | 空 | 可选；非空时校验基本格式并作为 `mailto:` contact 提交给 CA |
| `acme.ca` | `letsencrypt` | `letsencrypt`/`le`（Let's Encrypt 生产）、`staging`（LE staging）、自定义 `http(s)://...` ACME directory（推荐 https；本次仅实测 HTTPS/Pebble）；`zerossl`/`zero` 明确报不支持（未实现 EAB）；其他值报错 |
| `acme.dir` | `acme` | 账号与证书缓存目录（`DirCache`）；路径非空，若已存在必须是目录；重启后可复用缓存 |
| `acme.type` | `http` | `http`（HTTP-01）或 `tls`（TLS-ALPN-01）；`dns` 明确报不支持 |
| `acme.listenHost` | 空 | 挑战 TCP listener 绑定地址。空 = 所有接口（优先 `[::]` 双栈，失败回退 `0.0.0.0`）；可填 IP 或主机名（如 `127.0.0.1`）；与 QUIC `listen` 无关 |
| `acme.http.altPort` | `80` | HTTP-01 监听端口；不能为 0；`type: http` 时生效 |
| `acme.tls.altPort` | `443` | TLS-ALPN-01 监听端口；不能为 0；`type: tls` 时生效 |
| `acme.insecure` | `false` | 跳过 ACME directory 的证书校验（仅用于私有测试 CA/Pebble；仍做 TLS 签名校验） |
| `acme.caFile` | 无 | 额外信任的 PEM 根证书，用于校验 ACME directory（如 Pebble 的 `pebble.minica.pem`）；**指定后替代系统根证书**（不是追加） |

`check --server` 只做纯配置校验（包括读取并解析 `caFile`、检查 `dir` 是否为目录、在 ACME 模式下校验 QUIC transport 参数与 `tls.clientCA`），**不联网、不绑定端口、不启动续期**；实际证书申请发生在 `server` 启动后。

## 行为

- 启动 `server` 时，先绑定挑战 TCP listener，再启动 ACME 状态循环，随后用动态 resolver 创建 QUIC endpoint；因此不会出现订单已发起但挑战端口尚未就绪的竞态。
- **首次签发是异步的**：`Server::bind` 不等待首张证书，`server ready` 会在证书就绪前打印。无缓存首次启动时，客户端在证书签发完成前（Pebble 实测约 2–4s）握手会失败，需要稍后重试或观察 `acme: obtained certificate` 日志；有缓存时启动即加载缓存证书。这一点与上游 Hysteria 启动时阻塞等待证书的行为不同。
- 证书续期由 `rustls-acme` 自动处理（默认 ECDSA P-384；有效期不足 10 天时按剩余期一半续期，否则按 1/3 续期），续期后新证书直接用于后续握手，无需重启。
- 事件输出到 stderr，例如：

```text
acme: HTTP-01 challenge listener on [::]:80
acme: ACME directory https://acme-v02.api.letsencrypt.org/directory
server ready 127.0.0.1:8443
acme: stored account cache
acme: obtained certificate for example.com, www.example.com (ecdsa-p384)
acme: stored certificate cache for example.com, www.example.com (ecdsa-p384)
```

其它事件：

- 缓存命中：`acme: loaded cached certificate for example.com, www.example.com (ecdsa-p384)`；第二次启动不新增 ACME 订单，即使 CA 暂时不可达，已缓存证书仍可正常服务。
- TLS-ALPN 监听：`acme: TLS-ALPN-01 challenge listener on [::]:443`。
- 失败：`acme: certificate error for example.com: cert ecdsa-p384: ...`（后台按 `rustls-acme` 退避重试，服务保持运行）。
- listener accept 连续失败：`acme: HTTP-01 accept failed: ...`，5 次后 `acme: HTTP-01 listener stopped after repeated accept failures`（TLS-ALPN 同理）。
- 启动绑定失败：`Server::bind` 直接返回错误，例如 `acme: failed to bind HTTP-01 listener on 0.0.0.0:80: ...`。

- 失败行为汇总：
  - 启动阶段：配置非法、`caFile` 无法读取、`dir` 非目录、挑战 listener 绑定失败等会让 `Server::bind` 直接返回错误，服务不会启动。
  - 运行阶段：ACME 订单/网络/验证失败在后台记录 stderr 并按 `rustls-acme` 退避重试，服务端继续运行；挑战 listener 连续 accept 失败 5 次后停止并记录错误。首次签发失败不会回退到静态证书。
- 单张证书覆盖 `acme.domains` 中的全部域名（实测 `example.test` + `www.example.test` 双 SAN，客户端可用任一 SAN 验证）；rustls-acme 默认单证书模式，不按 SNI 分别申请多张证书。
- TLS-ALPN-01 的 TCP listener 只处理 ACME challenge，非 challenge 连接会被直接关闭。
- 与 Salamander/Gecko、端口跳跃、ACL、管理 API 等无直接冲突：ACME 只替换服务端 TLS 证书来源，QUIC 与 Hysteria 协议行为不变。mTLS（`tls.clientCA`）与 ACME 可共存，但未做端到端测试。**Rust 服务端不支持 ECH 终止**，因此 ACME 与 ECH 终止无法在 Rust 服务端组合；客户端 ECH 是针对官方 ECH 服务端验证的（见 [ECH](ech.md)）。
- 证书/账号缓存位于 `acme.dir`（默认 `acme`）；迁移或重建主机时保留该目录可减少重复申请并复用账号。

## 测试与本地验证

`cargo test --release --locked --test acme -- --nocapture` 包含：

- 8 个常规配置/CLI 测试（不联网）：`acme.domains`、`email`、`ca`、`type`、端口、`listenHost`、`caFile`、`insecure` 等，以及 YAML 解析、`check --server` 行为、`tls.cert`/`tls.key` 互斥、端口占用与不可达 CA 启动行为。
- 3 个 Pebble 端到端测试（自动发现 `PEBBLE_BIN`、`/tmp/gobin/pebble` 或 `go env GOPATH` 下的 Pebble test 目录；不存在时打印跳过并返回成功）：HTTP-01（always-valid 模式签发 + QUIC 连接/转发/测速，`example.test` + `www.example.test` 双 SAN）、HTTP-01（真实校验 + 缓存复用，第二次启动不新增订单）、TLS-ALPN-01（真实校验 + 签发并连接）。

Pebble 测试在进程内通过静态异步互斥锁串行执行（非 Pebble 测试仍并行），并带启动失败重试；每个测试使用独立临时目录、Pebble 配置、日志与缓存目录，并在结束时清理子进程。**默认并行运行 `cargo test` 即可稳定通过，不需要 `--test-threads=1`**。真实校验测试使用 IP 标识符 `127.0.0.1`（Pebble VA 直接拨号，不依赖 DNS）；`localhost` 的真实 HTTP-01 与 TLS-ALPN-01 也另行手工验证通过。Pebble 要求 ACME 请求带 `User-Agent`，测试已处理。

Pebble 测试为本地可选验证，不依赖公网；常规 CI 不要求安装 Pebble。

```sh
# 无 Pebble 时：8 个配置/CLI 测试执行，3 个 Pebble 用例自动跳过
cargo test --release --locked --test acme -- --nocapture

# 有 Pebble 时：11 个用例全部执行（也可用 PEBBLE_BIN 显式指定）
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme -- --nocapture
```

本机实测：`cargo test --release --locked --test acme -- --nocapture` → **11 passed; 0 failed**（约 10.4s，默认并行；连续 3 次均通过）。本次 v0.3.0 的完整验证记录见[兼容性记录](compatibility.md)。

## 限制

- **仅 HTTP-01 / TLS-ALPN-01**：不支持 DNS-01、通配符证书、ZeroSSL（EAB）；也不支持手动指定 HTTP-01 的路径前缀（固定为 `/.well-known/acme-challenge/`）。
- **公网可达性**：Let's Encrypt 生产环境要求域名解析到本机且 80/443（或 altPort）从公网可达；内网环境请使用自定义 ACME directory 或预置证书。
- **无静态证书兜底**：`acme` 与 `tls.cert`/`tls.key` 互斥；ACME 首次签发失败时服务端不会回退到其它证书。首次签发在后台异步进行，`server ready` 不代表证书已就绪，无缓存首次启动需等待或重试客户端连接。
- **单证书**：所有 `domains` 共用一张证书，不支持按 SNI 选择不同证书；也不支持 `acme.domains` 之外域名的证书。
- **缓存目录**：需可写并建议持久化；多实例共享同一目录未做协调，不建议多个进程共用同一 `acme.dir`。
- **未做 E2E 的组合**：mTLS（`tls.clientCA`）与 ACME 可共存但未做端到端测试；与 Salamander/Gecko、端口跳跃、ACL、管理 API 等无直接冲突（ACME 仅替换证书来源）。Rust 服务端不支持 ECH，因此 ACME 与 ECH 终止无法组合。
- **不自动开放防火墙**：需自行放行 challenge 端口与 QUIC 端口；`listenHost` 只影响挑战 listener 的绑定地址。
- **未实现**：证书热更新（非 ACME 的静态证书）、SNI Guard、ACME 账户密钥导入/导出、EAB、DNS 提供商集成。
