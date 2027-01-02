# ACME 自动证书

Hysteria-R 服务端可选启用 ACME（RFC 8555），自动申请并续期 QUIC 使用的 TLS 证书，无需预置 `tls.cert`/`tls.key`。支持 **HTTP-01**、**TLS-ALPN-01** 与 **DNS-01**（含通配符），支持 Let's Encrypt、ZeroSSL（自动或显式 EAB）及任意自定义 ACME directory；证书通过动态 resolver 交给 QUIC，续期无需重启。

ACME 是服务端特性，客户端不需要任何配置；客户端仍按常规方式用 `tls.ca`、系统根证书、`pinSHA256` 或 `tls.insecure` 验证服务端证书。示例：[examples/acme.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme.yaml)（HTTP-01）、[examples/acme-dns01.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme-dns01.yaml)（DNS-01 通配符）。

## 前置条件

- 一个或多个可被 ACME CA 验证的域名（DNS 名；IP 字面量可用于 HTTP-01/TLS-ALPN-01，DNS-01 不支持 IP）。通配符 `*.example.com` 仅支持 `type: dns`。
- 挑战可达性：
  - `type: http`（或省略 `type` 的 legacy 模式）：默认 TCP 80（`http.altPort` 可改）；CA 必须能访问该端口。
  - `type: tls`：默认 TCP 443（`tls.altPort` 可改）；CA 必须能访问该端口。TLS-ALPN 的 TCP 443 与 Hysteria 的 QUIC UDP 443 可共存。
  - `type: dns`：无需入站端口；需要可用的 DNS 提供商 API/脚本与 DNS 传播。
- 服务端 `listen`（默认 UDP `:443`）保持可达；挑战监听是独立 TCP listener（或 DNS API），与 QUIC 监听互不影响。
- 缓存目录（默认 `acme`，或 `HYSTERIA_ACME_DIR` 环境变量）可写；建议持久化以复用账号与证书。
- 启用 `acme` 时**不能**同时配置 `tls.cert`/`tls.key`；未启用 `acme` 时二者必填。不支持“ACME 优先、静态证书兜底”。`type` 省略时为 legacy 模式（HTTP-01+TLS-ALPN-01 同时启用）；只想用 HTTP-01 请显式写 `type: http`。
- 单张证书覆盖 `acme.domains` 中全部域名；不支持按 SNI 申请多张证书。

## 配置

### HTTP-01 / TLS-ALPN-01

```yaml
listen: :443
acme:
  domains:
    - example.com
    - www.example.com
  email: admin@example.com
  ca: letsencrypt        # letsencrypt（默认）/ staging / zerossl / 自定义 directory URL
  dir: acme              # 账号与证书缓存目录；未设置时可用 HYSTERIA_ACME_DIR，默认 acme
  type: http             # http（HTTP-01）/ tls（TLS-ALPN-01）/ dns（DNS-01）；省略时为 legacy 模式（HTTP+TLS 同时启用）
  listenHost: ""         # 挑战监听地址；默认所有接口
  http:
    altPort: 80          # HTTP-01 端口，默认 80
  # tls:
  #   altPort: 443       # TLS-ALPN-01 端口，默认 443
  # caFile: /path/to/pebble.minica.pem   # 私有 ACME directory 的信任根（替代系统根）
  # insecure: false                      # 仅测试用：跳过 ACME directory 证书校验
auth:
  type: password
  password: "replace-with-a-strong-password"
acl:
  inline:
    - direct(all)
```

### DNS-01（含通配符）

```yaml
listen: :443
acme:
  domains:
    - example.com
    - "*.example.com"
  email: admin@example.com
  ca: letsencrypt
  dir: acme
  type: dns
  dns:
    name: cloudflare
    config:
      cloudflare_api_token: "replace-with-api-token"
      propagation_timeout: 120s   # 默认 120s；0/off 关闭传播检查
      propagation_interval: 2s    # 默认 2s
      # propagation_delay: 0s     # 默认 0
      # resolvers: 1.1.1.1:53,8.8.8.8:53   # 默认读取 /etc/resolv.conf
auth:
  type: password
  password: "replace-with-a-strong-password"
```

字段说明：

| 字段 | 默认 | 说明与约束 |
| --- | --- | --- |
| `acme.domains` | 无（必填） | 非空、去重；DNS 名（≤253，标签仅字母数字/连字符，不能以连字符开头/结尾，不区分大小写后去重）或 IP 字面量（仅 HTTP-01/TLS-ALPN-01）；`*.` 通配符仅 `type: dns`；不支持其它位置 `*`；DNS-01 不接受 IP |
| `acme.email` | 空 | 可选；非空时校验 `local@domain`（可带 `mailto:` 前缀）并作为 `mailto:` contact；ZeroSSL 自动获取 EAB 时必填 |
| `acme.ca` | `letsencrypt` | `letsencrypt`/`le`（LE 生产）、`staging`（LE staging）、`zerossl`/`zero`（ZeroSSL）、或显式 `http(s)://...` ACME directory URL；其他值报错 |
| `acme.dir` | `acme` | 账号与证书缓存目录；未设置时读取 `HYSTERIA_ACME_DIR`（非空）；路径非空；已存在时必须是目录；重启复用缓存 |
| `acme.type` | 空（legacy 模式） | 显式 `http`（HTTP-01）、`tls`（TLS-ALPN-01）、`dns`（DNS-01）；省略/空值进入 legacy 兼容模式（默认同时启用 HTTP-01 与 TLS-ALPN-01，可用 `disableHTTP`/`disableTLSALPN` 关闭其一，端口用 `altHTTPPort`/`altTLSALPNPort`）；未知值报错 |
| `acme.listenHost` | 空 | 挑战 TCP listener 绑定地址（HTTP-01/TLS-ALPN-01）。空 = 所有接口（优先 `[::]` 双栈，失败回退 `0.0.0.0`）；可填 IP 或主机名；与 QUIC `listen` 无关 |
| `acme.http.altPort` | `80` | HTTP-01 端口（非 0）；`type: http` 时生效 |
| `acme.tls.altPort` | `443` | TLS-ALPN-01 端口（非 0）；`type: tls` 时生效 |
| `acme.insecure` | `false` | 跳过 ACME directory 的 TLS 证书校验（仅私有测试 CA/Pebble） |
| `acme.caFile` | 无 | 额外/替代信任根（PEM），用于校验 ACME directory（如 Pebble 的 `pebble.minica.pem`）；**指定后替代系统根证书**（不是追加） |
| `acme.dns.name` | 无（`type: dns` 必填） | DNS 提供商名称，见下表 |
| `acme.dns.config` | 无（必填） | 提供商凭据与通用调优键；未知键报错 |
| `acme.eab.kid` / `acme.eab.hmacKey` | 无 | 显式 External Account Binding；`hmacKey` 为 base64 或 base64url；`kid` 非空 |
| `acme.disableHTTP` / `disableTLSALPN` | `false` | **仅当 `type` 为空**的 legacy 兼容模式生效：默认同时启用 HTTP-01 与 TLS-ALPN-01；可分别禁用 |
| `acme.altHTTPPort` / `altTLSALPNPort` | `80`/`443` | 仅 legacy 模式（`type` 为空）生效；两者同时启用时端口必须不同 |

**Legacy 模式**：`type` 为空时按上游旧配置处理——HTTP-01 与 TLS-ALPN-01 同时启用（除非 `disableHTTP`/`disableTLSALPN`），端口取 `altHTTPPort`/`altTLSALPNPort`。新配置建议显式写 `type`。

### DNS 提供商

`acme.dns.name`（大小写不敏感）与 `acme.dns.config` 键与上游 Hysteria 对齐：

| 提供商 | 必需键 | 可选键 |
| --- | --- | --- |
| `cloudflare` | `cloudflare_api_token` | `api_endpoint` |
| `duckdns` | `duckdns_api_token`（36 字符） | `duckdns_override_domain`、`api_endpoint` |
| `gandi` | `gandi_api_token` | `api_endpoint` |
| `godaddy` | `godaddy_api_token` | `api_endpoint` |
| `namecheap` | `namecheap_api_key`、`namecheap_api_user` | `namecheap_api_endpoint`、`namecheap_client_ip` |
| `njalla` | `njalla_api_token` | `api_endpoint` |
| `porkbun` | `porkbun_api_key`、`porkbun_api_secret_key` | `api_endpoint` |
| `vultr` | `vultr_api_token` | `api_endpoint` |
| `webhook`（扩展） | `webhook_url` | `webhook_token`（Bearer） |
| `exec`（扩展） | `exec_command` | `exec_args`（按空白拆分的参数） |

- `namedotcom` 已按上游移除，配置会报 `namedotcom is no longer supported`；其他未知提供商报错并列出支持列表。
- 所有提供商都接受通用调优键：`propagation_timeout`（默认 `120s`；`0`/`off`/`none`/`disabled` 关闭传播检查；≤1h）、`propagation_delay`（默认 0；≤5m）、`propagation_interval`（默认 2s；>0）、`resolvers`（逗号分隔 `ip:port`/`[v6]:port`/`ip`；默认 `/etc/resolv.conf`，无配置时回退 `1.1.1.1`/`8.8.8.8`）。
- `api_endpoint`（及 `namecheap_api_endpoint`）覆盖提供商 API 基址，用于代理/自建 mock/测试；`webhook`/`exec` 不接受 `api_endpoint`。
- `webhook` 扩展：向 `webhook_url` POST JSON `{"action":"present"|"cleanup","fqdn":"_acme-challenge.<domain>","values":["..."]}`；配置 `webhook_token` 时带 `Authorization: Bearer <token>`；期望 2xx。
- `exec` 扩展：执行 `exec_command` 并传入 `exec_args`，环境变量提供 `HYSTERIA_DNS_ACTION`（present/cleanup）、`HYSTERIA_DNS_FQDN`、`HYSTERIA_DNS_VALUES`（换行分隔）、`HYSTERIA_DNS_TTL=300`；60 秒超时；退出码 0 视为成功。
- 记录名为 `_acme-challenge.<域名>`（通配符 `*.example.com` 的授权标识符为 `example.com`，与 apex 共用记录名，多个 TXT 值同时存在）；`present` 添加本进程所需值并保留已有记录，`cleanup` 只移除本进程添加的值。Gandi/GoDaddy/Namecheap 等覆盖式 API 会先读取并保留现有记录；DuckDNS 的 cleanup 会清空该域名的 TXT 记录，因此只在本进程成功 present 后登记清理。
- 传播检查使用 `resolvers`（或系统 DNS）查询 TXT 记录，直到所有值可见；超时报错并清理已添加记录。

## 行为

- **同步首次签发**：`AcmeRuntime::prepare` 先绑定挑战监听（HTTP-01/TLS-ALPN-01），再准备缓存与首张证书。若 `acme.dir` 中已有有效缓存证书（未过期），立即加载；否则在 `Server::bind` 返回前完成首次签发（受 `HYSTERIA_ACME_ISSUE_TIMEOUT` 限制，默认 120 秒，1s–1h）。因此 `server up and running` 打印时证书已可用；首次签发失败会作为启动错误返回（不会启动一个没有证书的服务）。
- **续期**：后台任务在证书生命周期剩余 1/3（有效期 <10 天时剩余 1/2）时发起续期；续期失败按剩余时间的一半重试（30–600 秒，最少 30 秒）；续期后新证书直接用于后续握手，无需重启。续期失败日志：`acme: certificate renewal failed`，字段 `domains`、`error`。
- **缓存与多进程锁**：
  - 证书缓存文件 `cached_cert_<hash>`（私钥在前、证书链在后，与旧 `rustls-acme` `DirCache` 布局兼容）；账号缓存 `cached_account_<hash>`，可导入旧 `cached_account_*` 缓存。
  - 缓存写入先写临时文件再原子重命名；账号创建、首次签发与续期通过 `acme.dir/.lock` 上的协作式独占文件锁（`flock`）串行化；多个进程共享同一缓存目录时只有一个进程实际下单，其余等待后复用缓存证书（见测试 `pebble_dns01_concurrent_binds_share_one_order`、`pebble_dns01_concurrent_processes_share_one_order`）。
  - 锁随进程退出/崩溃自动释放；残留 `.lock` 文件无害。等待锁超过签发超时会报 `timed out waiting for cache lock ...`。
- **事件日志**（stderr，官方 zap 兼容格式；示例为 console，`--log-format json` 时输出等价 JSON）：

  ```text
  2027-01-01T04:35:10+01:00	INFO	acme: HTTP-01 challenge listener	{"addr": "[::]:80"}
  2027-01-01T04:35:10+01:00	INFO	acme: ACME directory	{"directory": "https://acme-v02.api.letsencrypt.org/directory"}
  2027-01-01T04:35:11+01:00	INFO	acme: obtained certificate	{"domains": "example.com, www.example.com", "expiresIn": "89d 23h 59m"}
  2027-01-01T04:35:11+01:00	INFO	server up and running	{"listen": "0.0.0.0:443"}
  ```

  其它事件：`acme: TLS-ALPN-01 challenge listener`（`addr`）、`acme: loaded cached certificate`、`acme: cached certificate ... has expired; re-issuing`、`acme: certificate renewal failed`（`domains`、`error`，后台重试）、`acme: HTTP-01 accept failed` / `acme: HTTP-01 listener stopped after repeated accept failures`（连续 5 次 accept 失败后停止 listener）、`acme: warning: could not update account contacts`、`acme: DNS propagation confirmed`、`acme: waiting for DNS TXT propagation`（`records`、`resolvers`）。
- **失败行为**：
  - 启动阶段：配置非法、`caFile` 不可读、`dir` 非目录、挑战端口绑定失败、首次签发失败/超时、等待缓存锁超时 → `Server::bind` 返回错误，服务不启动。
  - 运行阶段：续期失败记录日志并按退避重试，继续使用当前证书；挑战 listener 连续 accept 失败 5 次后停止并记录错误（证书仍可用直到过期）。
- **单证书**：`acme.domains` 全部写入同一证书 SAN；客户端可用任一 SAN 验证；不支持按 SNI 选择不同证书。
- **HTTP-01 细节**：挑战路径固定为 `/.well-known/acme-challenge/<token>`（token ≤256 字节）；其它路径 404；请求头上限 8 KiB、IO 超时 10 秒、最多 64 个并发连接；只处理 GET/HEAD。
- **TLS-ALPN-01 细节**：独立 TCP listener；仅处理 ACME challenge 握手（非 challenge 连接直接关闭）；握手超时 10 秒、最多 64 并发。
- **与其它功能组合**：
  - ACME 与静态 `tls.cert`/`tls.key` 互斥；与 `tls.clientCA`（mTLS）、`tls.sniGuard`、`ech`（服务端 ECH 终止）可共存；`masquerade.listenHTTPS` 复用同一 ACME resolver，续期后 HTTPS 监听同步生效。
  - 与 Salamander/Gecko、端口跳跃、ACL、管理 API 等无直接冲突（ACME 只替换证书来源）。
  - 注意：`acme.type: tls` 的默认 TCP 443 与 `masquerade.listenHTTPS: :443` 冲突，请为两者分配不同端口。
  - ACME + ECH：配置可同时启用并通过 `check`；`interop_v04::acme_ech_official_client` 使用 Pebble HTTP-01 签发 + 服务端 ECH，验证官方 ECH 客户端与 Rust ECH 客户端均可连接（Pebble 不可用时自动 SKIP）。

## 测试与本地验证

```sh
# 无 Pebble 时：10 个配置/CLI 测试执行，5 个 Pebble 用例自动跳过
cargo test --release --locked --test acme -- --nocapture

# 有 Pebble 时：15 个用例全部执行（也可用 PEBBLE_BIN 显式指定）
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme -- --nocapture

# DNS-01 / 通配符 / ZeroSSL-EAB / 并发缓存锁（6 个 Pebble 用例）
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme_dns -- --nocapture
```

本机实测（Pebble 位于 `/tmp/gobin/pebble`）：

- `tests/acme.rs` **15 passed**：10 个配置/校验/CLI 测试（不联网，覆盖 `domains`、`email`、`ca`、`type`、端口、`listenHost`、`caFile`/`insecure`、EAB/DNS/legacy YAML、`check --server` 纯校验、`tls.cert`/`tls.key` 互斥、端口占用与不可达 CA 启动错误）+ 5 个 Pebble 端到端（HTTP-01 always-valid、HTTP-01 真实校验+缓存复用、TLS-ALPN-01 真实校验、legacy 默认模式、二进制仅在证书可用后才打印 `server up and running`）。
- `tests/acme_dns.rs` **6 passed**：Pebble DNS-01 通配符 + apex（mock DNS + `webhook` 提供商，验证记录名/TXT 值/传播检查/清理）、DNS-01 缓存复用不新增订单、同进程并发 bind 共享一个订单、多进程共享缓存锁共享一个订单、ZeroSSL EAB + DNS-01 通配符（mock ZeroSSL directory/EAB 端点）、显式 EAB 自定义 CA 的 HTTP-01 与 TLS-ALPN-01。
- Pebble 测试在进程内串行（全局互斥锁/异步锁），每个测试独立临时目录、Pebble 配置、日志与缓存，结束清理子进程；无 Pebble 时打印跳过并返回成功。真实校验测试使用 IP 标识符 `127.0.0.1`（Pebble VA 直接拨号，不依赖 DNS）。
- `acme_dns` 通过 mock DNS 与 mock webhook/ZeroSSL 端点验证真实 ACME DNS-01 流程，不依赖公网；Pebble 要求 `User-Agent`，测试已处理。

环境变量（测试与高级部署）：

| 变量 | 作用 |
| --- | --- |
| `HYSTERIA_ACME_DIR` | `acme.dir` 未设置时的缓存目录 |
| `HYSTERIA_ACME_ISSUE_TIMEOUT` | 首次签发/续期尝试超时（时长或秒数；默认 120s，1s–1h） |
| `HYSTERIA_ACME_EAB_KID` / `HYSTERIA_ACME_EAB_HMAC_KEY` | 未配置 `acme.eab` 时的显式 EAB 凭据（必须成对） |
| `HYSTERIA_ACME_ZEROSSL_EAB_URL` | 覆盖 ZeroSSL EAB 凭据端点 |
| `HYSTERIA_ACME_ZEROSSL_DIRECTORY` | 覆盖 `ca: zerossl` 的 ACME directory URL（测试用） |

`check --server` 只做纯配置校验（读取并解析 `caFile`、检查 `dir` 是否为目录、校验 DNS 提供商配置、校验 QUIC transport 参数与 `tls.clientCA`/`ech`），**不联网、不绑定端口、不申请证书**；`HYSTERIA_ACME_DIR` 在未设置 `acme.dir` 时生效。

## 限制

- **单证书**：所有 `domains` 共用一张证书；不支持按 SNI 选择不同证书或为 `domains` 之外域名签发。
- **通配符仅 DNS-01**：`*.example.com` 不能与 HTTP-01/TLS-ALPN-01 使用；DNS-01 不支持 IP 标识符。
- **DNS 提供商范围**：内置 Cloudflare、DuckDNS、Gandi、GoDaddy、Namecheap、Njalla、Porkbun、Vultr 与扩展 `webhook`/`exec`；`namedotcom` 已移除；不支持手动 DNS 挑战或任意自定义提供商 API（可用 webhook/exec 适配）。
- **无静态证书兜底**：`acme` 与 `tls.cert`/`tls.key` 互斥；首次签发失败不会回退到静态证书。
- **挑战端口**：HTTP-01/TLS-ALPN-01 需要 CA 能访问对应端口；`listenHost` 只影响挑战 listener 绑定地址；`acme.type: tls` 默认 443 可能与 `masquerade.listenHTTPS` 冲突。
- **缓存目录**：需可写并建议持久化；多进程共享同一目录由 `.lock` 串行化，但所有进程必须使用相同的 `acme.dir` 与域名集合才能共享同一证书缓存键；`HYSTERIA_ACME_DIR` 只在 `acme.dir` 未设置时生效。
- **ZeroSSL**：自动 EAB 获取需要 `email` 且依赖 ZeroSSL 的 EAB API（可被 `HYSTERIA_ACME_ZEROSSL_EAB_URL` 覆盖）；无法访问时请改用显式 `acme.eab` 或其它 CA。
- **首次签发**：启动会等待首次签发（默认最多 120 秒）；无缓存且 CA 较慢时启动时间会相应变长；超时可通过 `HYSTERIA_ACME_ISSUE_TIMEOUT` 调整。
- **未做 E2E 的组合**：ACME + mTLS 端到端、ACME + masquerade HTTPS 续期后的端到端、ACME + TUN/Realms/透明代理组合；这些组合在代码上共用 resolver/配置校验，但生产使用前建议实测。ACME + ECH 已由 `interop_v04::acme_ech_official_client` 端到端覆盖。
- **不自动开放防火墙**：需自行放行 challenge 端口与 QUIC 端口。
