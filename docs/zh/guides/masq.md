# Masquerade 与 HTTP/HTTPS 监听

Hysteria 服务端在 QUIC 上同时承载 Hysteria 代理协议与普通 HTTP/3 请求。当未认证的探测者或浏览器访问服务端时，服务端返回一个“伪装站点”（masquerade），支持静态字符串、本地文件目录、404，以及**反向代理**到真实网站。v0.4.0 还支持在 QUIC 旁额外启动普通 TCP HTTP/HTTPS 站点（`listenHTTP`/`listenHTTPS`），通过 `Alt-Svc` 把浏览器引导到 HTTP/3。

示例：[examples/masq-proxy.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/masq-proxy.yaml)。

## 配置

```yaml
masquerade:
  type: proxy                # 省略/404、string、file 或 proxy
  proxy:
    url: "https://www.example.com"   # http(s):// 目标，或 unix:///run/app.sock / 绝对路径
    rewriteHost: true                # 把上游请求的 Host 改为目标主机（默认 false，保留客户端 Host）
    xForwarded: true                 # 添加 X-Forwarded-For / -Host / -Proto
    insecure: false                  # 仅测试：跳过上游 HTTPS 证书校验
  listenHTTP: 0.0.0.0:80             # 可选：普通 HTTP 站点
  listenHTTPS: 0.0.0.0:443           # 可选：普通 HTTPS 站点（使用与 QUIC 相同的证书）
  forceHTTPS: true                   # listenHTTP 收到请求时 301 跳转到 listenHTTPS
```

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `masquerade.type` | 空 / `404` | `404`（空响应 404）、`string`、`file`、`proxy`；未知类型报错 |
| `masquerade.string.content` | 无（`type: string` 必填） | 响应正文 |
| `masquerade.string.statusCode` | `200` | 200–599，且不能为 233（233 保留给 Hysteria 认证）；非法值报错 |
| `masquerade.string.headers` | 空 | 自定义响应头；不能设置 `transfer-encoding`、`connection`、`content-length` |
| `masquerade.file.dir` | 无（`type: file` 必填） | 站点根目录；必须存在且为目录；请求路径经 URL 解码与 `canonicalize` 后必须仍在根目录内；单文件上限 8 MiB |
| `masquerade.proxy.url` | 无（`type: proxy` 必填） | `http://`、`https://` 目标；或 Unix socket（`unix:///abs/path` 或直接写绝对路径 `/abs/path`） |
| `masquerade.proxy.rewriteHost` | `false` | `true` 时把发往上游的 `Host` 改为目标 URL 的 host[:port]；`false` 时保留客户端原始 `Host` |
| `masquerade.proxy.xForwarded` | `false` | 设置 `X-Forwarded-For`（追加已有值）、`X-Forwarded-Host`、`X-Forwarded-Proto`（`http`/`https`） |
| `masquerade.proxy.insecure` | `false` | 跳过上游 HTTPS 证书校验（仅测试/自签上游） |
| `masquerade.listenHTTP` | 空（不启用） | 普通 HTTP 监听地址（`IP:port` 或 `:port`）；**必须同时配置 `listenHTTPS`**，否则报错 |
| `masquerade.listenHTTPS` | 空（不启用） | 普通 HTTPS 监听地址；使用与 QUIC 相同的证书解析器（静态证书热更新或 ACME） |
| `masquerade.forceHTTPS` | `false` | 在 `listenHTTP` 上返回 301 到 `listenHTTPS`（保留路径与查询串；`listenHTTPS` 端口非 443 时带端口） |

`check --server` 会校验 `type`、目录是否存在、代理 URL/Unix 路径、状态码/响应头、监听地址以及 `listenHTTP`/`listenHTTPS` 的配对关系，但不绑定端口、不连接上游。

## HTTP/3 伪装站点

- 普通 HTTP/3 请求（未走 Hysteria 认证）由 masquerade 响应；Hysteria 客户端认证后，代理流与普通请求可在同一连接上交替工作（见 [tests/http3.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/http3.rs)）。
- `type: string` 返回固定内容与状态码；`type: file` 按路径提供文件（目录以 `/` 结尾时补 `index.html`），并设置常见 MIME（html/css/js/txt/jpg/png/svg，其余 `application/octet-stream`）；`type: proxy` 把请求转发到上游并把响应（含状态码、响应头、流式正文）返回给客户端。
- 默认（未配置 `masquerade` 或 `type: 404`）对普通请求返回 404。
- 代理请求会剥离 hop-by-hop 头（`Connection` 及其列出的头、`Keep-Alive`、`Proxy-*`、`TE`、`Trailers`、`Transfer-Encoding`、`Upgrade` 等）；不跟随上游重定向（3xx 原样返回）；上游连接失败或超时返回 502 并记录警告。
- 请求体在转发前被缓冲，单请求上限 8 MiB（HTTP/HTTPS 监听超限返回 400；HTTP/3 回退请求超限会中止该请求）；响应正文流式转发；`HEAD` 不发送正文。
- `CONNECT` 方法在伪装站点上返回 405。

## HTTP/HTTPS 监听

同时配置 `listenHTTPS` 后，服务端会在 QUIC 旁启动普通 TCP HTTPS 站点（TLS 1.3，ALPN `http/1.1`），证书与 QUIC 共用同一个 resolver：

- 静态证书：`tls.cert`/`tls.key` 变更时自动热加载（见 [TLS 与证书](tls.md)），HTTPS 站点同步生效；
- ACME：HTTPS 站点使用 ACME 当前证书，续期后自动切换；
- `tls.sniGuard` 同样作用于 HTTPS 监听（由 `guard_resolver` 包裹）；
- 响应自动带 `Alt-Svc: h3=":<QUIC 端口>"; ma=2592000`，告诉浏览器可升级到 HTTP/3；
- `forceHTTPS: true` 时，`listenHTTP` 返回 301 到 `listenHTTPS` 并带 `Alt-Svc`；否则 `listenHTTP` 正常提供相同站点（scheme 记为 `http`，`X-Forwarded-Proto: http`）；
- `listenHTTP` 需要 `listenHTTPS`；只配置 `listenHTTPS` 时也可以正常工作。

注意：

- 这些监听只使用 HTTP/1.1（TLS 1.3），不提供 HTTP/2；QUIC 上的 HTTP/3 由 Hysteria 协议栈提供。
- `listenHTTPS` 的 TLS 配置**不启用 ECH 终止**（ECH 仅作用于 QUIC 端点）；`listenHTTPS` 也不处理 ACME 挑战（挑战监听由 `acme.http.altPort`/`acme.tls.altPort` 独立绑定，见 [ACME](acme.md)）。
- 若 `listenHTTPS` 使用 443 端口，`acme.type: tls` 的 TLS-ALPN 挑战监听也默认使用 TCP 443，两者会冲突；请为 ACME 或 masquerade 选择不同端口。
- 伪装站点与 Hysteria 代理共用 QUIC 端口；`masquerade` 不影响认证、ACL 或出站。

## 代理示例

```yaml
listen: :443
tls:
  cert: server.crt
  key: server.key
auth:
  type: password
  password: "replace-with-a-strong-password"
masquerade:
  type: proxy
  proxy:
    url: "http://127.0.0.1:8080"   # 上游真实站点
    rewriteHost: false
    xForwarded: true
  listenHTTP: :80
  listenHTTPS: :443
  forceHTTPS: false
acl:
  inline:
    - direct(all)
```

`examples/masq-proxy.yaml` 使用本地 `127.0.0.1:8080` 上游与高位监听端口（`18080`/`18443`），可在本机用 `python3 -m http.server 8080` 作为上游验证；部署时替换为真实站点与 80/443。若上游是 HTTPS 自签站点，可临时设置 `insecure: true`；生产环境应保持 `false` 并配置可信证书。

验证：

```sh
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check --server -c examples/masq-proxy.yaml
./target/release/hysteria-r server -c examples/masq-proxy.yaml

curl -i http://127.0.0.1:18080/        # 应看到 Alt-Svc: h3=":18443"; ma=2592000 与上游内容
curl -ik https://127.0.0.1:18443/      # 同上（自签证书用 -k）
```

## 测试

`tests/masq.rs` 覆盖反向代理与 HTTP/HTTPS 监听：

```sh
cargo test --release --locked --test masq -- --nocapture
```

本机实测 **1 passed**：启动本地上游 HTTP 服务与 `serve_http`/`serve_https`，验证代理响应正文、`Alt-Svc`、`X-Forwarded-Proto`（http/https）以及 `forceHTTPS` 的 301 与路径/查询串保留。库内单元测试另覆盖静态站点路径穿越防护、状态码/响应头校验与代理配置解析。

## 限制

- 仅 HTTP/1.1 的普通监听；无 HTTP/2、无 WebSocket 升级代理（伪装站点面向浏览器普通请求；Hysteria 代理本身支持 HTTP Upgrade/HTTP/2，见[代理协议边界](../reference/limitations.md#代理协议边界)）。
- `masquerade.proxy` 不跟随上游重定向；请求体上限 8 MiB；响应流式转发但无压缩/缓存；`X-Forwarded-*` 仅在 `xForwarded: true` 时添加。
- `type: file` 只做基础 MIME 映射与目录/路径限制，不提供目录列表、Range、条件请求或自定义错误页。
- `listenHTTPS` 不启用 ECH；`listenHTTP` 必须搭配 `listenHTTPS`；两者与 ACME TLS-ALPN 监听可能争用端口。
- `masquerade` 只影响普通 HTTP/3 与可选 HTTP/HTTPS 站点，不改变 Hysteria 协议流量的认证与转发。
