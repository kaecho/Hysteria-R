# Masquerade and HTTP/HTTPS listeners

The Hysteria server carries both the Hysteria proxy protocol and ordinary HTTP/3 requests over QUIC. When an unauthenticated prober or browser accesses the server, the server returns a "masquerade site" (masquerade), supporting static strings, local file directories, 404, and **reverse proxying** to real websites. v0.4.0 also supports starting ordinary TCP HTTP/HTTPS sites alongside QUIC (`listenHTTP`/`listenHTTPS`), guiding browsers to HTTP/3 via `Alt-Svc`.

Examples: [examples/masq-proxy.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/masq-proxy.yaml).

## Configuration

```yaml
masquerade:
  type: proxy                # omitted/404, string, file, or proxy
  proxy:
    url: "https://www.example.com"   # http(s):// target, or unix:///run/app.sock / absolute path
    rewriteHost: true                # rewrite the upstream request Host to the target host (default false, keeps the client Host)
    xForwarded: true                 # add X-Forwarded-For / -Host / -Proto
    insecure: false                  # testing only: skip upstream HTTPS certificate verification
  listenHTTP: 0.0.0.0:80             # optional: plain HTTP site
  listenHTTPS: 0.0.0.0:443           # optional: plain HTTPS site (uses the same certificate as QUIC)
  forceHTTPS: true                   # when listenHTTP receives a request, 301 redirect to listenHTTPS
```

| Field | Default | Description |
| --- | --- | --- |
| `masquerade.type` | Empty / `404` | `404` (empty 404 response), `string`, `file`, `proxy`; unknown types produce an error |
| `masquerade.string.content` | None (required for `type: string`) | Response body |
| `masquerade.string.statusCode` | `200` | 200–599, and cannot be 233 (233 is reserved for Hysteria authentication); invalid values produce an error |
| `masquerade.string.headers` | Empty | Custom response headers; `transfer-encoding`, `connection`, and `content-length` cannot be set |
| `masquerade.file.dir` | None (required for `type: file`) | Site root directory; must exist and be a directory; the request path, after URL decoding and `canonicalize`, must still be inside the root directory; single file limit 8 MiB |
| `masquerade.proxy.url` | None (required for `type: proxy`) | `http://` or `https://` target; or a Unix socket (`unix:///abs/path` or a direct absolute path `/abs/path`) |
| `masquerade.proxy.rewriteHost` | `false` | When `true`, rewrites the `Host` sent upstream to the target URL's host[:port]; when `false`, preserves the client's original `Host` |
| `masquerade.proxy.xForwarded` | `false` | Sets `X-Forwarded-For` (appends to an existing value), `X-Forwarded-Host`, and `X-Forwarded-Proto` (`http`/`https`) |
| `masquerade.proxy.insecure` | `false` | Skip upstream HTTPS certificate verification (testing/self-signed upstreams only) |
| `masquerade.listenHTTP` | Empty (disabled) | Plain HTTP listen address (`IP:port` or `:port`); **`listenHTTPS` must also be configured**, otherwise an error is reported |
| `masquerade.listenHTTPS` | Empty (disabled) | Plain HTTPS listen address; uses the same certificate resolver as QUIC (static certificate hot reload or ACME) |
| `masquerade.forceHTTPS` | `false` | Returns a 301 to `listenHTTPS` on `listenHTTP` (preserves path and query string; includes the port when the `listenHTTPS` port is not 443) |

`check --server` validates `type`, whether the directory exists, the proxy URL/Unix path, status code/response headers, listen addresses, and the `listenHTTP`/`listenHTTPS` pairing, but does not bind ports or connect to upstreams.

## HTTP/3 masquerade site

- Ordinary HTTP/3 requests (not using Hysteria authentication) are answered by masquerade; after a Hysteria client authenticates, proxy streams and ordinary requests can interleave on the same connection (see [tests/http3.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/http3.rs)).
- `type: string` returns fixed content and status code; `type: file` serves files by path (appends `index.html` when the directory ends with `/`), and sets common MIME types (html/css/js/txt/jpg/png/svg, otherwise `application/octet-stream`); `type: proxy` forwards the request to the upstream and returns the response (including status code, response headers, and streaming body) to the client.
- By default (no `masquerade` configured or `type: 404`), ordinary requests return 404.
- Proxy requests strip hop-by-hop headers (`Connection` and the headers it lists, `Keep-Alive`, `Proxy-*`, `TE`, `Trailers`, `Transfer-Encoding`, `Upgrade`, etc.); upstream redirects are not followed (3xx is returned as-is); upstream connection failure or timeout returns 502 and logs a warning.
- The request body is buffered before forwarding, with a per-request limit of 8 MiB (the HTTP/HTTPS listeners return 400 when exceeded; for HTTP/3 fallback requests, exceeding the limit aborts the request); response bodies are streamed; `HEAD` sends no body.
- The `CONNECT` method returns 405 on the masquerade site.

## HTTP/HTTPS listeners

When `listenHTTPS` is also configured, the server starts an ordinary TCP HTTPS site alongside QUIC (TLS 1.3, ALPN `http/1.1`), sharing the same certificate resolver as QUIC:

- Static certificates: changes to `tls.cert`/`tls.key` are hot-reloaded automatically (see [TLS and certificates](tls.md)), and the HTTPS site takes effect in sync;
- ACME: the HTTPS site uses ACME's current certificate and switches automatically after renewal;
- `tls.sniGuard` also applies to the HTTPS listener (wrapped by `guard_resolver`);
- Responses automatically carry `Alt-Svc: h3=":<QUIC port>"; ma=2592000`, telling browsers they can upgrade to HTTP/3;
- When `forceHTTPS: true`, `listenHTTP` returns a 301 to `listenHTTPS` with `Alt-Svc`; otherwise `listenHTTP` serves the same site normally (scheme is recorded as `http`, `X-Forwarded-Proto: http`);
- `listenHTTP` requires `listenHTTPS`; configuring only `listenHTTPS` also works.

Notes:

- These listeners only use HTTP/1.1 (TLS 1.3) and do not provide HTTP/2; HTTP/3 over QUIC is provided by the Hysteria protocol stack.
- The TLS configuration for `listenHTTPS` **does not enable ECH termination** (ECH only applies to the QUIC endpoint); `listenHTTPS` also does not handle ACME challenges (challenge listeners are bound independently via `acme.http.altPort`/`acme.tls.altPort`, see [ACME](acme.md)).
- If `listenHTTPS` uses port 443, the TLS-ALPN challenge listener for `acme.type: tls` also defaults to TCP 443, so the two conflict; choose different ports for ACME or masquerade.
- The masquerade site and the Hysteria proxy share the QUIC port; `masquerade` does not affect authentication, ACL, or outbound.

## Proxy example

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
    url: "http://127.0.0.1:8080"   # upstream real site
    rewriteHost: false
    xForwarded: true
  listenHTTP: :80
  listenHTTPS: :443
  forceHTTPS: false
acl:
  inline:
    - direct(all)
```

`examples/masq-proxy.yaml` uses a local `127.0.0.1:8080` upstream and high listen ports (`18080`/`18443`); you can verify locally with `python3 -m http.server 8080` as the upstream; in deployment, replace them with a real site and ports 80/443. If the upstream is a self-signed HTTPS site, you can temporarily set `insecure: true`; in production, keep it `false` and configure a trusted certificate.

Verification:

```sh
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check --server -c examples/masq-proxy.yaml
./target/release/hysteria-r server -c examples/masq-proxy.yaml

curl -i http://127.0.0.1:18080/        # should show Alt-Svc: h3=":18443"; ma=2592000 and upstream content
curl -ik https://127.0.0.1:18443/      # same as above (use -k for the self-signed certificate)
```

## Tests

`tests/masq.rs` covers reverse proxying and the HTTP/HTTPS listeners:

```sh
cargo test --release --locked --test masq -- --nocapture
```

Measured on this machine: **1 passed**: starts a local upstream HTTP service and `serve_http`/`serve_https`, verifying the proxy response body, `Alt-Svc`, `X-Forwarded-Proto` (http/https), and the `forceHTTPS` 301 with path/query string preservation. Library unit tests additionally cover static site path traversal protection, status code/response header validation, and proxy configuration parsing.

## Limitations

- Plain HTTP/1.1 listeners only; no HTTP/2 and no WebSocket upgrade proxying (the masquerade site is aimed at ordinary browser requests; the Hysteria proxy itself supports HTTP Upgrade/HTTP/2, see [Proxy protocol boundaries](../reference/limitations.md#proxy-protocol-boundaries)).
- `masquerade.proxy` does not follow upstream redirects; request body limit 8 MiB; response bodies are streamed but not compressed/cached; `X-Forwarded-*` is only added when `xForwarded: true`.
- `type: file` only provides basic MIME mapping and directory/path restrictions; it does not provide directory listings, Range, conditional requests, or custom error pages.
- `listenHTTPS` does not enable ECH; `listenHTTP` must be paired with `listenHTTPS`; either may contend for ports with the ACME TLS-ALPN listener.
- `masquerade` only affects ordinary HTTP/3 and the optional HTTP/HTTPS sites; it does not change authentication or forwarding of Hysteria protocol traffic.
