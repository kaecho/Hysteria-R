//! Config compatibility with official Hysteria v2.14.1.
//!
//! The fixtures under `tests/fixtures/config_compat/` are the official
//! `app/cmd/server_test.yaml` / `client_test.yaml` field-coverage fixtures and
//! sanitized copies of the deployed server/router configs. They must load and
//! validate without changes apart from the official field names.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use hysteria_r::{
    Client, Server,
    config::{self, ClientConfig, Congestion, Obfs, Salamander, ServerConfig, Sniff},
    sniff::Sniffer,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/config_compat")
        .join(name)
}

fn write(dir: &tempfile::TempDir, name: &str, content: &str) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, content).unwrap();
    path
}

fn write_cert(dir: &tempfile::TempDir) -> (PathBuf, PathBuf) {
    let certs = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = dir.path().join("server.crt");
    let key = dir.path().join("server.key");
    fs::write(&cert, certs.cert.pem()).unwrap();
    fs::write(&key, certs.signing_key.serialize_pem()).unwrap();
    (cert, key)
}

fn load_server_err(path: &Path) -> String {
    // Config types intentionally do not implement Debug (they hold secrets).
    match config::load::<ServerConfig>(path) {
        Ok(_) => panic!("expected {} to be rejected", path.display()),
        Err(err) => err.to_string(),
    }
}

fn load_client_err(path: &Path) -> String {
    match config::load::<ClientConfig>(path) {
        Ok(_) => panic!("expected {} to be rejected", path.display()),
        Err(err) => err.to_string(),
    }
}

fn expect_err<T>(result: Result<T, String>) -> String {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(err) => err,
    }
}

#[test]
fn official_full_server_config_loads_every_field() {
    let cfg: ServerConfig = config::load(&fixture("official_server_full.yaml")).unwrap();
    assert_eq!(cfg.listen, ":8443");

    // Realm: note `portMapping.enabled` is official (unlike `sniff.enable`).
    assert_eq!(cfg.realm.stun_servers.len(), 2);
    assert_eq!(cfg.realm.stun_timeout.as_deref(), Some("6s"));
    assert_eq!(cfg.realm.punch_timeout.as_deref(), Some("12s"));
    assert_eq!(cfg.realm.heartbeat_interval.as_deref(), Some("25s"));
    assert!(cfg.realm.insecure);
    assert_eq!(cfg.realm.ip_mode, "v6");
    assert!(cfg.realm.port_mapping.enabled);
    assert_eq!(cfg.realm.port_mapping.timeout.as_deref(), Some("3s"));
    assert_eq!(cfg.realm.port_mapping.lifetime.as_deref(), Some("2h"));

    // Obfuscation: both type-selector sub-blocks parse even though only one is selected.
    let obfs = cfg.obfs.as_ref().unwrap();
    assert_eq!(obfs.kind, "salamander");
    assert_eq!(obfs.salamander.as_ref().unwrap().password, "cry_me_a_r1ver");
    let gecko = obfs.gecko.as_ref().unwrap();
    assert_eq!(gecko.password, "g3ck0_in_the_wall");
    assert_eq!(gecko.min_packet_size, Some(100));
    assert_eq!(gecko.max_packet_size, Some(1200));

    // TLS / ECH.
    assert_eq!(cfg.tls.cert, PathBuf::from("some.crt"));
    assert_eq!(cfg.tls.key, PathBuf::from("some.key"));
    assert_eq!(cfg.tls.sni_guard, "strict");
    assert_eq!(cfg.tls.client_ca, Some(PathBuf::from("some_ca.crt")));
    assert_eq!(
        cfg.ech.as_ref().unwrap().key_path,
        PathBuf::from("some_ech.pem")
    );

    // ACME (both tls and acme parse; Server::validate rejects setting both).
    let acme = cfg.acme.as_ref().unwrap();
    assert_eq!(acme.domains, ["sub1.example.com", "sub2.example.com"]);
    assert_eq!(acme.email, "haha@cringe.net");
    assert_eq!(acme.ca, "zero");
    assert_eq!(acme.listen_host, "127.0.0.9");
    assert_eq!(acme.dir, Some(PathBuf::from("random_dir")));
    assert_eq!(acme.kind, "dns");
    assert_eq!(acme.http.alt_port, Some(8888));
    assert_eq!(acme.tls.alt_port, Some(44333));
    assert_eq!(acme.dns.name, "gomommy");
    assert_eq!(
        acme.dns.config.get("key1").map(String::as_str),
        Some("value1")
    );
    assert!(acme.disable_http);
    assert!(acme.disable_tls_alpn);
    assert_eq!(acme.alt_http_port, Some(8080));
    assert_eq!(acme.alt_tls_alpn_port, Some(4433));

    // QUIC.
    assert_eq!(cfg.quic.init_stream_receive_window, Some(77881));
    assert_eq!(cfg.quic.max_stream_receive_window, Some(77882));
    assert_eq!(cfg.quic.init_conn_receive_window, Some(77883));
    assert_eq!(cfg.quic.max_conn_receive_window, Some(77884));
    assert_eq!(cfg.quic.max_idle_timeout.as_deref(), Some("999s"));
    assert_eq!(cfg.quic.max_incoming_streams, Some(256));
    assert!(cfg.quic.disable_path_mtu_discovery);
    assert!(cfg.quic.disable_stateless_reset);

    // Mimic uses `enabled` (official), unlike sniff's `enable`.
    assert!(cfg.mimic.enabled);
    assert_eq!(cfg.mimic.interface, "eth0");
    assert_eq!(cfg.mimic.xdp_mode, "skb");
    assert_eq!(cfg.mimic.path, "/usr/bin/mimic");
    assert_eq!(cfg.mimic.extra_args, ["--padding", "random"]);

    // Congestion / bandwidth.
    assert!(matches!(cfg.congestion.kind, Congestion::Reno));
    assert_eq!(cfg.congestion.bbr_profile, "aggressive");
    assert_eq!(cfg.bandwidth.up, 500_000_000 / 8);
    assert_eq!(cfg.bandwidth.down, 100_000_000 / 8);
    assert!(cfg.bandwidth.disable_loss_compensation);
    assert!(cfg.ignore_client_bandwidth);
    assert!(cfg.speed_test);
    assert!(cfg.disable_udp);
    assert_eq!(cfg.udp_idle_timeout.as_deref(), Some("120s"));

    // Auth.
    assert_eq!(cfg.auth.kind, "password");
    assert_eq!(cfg.auth.password, "goofy_ahh_password");
    assert_eq!(cfg.auth.userpass.len(), 3);
    assert_eq!(
        cfg.auth.userpass.get("yolo").map(String::as_str),
        Some("swag")
    );
    assert_eq!(
        cfg.auth.http.as_ref().map(|h| (h.url.as_str(), h.insecure)),
        Some(("http://127.0.0.1:5000/auth", true))
    );
    assert_eq!(cfg.auth.command, Some(PathBuf::from("/etc/some_command")));

    // Resolver.
    assert_eq!(cfg.resolver.kind, "udp");
    assert_eq!(cfg.resolver.tcp.addr, "123.123.123.123:5353");
    assert_eq!(cfg.resolver.tcp.timeout.as_deref(), Some("4s"));
    assert_eq!(cfg.resolver.udp.addr, "4.6.8.0:53");
    assert_eq!(cfg.resolver.tls.addr, "dot.yolo.com:8853");
    assert_eq!(cfg.resolver.tls.sni, "server1.yolo.net");
    assert!(cfg.resolver.tls.insecure);
    assert_eq!(cfg.resolver.https.addr, "cringe.ahh.cc");
    assert_eq!(cfg.resolver.https.sni, "real.stuff.net");
    assert!(cfg.resolver.https.insecure);

    // Sniff uses `enable` (official).
    assert!(cfg.sniff.enable);
    assert_eq!(cfg.sniff.timeout.as_deref(), Some("1s"));
    assert!(cfg.sniff.rewrite_domain);
    assert_eq!(cfg.sniff.tcp_ports, "80,443,1000-2000");
    assert_eq!(cfg.sniff.udp_ports, "443");
    let sniffer = Sniffer::from_config(&cfg.sniff).unwrap();
    assert_eq!(sniffer.timeout, Duration::from_secs(1));
    assert!(sniffer.rewrite_domain);
    let tcp_ports = sniffer.tcp_ports.as_ref().unwrap();
    assert!(tcp_ports.contains(80) && tcp_ports.contains(1500) && !tcp_ports.contains(2001));
    assert!(sniffer.udp_ports.as_ref().unwrap().contains(443));

    // ACL.
    assert_eq!(cfg.acl.file, Some(PathBuf::from("chnroute.txt")));
    assert_eq!(cfg.acl.inline.len(), 2);
    assert_eq!(cfg.acl.rules.len(), 4);
    assert_eq!(cfg.acl.rules[0].outbound, "alice_exit");
    assert_eq!(cfg.acl.rules[0].match_expr, "auth.id == \"alice\"");
    assert_eq!(cfg.acl.rules[1].hijack, "1.1.1.1");
    assert_eq!(cfg.acl.rules[2].legacy, "reject(geoip:cn)");
    assert_eq!(
        cfg.acl.rules[3].legacy_file,
        Some(PathBuf::from("legacy_acl.txt"))
    );
    assert_eq!(cfg.acl.rules_file, Some(PathBuf::from("acl_rules.yaml")));
    assert_eq!(cfg.acl.geoip, Some(PathBuf::from("some.dat")));
    assert_eq!(cfg.acl.geosite, Some(PathBuf::from("some_site.dat")));
    assert_eq!(cfg.acl.geo_update_interval.as_deref(), Some("168h"));

    // Outbounds: unquoted `mode: 64` is coerced to the string "64" like viper.
    assert_eq!(cfg.outbounds.len(), 3);
    let direct = &cfg.outbounds[0];
    assert_eq!(direct.name, "goodstuff");
    assert_eq!(direct.kind, "direct");
    assert_eq!(direct.direct.mode, "64");
    assert_eq!(direct.direct.bind_ipv4, "2.4.6.8");
    assert_eq!(direct.direct.bind_ipv6, "0:0:0:0:0:ffff:0204:0608");
    assert_eq!(direct.direct.bind_device, "eth233");
    assert!(direct.direct.fast_open);
    assert_eq!(cfg.outbounds[1].kind, "socks5");
    assert_eq!(cfg.outbounds[1].socks5.addr, "shady.proxy.ru:1080");
    assert_eq!(cfg.outbounds[1].socks5.username, "hackerman");
    assert_eq!(cfg.outbounds[1].socks5.password, "Elliot Alderson");
    assert_eq!(cfg.outbounds[2].kind, "http");
    assert_eq!(cfg.outbounds[2].http.url, "https://eyy.lmao:4443/goofy");
    assert!(cfg.outbounds[2].http.insecure);

    // Traffic stats / masquerade.
    let stats = cfg.traffic_stats.as_ref().unwrap();
    assert_eq!(stats.listen, ":9999");
    assert_eq!(stats.secret, "its_me_mario");
    let masq = cfg.masquerade.as_ref().unwrap();
    assert_eq!(masq.kind, "proxy");
    assert_eq!(masq.file.as_ref().unwrap().dir, PathBuf::from("/www/masq"));
    let proxy = masq.proxy.as_ref().unwrap();
    assert_eq!(proxy.url, "https://some.site.net");
    assert!(proxy.rewrite_host && proxy.x_forwarded && proxy.insecure);
    let page = masq.string.as_ref().unwrap();
    assert_eq!(page.content, "aint nothin here");
    assert_eq!(page.status_code, Some(418));
    assert_eq!(
        page.headers.get("custom-haha").map(String::as_str),
        Some("lol")
    );
    assert_eq!(masq.listen_http, ":80");
    assert_eq!(masq.listen_https, ":443");
    assert!(masq.force_https);
}

#[test]
fn official_full_client_config_loads_every_field() {
    let cfg: ClientConfig = config::load(&fixture("official_client_full.yaml")).unwrap();
    assert_eq!(cfg.server, "example.com");
    assert_eq!(cfg.auth, "weak_ahh_password");

    assert_eq!(cfg.realm.stun_servers.len(), 2);
    assert_eq!(cfg.realm.stun_timeout.as_deref(), Some("6s"));
    assert_eq!(cfg.realm.punch_timeout.as_deref(), Some("12s"));
    assert!(cfg.realm.insecure);
    assert_eq!(cfg.realm.ip_mode, "v4");
    assert!(cfg.realm.port_mapping.enabled);
    assert_eq!(cfg.realm.port_mapping.lifetime.as_deref(), Some("2h"));

    assert_eq!(cfg.transport.kind, "udp");
    assert_eq!(cfg.transport.udp.hop_interval.as_deref(), Some("30s"));
    assert_eq!(cfg.transport.udp.min_hop_interval.as_deref(), Some("10s"));
    assert_eq!(cfg.transport.udp.max_hop_interval.as_deref(), Some("50s"));

    let obfs = cfg.obfs.as_ref().unwrap();
    assert_eq!(obfs.kind, "salamander");
    assert_eq!(obfs.salamander.as_ref().unwrap().password, "cry_me_a_r1ver");
    assert_eq!(obfs.gecko.as_ref().unwrap().min_packet_size, Some(100));

    assert_eq!(cfg.tls.sni, "another.example.com");
    assert!(cfg.tls.insecure);
    assert_eq!(cfg.tls.pin_sha256, "114515DEADBEEF");
    assert_eq!(cfg.tls.ca, Some(PathBuf::from("custom_ca.crt")));
    assert_eq!(
        cfg.tls.client_certificate,
        Some(PathBuf::from("client.crt"))
    );
    assert_eq!(cfg.tls.client_key, Some(PathBuf::from("client.key")));
    assert_eq!(cfg.tls.ech, "AEv+DQBHAAAgACB3rc0Q");

    assert_eq!(cfg.quic.init_stream_receive_window, Some(1145141));
    assert_eq!(cfg.quic.max_stream_receive_window, Some(1145142));
    assert_eq!(cfg.quic.init_conn_receive_window, Some(1145143));
    assert_eq!(cfg.quic.max_conn_receive_window, Some(1145144));
    assert_eq!(cfg.quic.max_idle_timeout.as_deref(), Some("10s"));
    assert_eq!(cfg.quic.keep_alive_period.as_deref(), Some("4s"));
    assert!(cfg.quic.disable_path_mtu_discovery);
    assert!(cfg.quic.disable_chrome_parrot);
    let sockopts = &cfg.quic.sockopts;
    assert_eq!(sockopts.bind_interface.as_deref(), Some("eth0"));
    assert_eq!(sockopts.fwmark, Some(1234));
    assert_eq!(
        sockopts.fd_control_unix_socket.as_deref(),
        Some("test.sock")
    );

    assert!(cfg.mimic.enabled);
    assert_eq!(cfg.mimic.xdp_mode, "skb");
    assert_eq!(cfg.mimic.extra_args, ["--padding", "random"]);

    assert!(matches!(cfg.congestion.kind, Congestion::Bbr));
    assert_eq!(cfg.congestion.bbr_profile, "aggressive");
    assert_eq!(cfg.bandwidth.up, 200_000_000 / 8);
    assert_eq!(cfg.bandwidth.down, 1_000_000_000 / 8);
    assert!(cfg.bandwidth.disable_loss_compensation);
    assert!(cfg.fast_open);
    assert!(cfg.lazy);

    let socks = cfg.socks5.as_ref().unwrap();
    assert_eq!(socks.listen, "127.0.0.1:1080");
    assert_eq!(socks.username, "anon");
    assert_eq!(socks.password, "bro");
    assert!(socks.disable_udp);
    let http = cfg.http.as_ref().unwrap();
    assert_eq!(http.listen, "127.0.0.1:8080");
    assert_eq!(http.username, "qqq");
    assert_eq!(http.password, "bruh");
    assert_eq!(http.realm, "martian");

    assert_eq!(cfg.tcp_forwarding.len(), 1);
    assert_eq!(cfg.tcp_forwarding[0].listen, "127.0.0.1:8088");
    assert_eq!(cfg.tcp_forwarding[0].remote, "internal.example.com:80");
    assert_eq!(cfg.udp_forwarding.len(), 1);
    assert_eq!(cfg.udp_forwarding[0].listen, "127.0.0.1:5353");
    assert_eq!(cfg.udp_forwarding[0].timeout.as_deref(), Some("50s"));

    assert_eq!(cfg.tcp_tproxy.as_ref().unwrap().listen, "127.0.0.1:2500");
    let udp_tproxy = cfg.udp_tproxy.as_ref().unwrap();
    assert_eq!(udp_tproxy.listen, "127.0.0.1:2501");
    assert_eq!(udp_tproxy.timeout.as_deref(), Some("20s"));
    assert_eq!(cfg.tcp_redirect.as_ref().unwrap().listen, "127.0.0.1:3500");

    let tun = cfg.tun.as_ref().unwrap();
    assert_eq!(tun.name, "hytun");
    assert_eq!(tun.mtu, Some(1500));
    assert_eq!(tun.timeout.as_deref(), Some("1m"));
    assert_eq!(tun.address.ipv4, "100.100.100.101/30");
    assert_eq!(tun.address.ipv6, "2001::ffff:ffff:ffff:fff1/126");
    let route = tun.route.as_ref().unwrap();
    assert_eq!(route.ipv4, ["0.0.0.0/0"]);
    assert_eq!(route.ipv6, ["2000::/3"]);
    assert_eq!(route.ipv4_exclude, ["192.0.2.1/32"]);
    assert_eq!(route.ipv6_exclude, ["2001:db8::1/128"]);
}

#[test]
fn deployed_server_configs_with_official_sniff_enable_validate() {
    for (name, up, down) in [
        (
            "server134_official.yaml",
            1_000_000_000 / 8,
            1_000_000_000 / 8,
        ),
        ("server107_official.yaml", 220_000_000 / 8, 44_000_000 / 8),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_cert(&dir);
        let original = fs::read_to_string(fixture(name)).unwrap();
        let patched = original
            .replace("/opt/hysteria/a.crt", cert.to_str().unwrap())
            .replace("/opt/hysteria/a.key", key.to_str().unwrap())
            .replace("/etc/web/a.crt", cert.to_str().unwrap())
            .replace("/etc/web/a.key", key.to_str().unwrap());
        let path = write(&dir, name, &patched);
        let cfg: ServerConfig = config::load(&path).unwrap();
        assert!(cfg.sniff.enable, "{name}: sniff.enable must be true");
        assert_eq!(cfg.sniff.tcp_ports, "80,443");
        assert_eq!(cfg.sniff.udp_ports, "80,443");
        assert_eq!(cfg.sniff.timeout.as_deref(), Some("2s"));
        assert_eq!(cfg.bandwidth.up, up, "{name}");
        assert_eq!(cfg.bandwidth.down, down, "{name}");
        assert_eq!(cfg.outbounds.len(), 3);
        assert_eq!(cfg.outbounds[0].direct.mode, "auto");
        assert_eq!(cfg.outbounds[1].direct.mode, "4");
        assert_eq!(cfg.outbounds[2].direct.mode, "6");
        assert_eq!(cfg.tls.sni_guard, "strict");
        assert_eq!(cfg.masquerade.as_ref().unwrap().kind, "string");
        // `check --server` equivalent: no sockets, no network.
        Server::validate(&cfg).unwrap_or_else(|err| panic!("{name}: {err:#}"));
    }
}

#[test]
fn sniff_enabled_reports_helpful_error_with_location() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(
        &dir,
        "server.yaml",
        "listen: :8443\n\
         tls:\n\
         \x20 cert: server.crt\n\
         \x20 key: server.key\n\
         auth:\n\
         \x20 type: password\n\
         \x20 password: do-not-echo-this\n\
         sniff:\n\
         \x20 enabled: true\n\
         \x20 timeout: 2s\n",
    );
    let err = load_server_err(&path);
    assert!(err.starts_with("invalid configuration at "), "{err}");
    // `enabled` is on line 9, column 3.
    assert!(err.contains(":9:3"), "{err}");
    assert!(err.contains("unsupported field `sniff.enabled`"), "{err}");
    assert!(err.contains("did you mean `sniff.enable`?"), "{err}");
    // Never leak scalar values from the config.
    assert!(!err.contains("do-not-echo-this"), "{err}");

    // The same file with the official key loads cleanly.
    let fixed = write(
        &dir,
        "fixed.yaml",
        &fs::read_to_string(&path)
            .unwrap()
            .replace("enabled: true", "enable: true"),
    );
    let cfg: ServerConfig = config::load(&fixed).unwrap();
    assert!(cfg.sniff.enable);
}

#[test]
fn enabled_remains_official_for_mimic_and_port_mapping() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(
        &dir,
        "server.yaml",
        "listen: 127.0.0.1:8443\n\
         tls: {cert: a, key: b}\n\
         auth: {type: password, password: x}\n\
         mimic: {enabled: true, xdpMode: skb}\n\
         realm:\n\
         \x20 portMapping: {enabled: true}\n\
         sniff: {enable: true}\n",
    );
    let cfg: ServerConfig = config::load(&path).unwrap();
    assert!(cfg.mimic.enabled);
    assert!(cfg.realm.port_mapping.enabled);
    assert!(cfg.sniff.enable);

    // The common mistake of writing `enable` where official uses `enabled`
    // (and vice versa) gets a field-specific suggestion.
    for (yaml, bad, good) in [
        (
            "listen: :8443\nmimic:\n  enable: true\n",
            "unsupported field `mimic.enable`",
            "did you mean `mimic.enabled`?",
        ),
        (
            "listen: :8443\nrealm:\n  portMapping:\n    enable: true\n",
            "unsupported field `realm.portMapping.enable`",
            "did you mean `realm.portMapping.enabled`?",
        ),
    ] {
        let path = write(&dir, "bad.yaml", yaml);
        let err = load_server_err(&path);
        assert!(err.contains(bad), "{err}");
        assert!(err.contains(good), "{err}");
    }
}

#[test]
fn type_selectors_are_case_insensitive_and_match_upstream_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(
        &dir,
        "server.yaml",
        "listen: :8443\n\
         tls: {cert: a, key: b, sniGuard: STRICT}\n\
         auth: {type: CMD, command: /bin/true}\n\
         obfs:\n\
         \x20 type: Salamander\n\
         \x20 salamander: {password: cry_me_a_r1ver}\n\
         congestion: {type: BBR, bbrProfile: Aggressive}\n",
    );
    let cfg: ServerConfig = config::load(&path).unwrap();
    assert_eq!(cfg.tls.sni_guard, "strict");
    assert_eq!(cfg.auth.kind, "command");
    assert_eq!(cfg.obfs.as_ref().unwrap().kind, "salamander");
    assert!(matches!(cfg.congestion.kind, Congestion::Bbr));
    assert_eq!(cfg.congestion.bbr_profile, "aggressive");

    let path = write(
        &dir,
        "aliases.yaml",
        "listen: :8443\n\
         auth:\n\
         \x20 type: HTTPS\n\
         \x20 http: {url: 'https://auth.example.com/check'}\n\
         obfs: {}\n\
         congestion: {type: ''}\n",
    );
    let cfg: ServerConfig = config::load(&path).unwrap();
    assert_eq!(cfg.auth.kind, "http");
    assert_eq!(cfg.obfs.as_ref().unwrap().kind, "plain");
    assert!(matches!(cfg.congestion.kind, Congestion::Bbr));

    // Upstream treats an empty/missing obfs type as plain.
    let path = write(
        &dir,
        "obfs.yaml",
        "listen: :8443\nobfs:\n  salamander: {password: cry_me_a_r1ver}\n",
    );
    let cfg: ServerConfig = config::load(&path).unwrap();
    assert_eq!(cfg.obfs.as_ref().unwrap().kind, "plain");

    let path = write(
        &dir,
        "client.yaml",
        "server: example.com\nauth: secret\ntransport: {type: UDP}\n",
    );
    let mut cfg: ClientConfig = config::load(&path).unwrap();
    cfg.normalize().unwrap();
    assert_eq!(cfg.transport.kind, "udp");

    let path = write(
        &dir,
        "bad-congestion.yaml",
        "listen: :8443\ncongestion: {type: Turbo}\n",
    );
    let err = load_server_err(&path);
    assert!(err.contains("unsupported congestion type"), "{err}");
    assert!(err.contains("expected bbr or reno"), "{err}");
    assert!(!err.contains("Turbo"), "{err}");
}

#[test]
fn zero_values_and_yaml_nulls_follow_upstream_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(
        &dir,
        "server.yaml",
        "listen: :8443\n\
         tls:\n\
         \x20 cert: a\n\
         \x20 key: b\n\
         \x20 sniGuard: null\n\
         auth:\n\
         \x20 type: password\n\
         \x20 password: null\n\
         quic:\n\
         \x20 initStreamReceiveWindow: 0\n\
         \x20 maxStreamReceiveWindow: 0\n\
         \x20 initConnReceiveWindow: 0\n\
         \x20 maxConnReceiveWindow: 0\n\
         \x20 maxIdleTimeout: 0\n\
         \x20 keepAlivePeriod: 0s\n\
         \x20 maxIncomingStreams: 0\n\
         udpIdleTimeout: 0\n\
         sniff:\n\
         \x20 enable: null\n\
         \x20 timeout: 0\n\
         \x20 tcpPorts: null\n\
         \x20 udpPorts: ~\n\
         outbounds: null\n\
         realm:\n\
         \x20 stunTimeout: 0\n\
         \x20 punchTimeout: null\n\
         \x20 portMapping:\n\
         \x20   enabled: null\n\
         \x20   timeout: 0\n\
         acl:\n\
         \x20 geoUpdateInterval: 0\n\
         masquerade:\n\
         \x20 type: string\n\
         \x20 string:\n\
         \x20   content: hi\n\
         \x20   statusCode: 0\n",
    );
    let cfg: ServerConfig = config::load(&path).unwrap();
    assert_eq!(cfg.tls.sni_guard, "");
    // Explicit `null` must not become the literal string "null".
    assert_eq!(cfg.auth.password, "");
    assert_eq!(cfg.quic.init_stream_receive_window, None);
    assert_eq!(cfg.quic.max_stream_receive_window, None);
    assert_eq!(cfg.quic.init_conn_receive_window, None);
    assert_eq!(cfg.quic.max_conn_receive_window, None);
    assert_eq!(cfg.quic.max_incoming_streams, None);
    assert_eq!(cfg.quic.max_idle_timeout.as_deref(), Some("0"));
    assert_eq!(cfg.quic.keep_alive_period.as_deref(), Some("0s"));
    assert!(!cfg.sniff.enable);
    assert_eq!(cfg.sniff.tcp_ports, "");
    assert_eq!(cfg.sniff.udp_ports, "");
    assert_eq!(cfg.udp_idle_timeout.as_deref(), Some("0"));
    assert!(cfg.outbounds.is_empty());
    assert_eq!(cfg.realm.stun_timeout, None);
    assert_eq!(cfg.realm.punch_timeout, None);
    assert!(!cfg.realm.port_mapping.enabled);
    assert_eq!(cfg.realm.port_mapping.timeout, None);
    assert_eq!(cfg.acl.geo_update_interval, None);
    let page = cfg.masquerade.as_ref().unwrap().string.as_ref().unwrap();
    assert_eq!(page.status_code, None);

    // Zero sniff timeouts (bare `0` and `0s`) fall back to the upstream 4s default.
    for raw in ["0", "0s"] {
        let sniff = Sniff {
            enable: true,
            timeout: Some(raw.into()),
            ..Default::default()
        };
        assert_eq!(
            Sniffer::from_config(&sniff).unwrap().timeout,
            Duration::from_secs(4)
        );
    }

    // Bare `0` also means "default" for client TUN timeouts and forwarding.
    // Use a `utunN` name so the validation check below also holds on macOS
    // (Linux and Windows accept the same name).
    let path = write(
        &dir,
        "client.yaml",
        "server: example.com\nauth: secret\ntun: {name: utun8, mtu: 0, timeout: 0}\ntcpForwarding:\n  - {listen: 127.0.0.1:0, remote: 127.0.0.1:1, timeout: 0}\n",
    );
    let mut cfg: ClientConfig = config::load(&path).unwrap();
    let tun = cfg.tun.as_ref().unwrap();
    assert_eq!(tun.mtu, Some(0));
    assert_eq!(tun.timeout, None);
    hysteria_r::tun::validate_config(tun).unwrap();
    cfg.normalize().unwrap();

    // Blank values (`key:` with no scalar) behave like nulls too.
    let path = write(
        &dir,
        "blanks.yaml",
        "listen:\nsniff:\n  enable:\nmasquerade:\n  type: string\n  string:\n    content: hi\n    statusCode:\n",
    );
    let cfg: ServerConfig = config::load(&path).unwrap();
    assert_eq!(cfg.listen, "");
    assert!(!cfg.sniff.enable);
    assert_eq!(
        cfg.masquerade
            .as_ref()
            .unwrap()
            .string
            .as_ref()
            .unwrap()
            .status_code,
        None
    );

    // A null sequence item is still rejected (upstream decodes it to an empty
    // outbound entry, which fails validation too).
    let path = write(
        &dir,
        "null-item.yaml",
        "listen: :8443\noutbounds:\n  - null\n",
    );
    let err = load_server_err(&path);
    assert!(err.contains("outbounds[0]"), "{err}");
    assert!(err.contains("expected struct Outbound"), "{err}");
}

#[test]
fn zero_quic_windows_and_timeouts_validate_with_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = write_cert(&dir);
    let path = write(
        &dir,
        "server.yaml",
        &format!(
            "listen: 127.0.0.1:0\n\
             tls: {{cert: '{}', key: '{}'}}\n\
             auth: {{type: password, password: secret}}\n\
             quic:\n\
             \x20 initStreamReceiveWindow: 0\n\
             \x20 maxStreamReceiveWindow: 0\n\
             \x20 initConnReceiveWindow: 0\n\
             \x20 maxConnReceiveWindow: 0\n\
             \x20 maxIdleTimeout: 0\n\
             \x20 maxIncomingStreams: 0\n\
             udpIdleTimeout: 0\n\
             sniff: {{enable: true, timeout: 0}}\n\
             masquerade:\n\
             \x20 type: string\n\
             \x20 string: {{content: hi, statusCode: 0}}\n",
            cert.display(),
            key.display()
        ),
    );
    let cfg: ServerConfig = config::load(&path).unwrap();
    assert!(cfg.sniff.enable);
    assert_eq!(
        Sniffer::from_config(&cfg.sniff).unwrap().timeout,
        Duration::from_secs(4)
    );
    Server::validate(&cfg).unwrap();
}

#[test]
fn sniff_timeout_and_hop_interval_accept_upstream_values() {
    let sniffer = |timeout: &str| {
        Sniffer::from_config(&Sniff {
            enable: true,
            timeout: Some(timeout.into()),
            ..Default::default()
        })
    };
    assert_eq!(
        sniffer("500ms").unwrap().timeout,
        Duration::from_millis(500)
    );
    assert_eq!(sniffer("2h").unwrap().timeout, Duration::from_secs(7200));
    assert_eq!(sniffer("0s").unwrap().timeout, Duration::from_secs(4));
    let err = sniffer("99h").unwrap_err().to_string();
    assert!(err.contains("sniff.timeout"), "{err}");

    let dir = tempfile::tempdir().unwrap();
    let hop = |udp: &str| -> Result<ClientConfig, String> {
        let path = write(
            &dir,
            "client.yaml",
            &format!(
                "server: example.com:20000-20002\nauth: secret\ntransport:\n  type: udp\n  udp:\n{udp}"
            ),
        );
        let mut cfg: ClientConfig = match config::load(&path) {
            Ok(cfg) => cfg,
            Err(err) => return Err(err.to_string()),
        };
        cfg.normalize().map_err(|e| e.to_string())?;
        Ok(cfg)
    };
    // Upstream only requires >= 5s; long intervals are valid.
    let cfg = hop("    hopInterval: 2h\n").unwrap();
    assert_eq!(cfg.hop_min, Some(Duration::from_secs(7200)));
    assert_eq!(cfg.hop_max, Some(Duration::from_secs(7200)));
    // Zero means unset -> default 30s for multi-port servers.
    let cfg = hop("    hopInterval: 0s\n").unwrap();
    assert_eq!(cfg.hop_min, Some(Duration::from_secs(30)));
    assert_eq!(cfg.hop_max, Some(Duration::from_secs(30)));
    let cfg = hop("    minHopInterval: 10s\n    maxHopInterval: 50s\n").unwrap();
    assert_eq!(cfg.hop_min, Some(Duration::from_secs(10)));
    assert_eq!(cfg.hop_max, Some(Duration::from_secs(50)));
    assert!(expect_err(hop("    hopInterval: 4s\n")).contains("at least 5s"));
    assert!(expect_err(hop("    minHopInterval: 10s\n")).contains("must both be set"));
}

#[test]
fn official_uri_forms_and_obfs_plain_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let load = |server: &str| -> Result<ClientConfig, String> {
        let path = write(
            &dir,
            "client.yaml",
            &format!("server: '{server}'\nauth: fallback\n"),
        );
        let mut cfg: ClientConfig = config::load(&path).map_err(|e| e.to_string())?;
        cfg.normalize().map_err(|e| e.to_string())?;
        Ok(cfg)
    };

    let cfg =
        load("hy2://secret@example.com:443/?obfs=plain&sni=example.com&insecure=True").unwrap();
    assert_eq!(cfg.obfs.as_ref().unwrap().kind, "plain");
    assert!(cfg.tls.insecure);
    assert_eq!(cfg.tls.sni, "example.com");

    let cfg = load("hy2://secret@example.com/?obfs=Salamander&obfs-password=pass").unwrap();
    let obfs = cfg.obfs.as_ref().unwrap();
    assert_eq!(obfs.kind, "salamander");
    assert_eq!(obfs.salamander.as_ref().unwrap().password, "pass");

    let cfg = load("hy2://secret@example.com/?obfs=gecko&obfs-password=g3ck0").unwrap();
    let obfs = cfg.obfs.as_ref().unwrap();
    assert_eq!(obfs.kind, "gecko");
    assert_eq!(obfs.gecko.as_ref().unwrap().password, "g3ck0");

    // `obfs=plain` does not require obfs-password (upstream behavior).
    assert!(load("hy2://secret@example.com/?obfs=plain").is_ok());
    assert!(
        expect_err(load("hy2://secret@example.com/?obfs-password=pass"))
            .contains("missing obfs type")
    );

    // Plain obfuscation roundtrips through `share`.
    let cfg = ClientConfig {
        server: "example.com".into(),
        auth: "secret".into(),
        obfs: Some(Obfs {
            kind: "plain".into(),
            salamander: None,
            gecko: None,
        }),
        ..Default::default()
    };
    let uri = cfg.share_uri().unwrap();
    assert!(uri.contains("obfs=plain"), "{uri}");
    let parsed = load(&uri).unwrap();
    assert_eq!(parsed.obfs.as_ref().unwrap().kind, "plain");

    let cfg = ClientConfig {
        server: "example.com".into(),
        auth: "secret".into(),
        obfs: Some(Obfs {
            kind: "salamander".into(),
            salamander: Some(Salamander {
                password: "pass".into(),
            }),
            gecko: None,
        }),
        ..Default::default()
    };
    let uri = cfg.share_uri().unwrap();
    let parsed = load(&uri).unwrap();
    assert_eq!(parsed.obfs.as_ref().unwrap().kind, "salamander");
}

#[tokio::test]
async fn router_client_config_is_official_compatible() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(
        &dir,
        "client.yaml",
        &fs::read_to_string(fixture("router_client.yaml")).unwrap(),
    );
    let mut cfg: ClientConfig = config::load(&path).unwrap();
    assert!(cfg.server.starts_with("realm://public@realm.hy2.io/"));
    assert_eq!(cfg.realm.stun_servers, ["stun.miwifi.com:3478"]);
    assert_eq!(cfg.transport.kind, "udp");
    assert_eq!(cfg.quic.init_stream_receive_window, Some(15_400_000));
    assert_eq!(cfg.quic.max_stream_receive_window, Some(23_100_000));
    assert_eq!(cfg.quic.init_conn_receive_window, Some(38_500_000));
    assert_eq!(cfg.quic.max_conn_receive_window, Some(57_750_000));
    assert_eq!(cfg.quic.keep_alive_period.as_deref(), Some("60s"));
    assert_eq!(cfg.bandwidth.down, 220_000_000 / 8);
    assert_eq!(cfg.bandwidth.up, 44_000_000 / 8);
    assert!(cfg.fast_open);
    assert!(!cfg.lazy);
    assert_eq!(cfg.socks5.as_ref().unwrap().listen, "127.0.0.1:30910");
    assert_eq!(cfg.tls.sni, "helloworld.com");
    assert!(cfg.tls.insecure);

    // Equivalent to `check -c`: normalize and build the client without connecting.
    cfg.normalize().unwrap();
    assert_eq!(cfg.server_host, "realm.hy2.io");
    assert_eq!(cfg.tls.sni, "helloworld.com");
    assert!(cfg.server_ports.is_empty());
    cfg.lazy = true;
    Client::new(cfg).await.unwrap();
}

#[test]
fn errors_report_paths_without_leaking_values() {
    let dir = tempfile::tempdir().unwrap();

    // Invalid scalar type: keep the expected type, drop the secret value.
    let path = write(
        &dir,
        "bool.yaml",
        "listen: :8443\nsniff:\n  enable: \"super-secret-token\"\n",
    );
    let err = load_server_err(&path);
    assert!(err.contains("sniff.enable"), "{err}");
    assert!(err.contains("expected a boolean"), "{err}");
    assert!(!err.contains("super-secret-token"), "{err}");

    // Unknown field: hint names the field, never its value.
    let path = write(
        &dir,
        "unknown.yaml",
        "listen: :8443\nsniff:\n  enabled: super-secret-token\n",
    );
    let err = load_server_err(&path);
    assert!(err.contains("unsupported field `sniff.enabled`"), "{err}");
    assert!(err.contains("did you mean `sniff.enable`?"), "{err}");
    assert!(!err.contains("super-secret-token"), "{err}");

    // Nested unknown field path.
    let path = write(
        &dir,
        "nested.yaml",
        "listen: :8443\noutbounds:\n  - name: x\n    type: direct\n    direct:\n      mode: auto\n      bogus: 1\n",
    );
    let err = load_server_err(&path);
    assert!(
        err.contains("unsupported field `outbounds[0].direct.bogus`"),
        "{err}"
    );

    // snake_case typo gets a camelCase suggestion.
    let path = write(
        &dir,
        "snake.yaml",
        "listen: :8443\ntls:\n  cert: a\n  key: b\n  sni_guard: strict\n",
    );
    let err = load_server_err(&path);
    assert!(err.contains("unsupported field `tls.sni_guard`"), "{err}");
    assert!(err.contains("did you mean `tls.sniGuard`?"), "{err}");

    // Missing fields report their full path.
    let path = write(
        &dir,
        "missing.yaml",
        "listen: :8443\nmasquerade:\n  type: string\n  string:\n    statusCode: 200\n",
    );
    let err = load_server_err(&path);
    assert!(
        err.contains("missing field `masquerade.string.content`"),
        "{err}"
    );

    let path = write(
        &dir,
        "forward.yaml",
        "server: example.com\nauth: secret\ntcpForwarding:\n  - listen: 127.0.0.1:1\n",
    );
    let err = load_client_err(&path);
    assert!(
        err.contains("missing field `tcpForwarding[0].remote`"),
        "{err}"
    );

    // Duplicate keys.
    let path = write(&dir, "dup.yaml", "listen: :8443\nlisten: :9443\n");
    let err = load_server_err(&path);
    assert!(err.contains("duplicate field `listen`"), "{err}");
}
