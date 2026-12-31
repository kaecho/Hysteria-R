//! Independent Hysteria 2 client and server.
//!
//! Use [Client::new] with a [config::ClientConfig] to open TCP streams and UDP
//! associations, or [Client::run] to start the configured local listeners.
//! [Server::bind] loads TLS and policy settings before accepting traffic.
mod acme;
mod auth;
mod bandwidth;
pub mod bbr;
pub mod certloader;
pub mod chrome;
mod client;
pub mod config;
mod datagram;
mod dns_provider;
pub mod ech;
pub mod expr;
pub mod firewall;
pub mod geo;
mod hop;
pub mod log;
pub mod masq;
pub mod mimic;
mod mux;
mod obfs;
pub mod outbound;
pub mod policy;
mod proxy;
pub mod realm;
pub mod resolver;
mod server;
pub mod sniff;
pub mod sockopts;
mod speed;
mod stats;
mod tcp;
pub mod transparent;
mod transport;
pub mod tun;
mod udp;
mod wire;

pub use client::{Client, Tunnel};
pub use proxy::serve as serve_proxy;
pub use server::Server;
pub use udp::UdpSession;
