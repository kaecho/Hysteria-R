//! Independent Hysteria 2 client and server.
//!
//! Use [Client::new] with a [config::ClientConfig] to open TCP streams and UDP
//! associations, or [Client::run] to start the configured local listeners.
//! [Server::bind] loads TLS and policy settings before accepting traffic.
mod acme;
mod auth;
mod bandwidth;
mod client;
pub mod config;
mod datagram;
pub mod geo;
mod hop;
mod mux;
mod obfs;
pub mod policy;
mod proxy;
mod server;
mod speed;
mod stats;
mod tcp;
pub mod transparent;
mod transport;
mod udp;
mod wire;

pub use client::{Client, Tunnel};
pub use proxy::serve as serve_proxy;
pub use server::Server;
pub use udp::UdpSession;
