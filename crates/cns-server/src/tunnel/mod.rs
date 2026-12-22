pub mod dns;
pub mod mux;
pub mod udp;

pub use dns::{handle_dns_tcp_over_udp, handle_http_dns};
pub use mux::{handle_mux, MuxCtx};
pub use udp::{UdpTunnel, UdpTunnelStats};
