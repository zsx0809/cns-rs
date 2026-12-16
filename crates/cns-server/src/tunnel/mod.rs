pub mod dns;
pub mod mux;
pub mod tcp;
pub mod udp;

pub use dns::{handle_dns_tcp_over_udp, handle_http_dns};
pub use mux::{handle_mux, MuxCtx};
pub use tcp::pump_tcp_stream_with_pool;
pub use udp::{UdpTunnel, UdpTunnelStats};
