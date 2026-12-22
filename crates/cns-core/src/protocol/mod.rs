pub mod handshake;
pub mod limits;
pub mod tcp_mux;
pub mod udp_frame;

pub use handshake::{
    find_header_end, normalize_target_host, normalize_target_host_with_port, HandshakeParser,
    HandshakeResult, SessionType, MAX_HANDSHAKE_BYTES, MIN_HTTP_PROBE_LEN,
};
pub use limits::{MAX_DNS_MSG, MAX_DNS_QUERIES_PER_SESSION, MAX_MUX_STREAMS};
pub use tcp_mux::{
    code, read_preamble, read_status, write_preamble, write_status, MuxSessionHandle, MuxStream,
    MUX_TARGET, OPEN_TIMEOUT,
};
pub use udp_frame::{
    canonicalize_addr, canonicalize_ip, HttpUdpCodec, UdpPacket, HEADER_LEN_V4, HEADER_LEN_V6,
    MAX_FRAME_LEN, MAX_PAYLOAD_LEN,
};
