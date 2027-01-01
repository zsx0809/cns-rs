//! httpUDP 隧道复用引擎。
//!
//! 为什么必须有：免流的本质是「每个会话都要带 HTTP 伪装头」，握手 = 一次完整
//! TCP 连接 + 一次 HTTP 往返。SOCKS5 UDP ASSOCIATE 若每个数据报都新建连接，
//! 握手开销远超载荷本身。
//!
//! 设计：一条长连接承载同一目标的多个并发数据报。驱动任务**独占**读写两端，
//! 因此两个方向的密钥流游标天然串行、不会错位；入向帧由 `HttpUdpCodec` 解出后
//! 直接投递到上层通道。
//!
//! 历史上的 tcpDNS 复用（按 DNS 事务 ID 分发的 `DnsChannel`）已随客户端 DNS
//! 中继一起删除：eBPF 透明代理不处理 UDP/53，DNS 由系统栈直连运营商。

use crate::config::ClientConfig;
use bytes::{Bytes, BytesMut};
use cns_core::crypto::CuteBiCipher;
use cns_core::protocol::{canonicalize_addr, HttpUdpCodec, UdpPacket};
use cns_core::transport::{connect_any_mss, read_response_head, response_is_ok};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};

/// 待发送的一个数据报（已拥有字节）。聚合编码与加密统一由 driver 完成。
struct OutFrame {
    peer: SocketAddr,
    payload: Bytes,
}

/// 单次写 TCP 的微聚合上限（字节）。攒满或队列排空即一次写出。
const MAX_BATCH_BYTES: usize = 32 * 1024;

/// 一条可复用的隧道。克隆廉价（内部全 Arc）。
#[derive(Clone, Debug)]
pub struct MuxTunnel {
    req_tx: mpsc::UnboundedSender<OutFrame>,
    alive: Arc<AtomicBool>,
    label: Arc<str>,
}

impl MuxTunnel {
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    fn submit(&self, frame: OutFrame) -> bool {
        self.alive.load(Ordering::Acquire) && self.req_tx.send(frame).is_ok()
    }

    /// 发一个 httpUDP 数据报（不等响应；响应由驱动投递到入向通道）。
    ///
    /// 编码与加密延迟到 driver 微聚合时统一执行：多个数据报合并成一次 TCP write，
    /// 避免 QUIC/游戏小包每个包一次 syscall + TCP 小包开销。
    pub fn udp_send(&self, peer: SocketAddr, payload: &[u8]) -> io::Result<()> {
        self.udp_send_owned(peer, Bytes::copy_from_slice(payload))
    }

    /// 与 [`udp_send`](Self::udp_send) 相同，但接收已拥有的 `Vec<u8>`，零拷贝转 `Bytes`。
    pub fn udp_send_vec(&self, peer: SocketAddr, payload: Vec<u8>) -> io::Result<()> {
        self.udp_send_owned(peer, Bytes::from(payload))
    }

    fn udp_send_owned(&self, peer: SocketAddr, payload: Bytes) -> io::Result<()> {
        if payload.is_empty() || payload.len() > cns_core::protocol::MAX_PAYLOAD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("httpUDP payload length {} out of range", payload.len()),
            ));
        }
        if !self.submit(OutFrame {
            // 双栈 socket 会把 v4 对端报成 ::ffff:a.b.c.d，写帧前必须还原地址族
            peer: canonicalize_addr(peer),
            payload,
        }) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "udp tunnel gone"));
        }
        Ok(())
    }

    /// 主动作废本隧道（驱动任务会随 sender 侧不再使用而收尾）
    pub fn close(&self) {
        self.alive.store(false, Ordering::Release);
    }

    /// 建立一条已完成握手的 httpUDP 隧道并挂上驱动任务。
    ///
    /// `udp_out`：驱动把解出的入向数据报发到这里。
    pub async fn open(
        config: &Arc<ClientConfig>,
        cipher: &Arc<CuteBiCipher>,
        udp_out: Option<mpsc::UnboundedSender<UdpPacket>>,
    ) -> io::Result<MuxTunnel> {
        let header = config.render_udp_header();

        // 拨号前先记一笔：这条日志是区分「连不上服务端」与「连上了但握手被拒」
        // 的唯一线索。
        let dial_started = std::time::Instant::now();
        info!(
            "tunnel open: httpUDP dial {} (tfo={}, mtu={})",
            config.cns_server, config.enable_tfo, config.tun_mtu
        );

        let mut stream = connect_any_mss(&config.cns_server, config.enable_tfo, config.tun_mtu)
            .await
            .map_err(|e| {
                warn!(
                    "tunnel dial FAILED {} after {:?}: {e}",
                    config.cns_server,
                    dial_started.elapsed()
                );
                io::Error::new(e.kind(), format!("dial {} : {e}", config.cns_server))
            })?;

        info!(
            "tunnel dial ok {} in {:?}, sending handshake header ({}B)",
            config.cns_server,
            dial_started.elapsed(),
            header.len()
        );
        // TFO_CONNECT 下建连推迟到首写，首写必须有超时。
        timeout(config.timeout(), stream.write_all(&header)).await.map_err(|_| {
            warn!("tunnel handshake write TIMEOUT after {:?}", dial_started.elapsed());
            io::Error::new(io::ErrorKind::TimedOut, "handshake write timed out")
        })??;

        let (head, sticky) =
            read_response_head(&mut stream, config.timeout(), config.max_handshake_response())
                .await?;
        if !response_is_ok(&head) {
            let text = String::from_utf8_lossy(&head).to_string();
            warn!("tunnel handshake REJECTED by {}: {}", config.cns_server, text.trim());
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("CNS handshake rejected by {}: {}", config.cns_server, text.trim()),
            ));
        }
        info!("tunnel handshake ok in {:?} (httpUDP), tunnel ready", dial_started.elapsed());

        let label: Arc<str> = "httpUDP".into();

        let (req_tx, req_rx) = mpsc::unbounded_channel::<OutFrame>();
        let alive = Arc::new(AtomicBool::new(true));

        let driver_idle = config.timeout().max(Duration::from_secs(120));

        spawn_driver(
            stream,
            sticky.to_vec(),
            Arc::clone(cipher),
            Arc::clone(&label),
            req_rx,
            Arc::clone(&alive),
            driver_idle,
            udp_out,
        );

        Ok(MuxTunnel { req_tx, alive, label })
    }
}

fn spawn_driver(
    stream: tokio::net::TcpStream,
    prefill: Vec<u8>,
    cipher: Arc<CuteBiCipher>,
    label: Arc<str>,
    mut req_rx: mpsc::UnboundedReceiver<OutFrame>,
    alive: Arc<AtomicBool>,
    idle: Duration,
    udp_out: Option<mpsc::UnboundedSender<UdpPacket>>,
) {
    tokio::spawn(async move {
        let (mut reader, mut writer) = stream.into_split();
        let mut out_sub = 0usize;
        let mut in_sub = 0usize;
        let mut buf = BytesMut::with_capacity(8192);
        let mut tmp = vec![0u8; 8192];

        // 关键修复：握手响应之后粘在同一段里的残余数据绝不能丢，
        // 旧实现把它整包扔掉，导致后续 read_exact 死等（表现为图片时好时坏）。
        if !prefill.is_empty() {
            let mut chunk = prefill;
            if !cipher.is_empty() {
                in_sub = cipher.crypt_in_place(&mut chunk, in_sub);
            }
            buf.extend_from_slice(&chunk);
        }

        let mut broken: Option<std::io::Error> = None;
        let mut out_batch = Vec::with_capacity(MAX_BATCH_BYTES);

        loop {
            // 1. 先把缓冲里已完整的入向帧切干净
            {
                let mut codec = HttpUdpCodec::new();
                loop {
                    match codec.decode(&mut buf) {
                        Ok(Some(pkt)) => match &udp_out {
                            Some(tx) => {
                                if tx.send(pkt).is_err() {
                                    debug!("[{label}] udp consumer gone");
                                    broken = Some(io::Error::new(
                                        io::ErrorKind::BrokenPipe,
                                        "consumer gone",
                                    ));
                                    break;
                                }
                            }
                            None => {
                                debug!("[{label}] unexpected inbound frame, dropped");
                            }
                        },
                        Ok(None) => break,
                        Err(e) => {
                            debug!("[{label}] httpUDP frame corrupt ({e}), ending tunnel");
                            broken = Some(e);
                            break;
                        }
                    }
                }
            }
            if broken.is_some() {
                break;
            }

            // 2. 读写并行推进
            tokio::select! {
                // 不要 `biased;`：请求队列持续非空时，固定顺序会让读分支永远排不上，
                // 入向数据报被无限期推迟。
                maybe = req_rx.recv() => {
                    let Some(first) = maybe else {
                        debug!("[{label}] all senders dropped, ending tunnel");
                        break;
                    };
                    // 微聚合：先放入首帧，再非阻塞排空已就绪队列（最多 32KB），一次 write。
                    out_batch.clear();
                    let mut cur = Some(first);
                    loop {
                        let frame = match cur.take() {
                            Some(f) => f,
                            None => match req_rx.try_recv() {
                                Ok(f) => f,
                                Err(_) => break,
                            },
                        };
                        if HttpUdpCodec::append_frame(frame.peer, &frame.payload, &mut out_batch).is_err()
                        {
                            debug!("[{label}] dropping oversized frame in batch");
                        }
                        if out_batch.len() >= MAX_BATCH_BYTES {
                            break;
                        }
                    }

                    if !cipher.is_empty() && !out_batch.is_empty() {
                        out_sub = cipher.crypt_in_place(&mut out_batch, out_sub);
                    }
                    if !out_batch.is_empty() {
                        if let Err(e) = write_all_checked(&mut writer, &out_batch, idle).await {
                            debug!("[{label}] write failed: {e}");
                            broken = Some(e);
                            break;
                        }
                    }
                }

                res = timeout(idle, reader.read(&mut tmp)) => {
                    match res {
                        Ok(Ok(0)) => { debug!("[{label}] server closed"); break; }
                        Ok(Ok(n)) => {
                            // 直接在临时读缓冲上原位解密，省掉一次 to_vec + extend 两次拷贝
                            let slice = &mut tmp[..n];
                            if !cipher.is_empty() {
                                in_sub = cipher.crypt_in_place(slice, in_sub);
                            }
                            buf.extend_from_slice(slice);
                        }
                        Ok(Err(e)) => { debug!("[{label}] read error: {e}"); broken = Some(e); break; }
                        Err(_) => { debug!("[{label}] idle > {idle:?}, recycling"); break; }
                    }
                }
            }
        }

        // 退出：让上层立刻看到隧道已死
        alive.store(false, Ordering::Release);
        if let Some(e) = broken {
            debug!("[{label}] driver exited: {e}");
        }
    });
}

async fn write_all_checked<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    bytes: &[u8],
    idle: Duration,
) -> io::Result<()> {
    timeout(idle, w.write_all(bytes))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_config(server: SocketAddr) -> Arc<ClientConfig> {
        Arc::new(ClientConfig {
            socks5_listen: String::new(),
            tproxy_listen: None,
            gid: None,
            cns_server: server.to_string(),
            cns_password: "mux-test-key".to_string(),
            proxy_key: "Meng".to_string(),
            udp_flag: "httpUDP".to_string(),
            header_host: "mclient.alipay.com".to_string(),
            custom_header: None,
            enable_tfo: false,
            timeout_seconds: 2,
            ..Default::default()
        })
    }

    fn cipher_for_task() -> Arc<CuteBiCipher> {
        Arc::new(CuteBiCipher::new(b"mux-test-key"))
    }

    #[tokio::test]
    async fn open_fails_fast_on_unreachable_server() {
        let cipher = Arc::new(CuteBiCipher::new(b"k"));
        // 端口 1 基本不会有监听者
        let config = test_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)));
        let err = MuxTunnel::open(&config, &cipher, None).await.unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::Other
            ),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn handshake_rejection_surfaces_as_error() {
        // 服务端回 403：客户端必须报错而不是当成成功隧道
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.0 403 Forbidden\r\n\r\n").await;
            }
        });
        let config = test_config(addr);
        let cipher = Arc::new(CuteBiCipher::new(b"k"));
        let err = MuxTunnel::open(&config, &cipher, None).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{err:?}");
    }

    #[tokio::test]
    async fn udp_send_encodes_canonical_family() {
        let (tx, mut rx) = mpsc::unbounded_channel::<UdpPacket>();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cipher = Arc::new(CuteBiCipher::new(b"mux-test-key"));
        tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else { return };
            let mut b = [0u8; 512];
            let _ = s.read(&mut b).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await;
            // 读一帧再原样送回
            let mut acc = BytesMut::new();
            let c = cipher_for_task();
            let mut sub = 0usize;
            loop {
                let mut r = [0u8; 2048];
                let n = match s.read(&mut r).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let mut chunk = r[..n].to_vec();
                if !c.is_empty() {
                    sub = c.crypt_in_place(&mut chunk, sub);
                }
                acc.extend_from_slice(&chunk);
                let mut codec = HttpUdpCodec::new();
                if let Ok(Some(pkt)) = codec.decode(&mut acc) {
                    let mut out = BytesMut::new();
                    let _ = codec.encode(pkt, &mut out);
                    let mut wire = out.to_vec();
                    if !c.is_empty() {
                        c.crypt_in_place(&mut wire, 0);
                    }
                    let _ = s.write_all(&wire).await;
                    return;
                }
            }
        });

        let config = test_config(addr);
        let t = MuxTunnel::open(&config, &cipher, Some(tx)).await.unwrap();
        let mapped: SocketAddr = "[::ffff:203.0.113.33]:7777".parse().unwrap();
        t.udp_send(mapped, b"dlv").unwrap();

        let pkt = timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("no datagram back")
            .expect("channel");
        assert!(pkt.peer.is_ipv4(), "peer must be canonicalized: {}", pkt.peer);
        assert_eq!(pkt.peer.port(), 7777);
        assert_eq!(&pkt.payload[..], b"dlv");
    }

    #[tokio::test]
    async fn sticky_bytes_after_response_head_are_not_lost() {
        // 服务端把「200 响应」与「第一个数据报帧」粘在同一段发出。
        // 旧实现把残余整包丢弃 → 首个数据报永远等不到。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cipher = Arc::new(CuteBiCipher::new(b"mux-test-key"));
        let c = Arc::clone(&cipher);
        tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else { return };
            let mut acc: Vec<u8> = Vec::new();
            let mut b = [0u8; 512];
            loop {
                let n = s.read(&mut b).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                acc.extend_from_slice(&b[..n]); // 伪装头是明文
                if acc.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            // 造一个入向数据报帧，加密后与 200 响应粘成一包
            let pkt = UdpPacket {
                peer: "203.0.113.9:5000".parse().unwrap(),
                payload: Bytes::from_static(b"early"),
            };
            let mut codec = HttpUdpCodec::new();
            let mut out = BytesMut::new();
            let _ = codec.encode(pkt, &mut out);
            let mut wire = out.to_vec();
            if !c.is_empty() {
                c.crypt_in_place(&mut wire, 0);
            }
            let mut sticky: Vec<u8> =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            sticky.extend_from_slice(&wire);
            let _ = s.write_all(&sticky).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let (tx, mut rx) = mpsc::unbounded_channel::<UdpPacket>();
        let config = test_config(addr);
        let _t = MuxTunnel::open(&config, &cipher, Some(tx)).await.expect("open");

        let got = timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("sticky datagram must be recovered")
            .expect("channel");
        assert_eq!(got.peer.port(), 5000);
        assert_eq!(&got.payload[..], b"early");
    }

    #[tokio::test]
    async fn udp_send_rejects_bad_payload() {
        let (tx, mut req_rx) = mpsc::unbounded_channel::<OutFrame>();
        let _ = &mut req_rx;
        let t = MuxTunnel { req_tx: tx, alive: Arc::new(AtomicBool::new(true)), label: "t".into() };
        // 空载荷与超长载荷都必须拒绝
        assert!(t.udp_send("1.2.3.4:53".parse().unwrap(), b"").is_err());
        let big = vec![0u8; cns_core::protocol::MAX_PAYLOAD_LEN + 1];
        assert!(t.udp_send("1.2.3.4:53".parse().unwrap(), &big).is_err());
    }
}
