//! TCP 隧道多路复用（mux）协议。
//!
//! # 为什么要有
//!
//! 现在每建一条 TCP 会话都要「拨号 + HTTP 伪装头握手」—— 到境外 VPS 是
//! 1 个 RTT，握手再 1 个 RTT，固定 500ms 起步。一条网页连接本身只需要
//! 几十毫秒，全被这两次往返吃掉。
//!
//! 更要命的是短连接：一条流独占一条 TCP 连接，每条连接都要重新经历慢启动，
//! cwnd 从 10 起步，永远涨不上去。实测 28 条存量连接里 25 条吞吐只有
//! 100~120 Kbps，而持续传数据的连接能到 12 Mbps —— 两个数量级的差距
//! 全部来自「每条流一条连接」这个设计。
//!
//! mux 把多条流复用进一条隧道，共享同一个拥塞窗口。
//!
//! # 帧格式
//!
//! ```text
//!  0        1        2                3                4        5        6        7
//! +--------+--------+----------------+----------------+--------+--------+--------+--------+
//! |  type  | flags  |          stream_id (4B)          |        length (2B)        |
//! +--------+--------+----------------+----------------+--------+--------+--------+--------+
//! ```
//!
//! 全部大端序。`length` 是负载字节数，不含 8 字节帧头。
//!
//! # 与密钥流的关系
//!
//! 一条隧道上「客户端 → 服务端」方向所有字节共用一条 XOR 密钥流，反方向同理
//! （见 [`crate::crypto::CuteBiCipher`]）。所以**帧必须被当成一条连续的字节流
//! 加密**，不能逐帧独立加密 —— 那样游标立刻错位。
//!
//! 本模块只负责**明文帧**的编解码。加密由独占 socket 的那一个写任务完成，
//! 这也是协议层不提供任何「多写者」入口的原因。
//!
//! # 没有流控
//!
//! 这里没有 per-stream 接收窗口，也没有拥塞控制。理由：隧道本身是一条 TCP，
//! 底层已经在做窗口管理与拥塞控制；mux 层再叠一套只会引入几千行复杂度，
//! 而收益集中在「多流竞争同一条慢链路」这个特定场景。先要的是「多条流共享
//! 一个拥塞窗口」，不是「精确公平」。真出现快流挤死慢流再补窗口。

use crate::crypto::CuteBiCipher;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::PollSender;

/// 帧头长度：`[type 1B][flags 1B][stream_id 4B][length 2B]`
pub const FRAME_HEADER_LEN: usize = 8;

/// 单帧负载上限。
///
/// 16 KiB：一帧能装下常见的 TLS 记录，又不会让单条流长时间霸占隧道写队列。
/// 同时也是解码时的内存上限 —— 收到声称超过它的长度直接判坏帧，防内存炸弹。
pub const MAX_FRAME_PAYLOAD: usize = 16 * 1024;

/// 客户端用来声明「这条隧道是 mux 会话」的保留目标地址。
///
/// # 为什么用保留目标而不是「首字节 = 0x02」分流
///
/// cns 服务端已经有一套完整的握手解析（读伪装头 → `HandshakeParser::parse`
/// → 按 `SessionType` 分发）。用目标地址做标记，握手流程、`proxy_key`、
/// 加密全都不用改，老客户端照常工作，服务端只在 `parse` 里多一个判定。
///
/// 用「首字节」分流则要求服务端在握手之前先偷看一个字节，会跟
/// `read_until_header_end` 的缓冲逻辑打架。
///
/// `cns-mux` 不含点，不是合法的 DNS 名字，永远不可能被解析到真实主机 ——
/// 不会跟任何真实目标撞车。
pub const MUX_TARGET: &str = "cns-mux:1";

/// `OpenFail` / `Rst` 的错误码。
pub mod code {
    /// 连不上目标（DNS 失败 / 拒绝连接）
    pub const CONNECT_REFUSED: u8 = 1;
    /// 连目标超时
    pub const CONNECT_TIMEOUT: u8 = 2;
    /// 并发流数超限
    pub const LIMIT_EXCEEDED: u8 = 3;
    /// 流被本端取消
    pub const CANCELLED: u8 = 4;
}

/// 帧类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    /// 请求开流，负载为 UTF-8 目标地址（如 `example.com:443`）
    Open = 0x01,
    /// 服务端已连上目标
    OpenOk = 0x02,
    /// 服务端拒绝，负载 `[code 1B][可选说明]`
    OpenFail = 0x03,
    /// 流数据
    Data = 0x04,
    /// 本方向半关闭（不再发数据，仍可收）
    Fin = 0x05,
    /// 中止流，负载 `[code 1B][可选说明]`
    Rst = 0x06,
    /// 保活探测，负载 `[nonce 8B]`
    Ping = 0x07,
    /// 保活回显，负载 `[nonce 8B]`
    Pong = 0x08,
}

impl FrameKind {
    fn from_u8(v: u8) -> io::Result<Self> {
        Ok(match v {
            0x01 => Self::Open,
            0x02 => Self::OpenOk,
            0x03 => Self::OpenFail,
            0x04 => Self::Data,
            0x05 => Self::Fin,
            0x06 => Self::Rst,
            0x07 => Self::Ping,
            0x08 => Self::Pong,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown mux frame type: {other:#04x}"),
                ))
            }
        })
    }
}

/// 一帧。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuxFrame {
    pub kind: FrameKind,
    pub stream_id: u32,
    pub payload: Bytes,
}

impl MuxFrame {
    pub fn new(kind: FrameKind, stream_id: u32, payload: impl Into<Bytes>) -> Self {
        Self { kind, stream_id, payload: payload.into() }
    }

    pub fn open(stream_id: u32, target: &str) -> Self {
        Self::new(FrameKind::Open, stream_id, target.as_bytes().to_vec())
    }

    pub fn open_ok(stream_id: u32) -> Self {
        Self::new(FrameKind::OpenOk, stream_id, Vec::new())
    }

    pub fn open_fail(stream_id: u32, code: u8, msg: &str) -> Self {
        Self::new(FrameKind::OpenFail, stream_id, pack_code_msg(code, msg))
    }

    pub fn data(stream_id: u32, payload: impl Into<Bytes>) -> Self {
        Self::new(FrameKind::Data, stream_id, payload)
    }

    pub fn fin(stream_id: u32) -> Self {
        Self::new(FrameKind::Fin, stream_id, Vec::new())
    }

    pub fn rst(stream_id: u32, code: u8, msg: &str) -> Self {
        Self::new(FrameKind::Rst, stream_id, pack_code_msg(code, msg))
    }

    pub fn ping(nonce: u64) -> Self {
        Self::new(FrameKind::Ping, 0, nonce.to_be_bytes().to_vec())
    }

    pub fn pong(nonce: u64) -> Self {
        Self::new(FrameKind::Pong, 0, nonce.to_be_bytes().to_vec())
    }

    /// `Open` 帧的目标地址。
    pub fn open_target(&self) -> io::Result<&str> {
        std::str::from_utf8(&self.payload)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mux Open target is not UTF-8"))
    }

    /// `OpenFail` / `Rst` 的错误码；负载为空时返回 0。
    pub fn fail_code(&self) -> u8 {
        self.payload.first().copied().unwrap_or(0)
    }

    /// `OpenFail` / `Rst` 的说明文字（可能为空）。
    pub fn fail_msg(&self) -> &str {
        if self.payload.len() <= 1 {
            return "";
        }
        std::str::from_utf8(&self.payload[1..]).unwrap_or("")
    }

    /// `Ping` / `Pong` 的 nonce。
    pub fn nonce(&self) -> u64 {
        if self.payload.len() < 8 {
            return 0;
        }
        u64::from_be_bytes([
            self.payload[0],
            self.payload[1],
            self.payload[2],
            self.payload[3],
            self.payload[4],
            self.payload[5],
            self.payload[6],
            self.payload[7],
        ])
    }
}

fn pack_code_msg(code: u8, msg: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + msg.len());
    v.push(code);
    v.extend_from_slice(msg.as_bytes());
    v
}

/// 帧编解码器。
#[derive(Default, Debug)]
pub struct MuxCodec {
    /// 已丢弃的坏帧计数，便于上层观测（不刷日志）
    pub error_count: u64,
}

impl MuxCodec {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Decoder for MuxCodec {
    type Item = MuxFrame;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if src.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }
        let kind = FrameKind::from_u8(src[0])?;
        // src[1] 是 flags，当前保留恒 0
        let stream_id = u32::from_be_bytes([src[2], src[3], src[4], src[5]]);
        let len = u16::from_be_bytes([src[6], src[7]]) as usize;

        // 【必须校验上限】长度字段是 2 字节，对端声称 65535 时如果不拦，
        // 一次 reserve 就能把内存推高。协议错乱后无法重新同步，直接判坏帧。
        if len > MAX_FRAME_PAYLOAD {
            self.error_count += 1;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("mux frame payload {len} exceeds {MAX_FRAME_PAYLOAD}"),
            ));
        }

        let total = FRAME_HEADER_LEN + len;
        if src.len() < total {
            src.reserve(total - src.len());
            return Ok(None);
        }

        src.advance(FRAME_HEADER_LEN);
        let payload = src.split_to(len).freeze();
        Ok(Some(MuxFrame { kind, stream_id, payload }))
    }
}

impl Encoder<MuxFrame> for MuxCodec {
    type Error = io::Error;

    fn encode(&mut self, item: MuxFrame, dst: &mut BytesMut) -> Result<(), Self::Error> {
        // 超长必须报错而不是 `as u16` 静默截断 —— 截断会污染整条字节流
        if item.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "mux frame payload {} exceeds {MAX_FRAME_PAYLOAD}",
                    item.payload.len()
                ),
            ));
        }
        dst.reserve(FRAME_HEADER_LEN + item.payload.len());
        dst.put_u8(item.kind as u8);
        dst.put_u8(0); // flags，保留
        dst.put_u32(item.stream_id);
        dst.put_u16(item.payload.len() as u16);
        dst.put_slice(&item.payload);
        Ok(())
    }
}

// ============================================================================
//  会话：driver / handle / stream
// ============================================================================

/// 发往 driver 的帧队列容量（帧数）。64 × 16 KiB ≈ 1 MiB 上限。
///
/// 【必须是有界队列】无界队列没有背压：本地 socket 读得比隧道写得快时，
/// 上层 pump 会把整份数据塞进队列，隧道侧还没写完，内存已经涨上去了。
/// 有界队列让 `poll_write` 在队列满时返回 `Pending`，背压自然传回本地 socket。
const FRAME_QUEUE: usize = 64;

/// 建流等待服务端 `OpenOk` / `OpenFail` 的上限。
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(15);

/// 每条流的入向事件队列容量（帧数）。64 × 16 KiB ≈ 1 MiB 上限。
///
/// 【必须是有界的】以前这里是 `unbounded_channel`：driver 收到 `Data` 帧
/// 就无条件 `send`，永不阻塞。而消费端（`pump_one` 的写方向）在本地 App
/// 不读数据时会卡在 `write_all` 上最多 `idle`（这台设备 600 秒）。于是
/// 隧道持续灌入的帧全堆在 channel 里 —— 600 秒 × 隧道吞吐 ≈ 几百 MB，
/// 最终 malloc 返回 NULL，进程 abort（实测 4 小时后 OOM）。
///
/// 有界队列把「本端消费不动」变成显式失败：满了就 Rst 掉这条流，
/// 让对端立刻回收，而不是无声地吃内存。
const STREAM_EVENT_QUEUE: usize = 64;

/// 流事件：driver 投给流的数据/控制。
#[derive(Debug)]
enum StreamEvent {
    Data(Bytes),
    Fin,
    Rst { code: u8, msg: String },
}

/// 服务端收到 `Open` 帧后交给上层的请求。
pub struct OpenRequest {
    pub stream_id: u32,
    pub target: String,
}

/// driver 与上层句柄共享的状态。
struct SessionShared {
    /// 发帧给 driver（有界 → 背压）
    tx: mpsc::Sender<MuxFrame>,
    /// 流表：stream_id → 事件发送端。driver 按它分发入向帧。
    streams: Mutex<HashMap<u32, mpsc::Sender<StreamEvent>>>,
    /// 尚未被上层取走的流接收端（服务端 `take_stream` 消费）
    pending_rx: Mutex<HashMap<u32, mpsc::Receiver<StreamEvent>>>,
    /// 等待 `OpenOk` / `OpenFail` 的客户端建流请求
    pending_opens: Mutex<HashMap<u32, oneshot::Sender<Result<(), (u8, String)>>>>,
    /// 服务端：新流通知（客户端为 None）。
    ///
    /// 包 `Mutex<Option<..>>` 是为了 driver 退出时能把它 `take()` 掉：
    /// `opens.recv()` 要靠所有 sender 释放才返回 `None`，而这个 sender 又
    /// 被 `SessionShared` 持有 —— 不主动清掉，服务端的 `handle_mux` 循环会
    /// 永远挂住，跟着泄漏一个会话名额。
    accept_tx: Mutex<Option<mpsc::UnboundedSender<OpenRequest>>>,
    next_id: AtomicU32,
    alive: AtomicBool,
}

/// 会话句柄。克隆廉价，内部全 `Arc`。
#[derive(Clone)]
pub struct MuxSessionHandle {
    shared: Arc<SessionShared>,
}

impl MuxSessionHandle {
    fn new(
        stream: TcpStream,
        cipher: CuteBiCipher,
        prefill: Vec<u8>,
        idle: Duration,
        accept_tx: Option<mpsc::UnboundedSender<OpenRequest>>,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<MuxFrame>(FRAME_QUEUE);
        let shared = Arc::new(SessionShared {
            tx,
            streams: Mutex::new(HashMap::new()),
            pending_rx: Mutex::new(HashMap::new()),
            pending_opens: Mutex::new(HashMap::new()),
            accept_tx: Mutex::new(accept_tx),
            next_id: AtomicU32::new(1),
            alive: AtomicBool::new(true),
        });
        tokio::spawn(run_driver(stream, cipher, prefill, idle, Arc::clone(&shared), rx));
        Self { shared }
    }

    /// 客户端：发起一条承载多条流的隧道。
    pub fn client(stream: TcpStream, cipher: CuteBiCipher, prefill: Vec<u8>, idle: Duration) -> Self {
        Self::new(stream, cipher, prefill, idle, None)
    }

    /// 服务端：接受一条 mux 隧道，返回句柄与 `Open` 请求流。
    pub fn server(
        stream: TcpStream,
        cipher: CuteBiCipher,
        prefill: Vec<u8>,
        idle: Duration,
    ) -> (Self, mpsc::UnboundedReceiver<OpenRequest>) {
        let (tx, rx) = mpsc::unbounded_channel::<OpenRequest>();
        (Self::new(stream, cipher, prefill, idle, Some(tx)), rx)
    }

    pub fn is_alive(&self) -> bool {
        self.shared.alive.load(Ordering::Acquire)
    }

    /// 主动作废会话：driver 会随发送端释放而收尾。
    pub fn close(&self) {
        self.shared.alive.store(false, Ordering::Release);
    }

    /// 客户端：开一条流并等对端确认。
    ///
    /// 失败（`OpenFail`）返回 `ConnectionRefused`，负载里带上对端给的错误码与说明。
    pub async fn open_stream(&self, target: &str) -> io::Result<MuxStream> {
        if !self.is_alive() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "mux session is dead"));
        }
        let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
        // stream_id 0 保留给控制帧；回绕到 0 时跳过。
        let id = if id == 0 {
            self.shared.next_id.fetch_add(1, Ordering::Relaxed)
        } else {
            id
        };

        let (ev_tx, ev_rx) = mpsc::channel::<StreamEvent>(STREAM_EVENT_QUEUE);
        let (ack_tx, ack_rx) = oneshot::channel();
        {
            let Ok(mut s) = self.shared.streams.lock() else {
                return Err(io::Error::other("mux stream table poisoned"));
            };
            s.insert(id, ev_tx);
        }
        {
            let Ok(mut p) = self.shared.pending_opens.lock() else {
                return Err(io::Error::other("mux open table poisoned"));
            };
            p.insert(id, ack_tx);
        }

        // 先把帧发出去再等应答；发送失败要清理两张表
        if let Err(e) = self.shared.tx.send(MuxFrame::open(id, target)).await {
            self.forget_stream(id);
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, format!("mux session gone: {e}")));
        }

        match timeout(OPEN_TIMEOUT, ack_rx).await {
            Ok(Ok(Ok(()))) => Ok(MuxStream::new(id, Arc::clone(&self.shared), ev_rx)),
            Ok(Ok(Err((code, msg)))) => {
                self.forget_stream(id);
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("mux open {target} rejected (code={code}): {msg}"),
                ))
            }
            Ok(Err(_)) => {
                self.forget_stream(id);
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux session closed while opening"))
            }
            Err(_) => {
                self.forget_stream(id);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("mux open {target} timed out after {OPEN_TIMEOUT:?}"),
                ))
            }
        }
    }

    /// 服务端：确认某条流已连上目标。
    pub async fn open_ok(&self, stream_id: u32) -> io::Result<()> {
        self.shared
            .tx
            .send(MuxFrame::open_ok(stream_id))
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("mux session gone: {e}")))
    }

    /// 服务端：拒绝某条流。
    pub async fn open_fail(&self, stream_id: u32, code: u8, msg: &str) -> io::Result<()> {
        self.forget_stream(stream_id);
        self.shared
            .tx
            .send(MuxFrame::open_fail(stream_id, code, msg))
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("mux session gone: {e}")))
    }

    /// 服务端：把 driver 已建好的流交给上层。
    pub fn take_stream(&self, stream_id: u32) -> Option<MuxStream> {
        let rx = self.shared.pending_rx.lock().ok()?.remove(&stream_id)?;
        Some(MuxStream::new(stream_id, Arc::clone(&self.shared), rx))
    }

    fn forget_stream(&self, id: u32) {
        if let Ok(mut s) = self.shared.streams.lock() {
            s.remove(&id);
        }
        if let Ok(mut p) = self.shared.pending_rx.lock() {
            p.remove(&id);
        }
        if let Ok(mut o) = self.shared.pending_opens.lock() {
            o.remove(&id);
        }
    }
}

/// 一条复用流，实现 `AsyncRead + AsyncWrite`，可直接交给 `pump_bidirectional`。
pub struct MuxStream {
    stream_id: u32,
    shared: Arc<SessionShared>,
    /// 写端：tokio 的 `Sender` 没有 `poll_reserve`，包一层 `PollSender` 才能
    /// 在 `poll_write` 里做真正的背压等待。
    ///
    /// 外面再包一层 `Mutex` 是为了 `Sync`：`pump_bidirectional` 要求流是
    /// `Send + Sync`，而 `PollSender` 内部含 `OwnedPermit`，不保证是 `Sync`。
    /// 读写都在 `&mut self` 上做，用 `get_mut()` 取，不会真的上锁。
    tx: Mutex<PollSender<MuxFrame>>,
    /// 仅用于 Drop 时的「未正常关闭」通知（`PollSender` 拿不到同步 try_send）
    drop_tx: mpsc::Sender<MuxFrame>,
    /// `Receiver` 不是 `Sync`，而 `pump_bidirectional` 要求流是 `Send + Sync`。
    /// 包一层 `Mutex` 即可满足 —— 读写都走 `&mut self`，用 `get_mut()` 拿，
    /// 不会真的上锁。
    rx: Mutex<mpsc::Receiver<StreamEvent>>,
    pending: Bytes,
    read_done: bool,
    write_done: bool,
}

impl MuxStream {
    fn new(
        stream_id: u32,
        shared: Arc<SessionShared>,
        rx: mpsc::Receiver<StreamEvent>,
    ) -> Self {
        let sender = shared.tx.clone();
        Self {
            stream_id,
            shared,
            tx: Mutex::new(PollSender::new(sender.clone())),
            drop_tx: sender,
            rx: Mutex::new(rx),
            pending: Bytes::new(),
            read_done: false,
            write_done: false,
        }
    }

    pub fn id(&self) -> u32 {
        self.stream_id
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if !me.pending.is_empty() {
                let n = buf.remaining().min(me.pending.len());
                buf.put_slice(&me.pending[..n]);
                me.pending.advance(n);
                return Poll::Ready(Ok(()));
            }
            if me.read_done {
                return Poll::Ready(Ok(())); // EOF
            }
            let Ok(rx) = me.rx.get_mut() else {
                me.read_done = true;
                return Poll::Ready(Err(io::Error::other("mux stream rx poisoned")));
            };
            match rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    // driver 已退出：本方向再不会有数据
                    me.read_done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamEvent::Data(d))) => {
                    if d.is_empty() {
                        continue;
                    }
                    me.pending = d;
                }
                Poll::Ready(Some(StreamEvent::Fin)) => {
                    me.read_done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamEvent::Rst { code, msg })) => {
                    me.read_done = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("mux stream reset (code={code}): {msg}"),
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.write_done {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream write after shutdown",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 一帧最多 MAX_FRAME_PAYLOAD；剩下的由调用方（write_all）再来一轮。
        let n = buf.len().min(MAX_FRAME_PAYLOAD);
        let frame = MuxFrame::data(me.stream_id, Bytes::copy_from_slice(&buf[..n]));
        let Ok(tx) = me.tx.get_mut() else {
            me.write_done = true;
            return Poll::Ready(Err(io::Error::other("mux stream tx poisoned")));
        };
        // 【必须先 reserve 再 send】tokio 的 `Sender` 只提供 async 版 reserve，
        // 在 `poll_write` 里等不了；`PollSender` 就是为此存在的。
        match tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                me.write_done = true;
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux session gone")))
            }
            Poll::Ready(Ok(())) => match tx.send_item(frame) {
                Ok(()) => Poll::Ready(Ok(n)),
                Err(_) => {
                    me.write_done = true;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mux session gone",
                    )))
                }
            },
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 帧一进队列就由 driver 负责写出，本层没有待刷缓冲。
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.write_done {
            return Poll::Ready(Ok(()));
        }
        let Ok(tx) = me.tx.get_mut() else {
            me.write_done = true;
            return Poll::Ready(Ok(()));
        };
        match tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                me.write_done = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(())) => {
                let _ = tx.send_item(MuxFrame::fin(me.stream_id));
                me.write_done = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        // 没正常 shutdown 就被丢弃 = 上层中断了这条流，必须让对端立刻回收，
        // 否则对端的 pump 要等 idle 超时才释放 fd。
        if !self.write_done {
            let _ = self.drop_tx.try_send(MuxFrame::rst(
                self.stream_id,
                code::CANCELLED,
                "dropped",
            ));
        }
        if let Ok(mut s) = self.shared.streams.lock() {
            s.remove(&self.stream_id);
        }
        if let Ok(mut p) = self.shared.pending_rx.lock() {
            p.remove(&self.stream_id);
        }
    }
}

/// 独占 socket 的读写任务。
///
/// 一条隧道上两个方向各有一条 XOR 密钥流，游标按**字节位置**连续推进。
/// 所以这里必须是唯一读者、唯一写者 —— 上层只通过 channel 交帧，
/// 绝不直接碰 socket。
async fn run_driver(
    stream: TcpStream,
    cipher: CuteBiCipher,
    prefill: Vec<u8>,
    idle: Duration,
    shared: Arc<SessionShared>,
    mut req_rx: mpsc::Receiver<MuxFrame>,
) {
    let (mut reader, mut writer) = stream.into_split();
    let mut out_sub = 0usize;
    let mut in_sub = 0usize;
    let mut decode_buf = BytesMut::with_capacity(MAX_FRAME_PAYLOAD * 2);
    let mut tmp = vec![0u8; MAX_FRAME_PAYLOAD];

    // 握手响应之后的粘包是密文，按本方向游标 0 解密后直接进解码缓冲。
    if !prefill.is_empty() {
        let mut chunk = prefill;
        if !cipher.is_empty() {
            in_sub = cipher.crypt_in_place(&mut chunk, in_sub);
        }
        decode_buf.extend_from_slice(&chunk);
    }

    loop {
        // 1. 先把缓冲里已完整的帧分发干净
        if !dispatch_frames(&mut decode_buf, &shared) {
            break;
        }

        // 2. 读写并行推进
        tokio::select! {
            maybe = req_rx.recv() => {
                let Some(first) = maybe else {
                    break; // 所有发送端都已释放
                };
                // 批量打包：把队列里已有的帧一起编码成一块再写。
                // 每帧一次 write_all 会把 syscall 放大到每帧一次，批量后
                // 一帧的边际成本只剩编码。
                let mut out = BytesMut::with_capacity(MAX_FRAME_PAYLOAD * 2);
                let mut codec = MuxCodec::new();
                if codec.encode(first, &mut out).is_err() {
                    break;
                }
                while let Ok(f) = req_rx.try_recv() {
                    if codec.encode(f, &mut out).is_err() {
                        break;
                    }
                    if out.len() >= MAX_FRAME_PAYLOAD * 4 {
                        break;
                    }
                }
                if !cipher.is_empty() {
                    out_sub = cipher.crypt_in_place(&mut out[..], out_sub);
                }
                match timeout(idle, async {
                    writer.write_all(&out).await?;
                    writer.flush().await
                })
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::debug!("mux driver write failed: {e}");
                        break;
                    }
                    Err(_) => {
                        tracing::debug!("mux driver write timed out");
                        break;
                    }
                }
            }

            res = timeout(idle, reader.read(&mut tmp)) => {
                match res {
                    Ok(Ok(0)) => break, // 对端关闭
                    Ok(Ok(n)) => {
                        let mut chunk = tmp[..n].to_vec();
                        if !cipher.is_empty() {
                            in_sub = cipher.crypt_in_place(&mut chunk, in_sub);
                        }
                        decode_buf.extend_from_slice(&chunk);
                    }
                    Ok(Err(e)) => {
                        tracing::debug!("mux driver read failed: {e}");
                        break;
                    }
                    Err(_) => {
                        tracing::debug!("mux driver idle > {idle:?}, closing");
                        break;
                    }
                }
            }
        }
    }

    // 退出：让所有等待者立刻看到会话已死
    shared.alive.store(false, Ordering::Release);
    // 【必须清掉新流通知的 sender】`opens.recv()` 要靠所有 sender 释放才
    // 返回 None；不清掉的话服务端 `handle_mux` 的循环会永远挂住。
    if let Ok(mut g) = shared.accept_tx.lock() {
        *g = None;
    }
    let waiting: Vec<(u32, oneshot::Sender<Result<(), (u8, String)>>)> = shared
        .pending_opens
        .lock()
        .map(|mut m| m.drain().collect())
        .unwrap_or_default();
    for (_, tx) in waiting {
        let _ = tx.send(Err((code::CANCELLED, "session closed".to_string())));
    }
}

/// 分发解码缓冲里已完整的帧；返回 `false` 表示遇到坏帧、会话该终止。
fn dispatch_frames(buf: &mut BytesMut, shared: &SessionShared) -> bool {
    let mut codec = MuxCodec::new();
    loop {
        match codec.decode(buf) {
            Ok(Some(frame)) => handle_frame(frame, shared),
            Ok(None) => return true,
            Err(e) => {
                tracing::debug!("mux frame corrupt ({e}), ending session");
                return false;
            }
        }
    }
}

fn handle_frame(frame: MuxFrame, shared: &SessionShared) {
    match frame.kind {
        FrameKind::Data | FrameKind::Fin | FrameKind::Rst => {
            let id = frame.stream_id;
            let ev = match frame.kind {
                FrameKind::Data => StreamEvent::Data(frame.payload),
                FrameKind::Fin => StreamEvent::Fin,
                _ => StreamEvent::Rst {
                    code: frame.fail_code(),
                    msg: frame.fail_msg().to_string(),
                },
            };
            let removed = matches!(frame.kind, FrameKind::Rst);
            let mut overflow = false;
            let sent = match shared.streams.lock() {
                Ok(m) => match m.get(&id) {
                    Some(tx) => match tx.try_send(ev) {
                        Ok(()) => true,
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            overflow = true;
                            false
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => false,
                    },
                    None => false,
                },
                Err(_) => false,
            };
            if overflow {
                // 本端消费不动（App 不读 / 目标端不写），继续堆就是 OOM。
                // 通知对端立刻回收这条流，本端随后从表里摘掉（接收端随之 EOF）。
                let _ = shared.tx.try_send(MuxFrame::rst(
                    id,
                    code::LIMIT_EXCEEDED,
                    "stream queue overflow",
                ));
            }
            if removed || !sent {
                // 对端已经不要这条流了（或本地表里没有），清理掉避免表无限增长
                if let Ok(mut m) = shared.streams.lock() {
                    m.remove(&id);
                }
                if let Ok(mut p) = shared.pending_rx.lock() {
                    p.remove(&id);
                }
            }
        }
        FrameKind::OpenOk => {
            if let Some(tx) = shared.pending_opens.lock().ok().and_then(|mut m| m.remove(&frame.stream_id))
            {
                let _ = tx.send(Ok(()));
            }
        }
        FrameKind::OpenFail => {
            let code = frame.fail_code();
            let msg = frame.fail_msg().to_string();
            if let Some(tx) = shared.pending_opens.lock().ok().and_then(|mut m| m.remove(&frame.stream_id))
            {
                let _ = tx.send(Err((code, msg)));
            }
            if let Ok(mut m) = shared.streams.lock() {
                m.remove(&frame.stream_id);
            }
            if let Ok(mut p) = shared.pending_rx.lock() {
                p.remove(&frame.stream_id);
            }
        }
        FrameKind::Open => {
            let id = frame.stream_id;
            let Ok(target) = frame.open_target() else {
                let _ = shared.tx.try_send(MuxFrame::open_fail(id, code::CONNECT_REFUSED, "bad target"));
                return;
            };
            let target = target.to_string();
            let (ev_tx, ev_rx) = mpsc::channel::<StreamEvent>(STREAM_EVENT_QUEUE);
            if let Ok(mut m) = shared.streams.lock() {
                m.insert(id, ev_tx);
            }
            if let Ok(mut p) = shared.pending_rx.lock() {
                p.insert(id, ev_rx);
            }
            let accepted = shared
                .accept_tx
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|tx| tx.send(OpenRequest { stream_id: id, target }).is_ok()));
            match accepted {
                Some(true) => {}
                Some(false) => {
                    // 上层已经走了，没人会处理这条流
                    if let Ok(mut m) = shared.streams.lock() {
                        m.remove(&id);
                    }
                    if let Ok(mut p) = shared.pending_rx.lock() {
                        p.remove(&id);
                    }
                }
                None => {
                    // 客户端不该收到 Open 帧
                    tracing::debug!("mux client received Open frame, ignoring");
                }
            }
        }
        FrameKind::Ping => {
            let _ = shared.tx.try_send(MuxFrame::pong(frame.nonce()));
        }
        FrameKind::Pong => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_every_kind() {
        let mut codec = MuxCodec::new();
        let frames = vec![
            MuxFrame::open(1, "example.com:443"),
            MuxFrame::open_ok(1),
            MuxFrame::open_fail(1, code::CONNECT_REFUSED, "no route"),
            MuxFrame::data(7, Bytes::from_static(b"hello")),
            MuxFrame::fin(7),
            MuxFrame::rst(7, code::CANCELLED, "dropped"),
            MuxFrame::ping(0x0102030405060708),
            MuxFrame::pong(0x0102030405060708),
        ];
        let mut buf = BytesMut::new();
        for f in &frames {
            codec.encode(f.clone(), &mut buf).unwrap();
        }
        for f in &frames {
            let got = codec.decode(&mut buf).unwrap().unwrap();
            assert_eq!(&got, f);
        }
        assert!(buf.is_empty());
    }

    #[test]
    fn decode_waits_for_complete_frame() {
        let mut codec = MuxCodec::new();
        let mut buf = BytesMut::new();
        codec.encode(MuxFrame::data(3, Bytes::from_static(b"abcdef")), &mut buf).unwrap();
        let full = buf.clone();
        // 逐字节喂入：除最后一个字节外都应判「还没收齐」
        for keep in 0..full.len() {
            let mut partial = BytesMut::from(&full[..keep]);
            assert!(
                codec.decode(&mut partial).unwrap().is_none(),
                "keep={keep} 应判为不完整"
            );
        }
    }

    #[test]
    fn decode_rejects_oversized_payload() {
        let mut codec = MuxCodec::new();
        // 声称 60000 字节负载（超过 MAX_FRAME_PAYLOAD）
        let mut buf = BytesMut::new();
        buf.put_u8(FrameKind::Data as u8);
        buf.put_u8(0);
        buf.put_u32(1);
        buf.put_u16(60000);
        let err = codec.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(codec.error_count, 1);
    }

    #[test]
    fn decode_rejects_unknown_type() {
        let mut codec = MuxCodec::new();
        let mut buf = BytesMut::from(&[0x7f, 0, 0, 0, 0, 1, 0, 0][..]);
        let err = codec.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn encode_rejects_oversized_payload() {
        let mut codec = MuxCodec::new();
        let mut buf = BytesMut::new();
        let big = Bytes::from(vec![0u8; MAX_FRAME_PAYLOAD + 1]);
        assert!(codec.encode(MuxFrame::data(1, big), &mut buf).is_err());

        // 边界内必须成功
        let ok = Bytes::from(vec![0u8; MAX_FRAME_PAYLOAD]);
        codec.encode(MuxFrame::data(1, ok), &mut buf).unwrap();
        assert_eq!(buf.len(), FRAME_HEADER_LEN + MAX_FRAME_PAYLOAD);
    }

    #[test]
    fn fail_code_and_msg_roundtrip() {
        let f = MuxFrame::open_fail(9, code::CONNECT_TIMEOUT, "dial timed out");
        assert_eq!(f.fail_code(), code::CONNECT_TIMEOUT);
        assert_eq!(f.fail_msg(), "dial timed out");

        // 只有 code 没有说明也必须能读
        let bare = MuxFrame::open_fail(9, code::LIMIT_EXCEEDED, "");
        assert_eq!(bare.fail_code(), code::LIMIT_EXCEEDED);
        assert_eq!(bare.fail_msg(), "");
    }

    #[test]
    fn open_target_is_utf8_checked() {
        let ok = MuxFrame::open(1, "1.2.3.4:443");
        assert_eq!(ok.open_target().unwrap(), "1.2.3.4:443");

        let bad = MuxFrame::new(FrameKind::Open, 1, vec![0xff, 0xfe]);
        assert!(bad.open_target().is_err());
    }

    #[test]
    fn nonce_roundtrip() {
        let n = 0xdeadbeefcafebabeu64;
        assert_eq!(MuxFrame::ping(n).nonce(), n);
        assert_eq!(MuxFrame::pong(n).nonce(), n);
        // 负载不足 8 字节时返回 0 而不是 panic
        assert_eq!(MuxFrame::new(FrameKind::Ping, 0, vec![1, 2]).nonce(), 0);
    }

    #[test]
    fn multiple_frames_in_one_buffer() {
        let mut codec = MuxCodec::new();
        let mut buf = BytesMut::new();
        codec.encode(MuxFrame::data(1, Bytes::from_static(b"a")), &mut buf).unwrap();
        codec.encode(MuxFrame::data(2, Bytes::from_static(b"bb")), &mut buf).unwrap();
        codec.encode(MuxFrame::fin(1), &mut buf).unwrap();

        assert_eq!(codec.decode(&mut buf).unwrap().unwrap().payload.as_ref(), b"a");
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap().payload.as_ref(), b"bb");
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap().kind, FrameKind::Fin);
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    /// 流的事件队列满了必须 Rst 掉这条流，不能无声地无限堆积。
    ///
    /// 以前是 `unbounded_channel`：消费端卡在 `write_all`（最长 `idle`）
    /// 时 driver 照旧往里塞，实测 4 小时堆到 malloc 失败、进程 abort。
    #[test]
    fn stream_queue_overflow_resets_instead_of_growing() {
        let (tx, mut rx) = mpsc::channel::<MuxFrame>(8);
        let shared = SessionShared {
            tx,
            streams: Mutex::new(HashMap::new()),
            pending_rx: Mutex::new(HashMap::new()),
            pending_opens: Mutex::new(HashMap::new()),
            accept_tx: Mutex::new(None),
            next_id: AtomicU32::new(1),
            alive: AtomicBool::new(true),
        };
        let (ev_tx, _ev_rx) = mpsc::channel::<StreamEvent>(2);
        shared.streams.lock().unwrap().insert(7, ev_tx);

        // 前两帧刚好塞满队列
        handle_frame(MuxFrame::data(7, Bytes::from_static(b"a")), &shared);
        handle_frame(MuxFrame::data(7, Bytes::from_static(b"b")), &shared);
        // 第三帧队列已满：必须 Rst 并摘掉这条流
        handle_frame(MuxFrame::data(7, Bytes::from_static(b"c")), &shared);

        let f = rx.try_recv().expect("队列溢出应发出 Rst");
        assert_eq!(f.kind, FrameKind::Rst);
        assert_eq!(f.stream_id, 7);
        assert_eq!(f.fail_code(), code::LIMIT_EXCEEDED);
        assert!(
            shared.streams.lock().unwrap().get(&7).is_none(),
            "溢出的流必须从表里摘掉，否则表会无限增长"
        );
    }
}
