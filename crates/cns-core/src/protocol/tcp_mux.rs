//! TCP 隧道多路复用（基于 yamux）。
//!
//! # 为什么换 yamux
//!
//! 自研 mux 的流控是「有界 channel + 满了就 Rst」，那是**错误恢复**不是
//! **背压**。接收端不读时数据仍然堆在 channel 里，实测 4 小时堆到 malloc
//! 失败、进程 abort（tombstone: SIGABRT）。
//!
//! yamux（HashiCorp 规范，rust-libp2p 的成熟实现）用**每流接收窗口**做真背压：
//! 接收方不读 → 窗口耗尽 → 发送方自动停。数据不会堆在任何地方。
//!
//! # 我们只保留两件自己写的东西
//!
//! 1. **目标地址前置**：yamux 的流是「开流 → 传字节」，没有「开流时指定
//!    目标」的概念。所以每条流开头加一段应用层前言。
//! 2. **XOR 混淆适配器**：[`XorStream`] 把 `CuteBiCipher` 的连续密钥流包成
//!    `futures_io::AsyncRead/AsyncWrite`，喂给 yamux 的 `Connection`。
//!
//! # 流内前置协议
//!
//! ```text
//! 客户端 → 服务端： [u16 BE len][target utf8]              （host:port）
//! 服务端 → 客户端： [u8 ok][u8 code][u16 BE len][msg utf8]
//! ```
//!
//! 服务端拿到 target 才去拨号，拨通回 `ok=1`，失败回 `ok=0` + 错误码与说明 ——
//! 客户端因此仍能拿到「目标连不上 / 被限制 / 超时」的准确原因，而不是笼统的
//! 「流被重置」。
//!
//! # 帧格式
//!
//! 由 yamux 定义（12 字节帧头，Data/WindowUpdate/Ping/GoAway 四种帧），
//! 不再是自研的 8 字节帧头。

use crate::crypto::CuteBiCipher;
use futures_io::{AsyncRead as FuturesAsyncRead, AsyncWrite as FuturesAsyncWrite};
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};
use tracing::debug;

/// 客户端用来声明「这条隧道是 mux 会话」的保留目标地址。
///
/// 用目标地址做标记而不是「首字节分流」：服务端已有完整的握手解析
/// （读伪装头 → `HandshakeParser::parse` → 按 `SessionType` 分发），
/// 老客户端照常工作，服务端只在 `parse` 里多一个判定。
///
/// `cns-mux` 不含点，不是合法 DNS 名字，永远不会跟真实目标撞车。
pub const MUX_TARGET: &str = "cns-mux:1";

/// 开流（含服务端拨号）的等待上限。
///
/// 服务端的 `STREAM_CONNECT_TIMEOUT`（10 s）必须小于它，否则客户端只会拿到
/// 笼统的「开流超时」，分不清是目标连不上还是隧道坏了。
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(15);

/// 服务端回给客户端的错误码。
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

/// 目标地址长度上限。`host:port` 撑死几十字节，512 足够且能挡住畸形输入。
const MAX_TARGET_LEN: usize = 512;

/// 一条隧道允许的并发流上限（与 `cns-server` 共用同一份常量）。
const MAX_STREAMS: usize = crate::protocol::limits::MAX_MUX_STREAMS;

/// 会话级接收窗口上限。
///
/// 这是**上限**不是预分配：每流窗口从 256 KiB 起步、按 BDP 自动增长，
/// 只有真的在读的流才会把窗口撑大。
///
/// 【必须显著大于 `256 KiB * MAX_STREAMS`】yamux 的自动调优按
/// `max_connection_receive_window - max_num_streams * DEFAULT_CREDIT` 算每流
/// 可增长空间（`flow_control.rs` 的 `next_window_update`）。若两者相等，这个
/// 差值就是 0，每流窗口被锁死在 256 KiB 永不增长 —— 实测 RTT 260ms 时单流
/// 吞吐被钉在 128 KiB/RTT ≈ 500 KB/s，四并发能线性放大到 1.2 MB/s，正是
/// 「速率上不去、只在几百 KB 徘徊」的原因。
///
/// 取 256 MiB：留出 192 MiB 增长空间，够 256 条流各自涨到约 768 KiB。
const MAX_CONNECTION_WINDOW: usize = 256 * 1024 * 1024;

// ============================================================================
//  XOR 适配器
// ============================================================================

/// 把 `CuteBiCipher` 的连续密钥流包成 `futures_io::AsyncRead/AsyncWrite`。
///
/// # 为什么必须唯一读写者
///
/// 一条隧道上「客户端 → 服务端」方向所有字节共用一条 XOR 密钥流，游标按
/// **字节位置**连续推进。所以读写各自只能有一个游标持有者 —— yamux 的
/// `Connection` 独占整个 `T`，正好满足这个约束。
struct XorStream {
    inner: TcpStream,
    cipher: CuteBiCipher,
    /// 入向密钥流游标（对端 → 本端 方向）
    read_sub: usize,
    /// 出向密钥流游标（本端 → 对端 方向）
    write_sub: usize,
    /// 握手响应之后粘在同一 TCP 段里的密文，已按游标 0 解密，先于 socket 读出
    prefill: Vec<u8>,
    prefill_pos: usize,
    /// `poll_write` 的加密暂存区（避免每次写都分配）
    scratch: Vec<u8>,
}

impl XorStream {
    fn new(stream: TcpStream, cipher: CuteBiCipher, prefill: Vec<u8>) -> Self {
        let mut p = prefill;
        let mut read_sub = 0usize;
        if !cipher.is_empty() && !p.is_empty() {
            read_sub = cipher.crypt_in_place(&mut p, 0);
        }
        Self {
            inner: stream,
            cipher,
            read_sub,
            write_sub: 0,
            prefill: p,
            prefill_pos: 0,
            scratch: Vec::new(),
        }
    }
}

impl FuturesAsyncRead for XorStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        // 握手粘包优先：它属于本方向密钥流的开头，必须先吐出去
        if me.prefill_pos < me.prefill.len() {
            let n = buf.len().min(me.prefill.len() - me.prefill_pos);
            buf[..n].copy_from_slice(&me.prefill[me.prefill_pos..me.prefill_pos + n]);
            me.prefill_pos += n;
            return Poll::Ready(Ok(n));
        }
        let mut rb = ReadBuf::new(buf);
        match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n > 0 && !me.cipher.is_empty() {
                    me.read_sub = me.cipher.crypt_in_place(&mut buf[..n], me.read_sub);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl FuturesAsyncWrite for XorStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        me.scratch.clear();
        me.scratch.extend_from_slice(buf);
        if !me.cipher.is_empty() {
            me.cipher.crypt_in_place(&mut me.scratch, me.write_sub);
        }
        match Pin::new(&mut me.inner).poll_write(cx, &me.scratch) {
            Poll::Ready(Ok(n)) => {
                // 只按**实际写出的字节数**推进游标：没写出去的字节下一次
                // 会从更新后的游标重新加密，不会错位。
                if n > 0 && !me.cipher.is_empty() {
                    me.write_sub = (me.write_sub + n) % me.cipher.key_len();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ============================================================================
//  流内前置协议
// ============================================================================

/// 客户端：在流开头写上目标地址。
pub async fn write_preamble<S>(stream: &mut S, target: &str) -> io::Result<()>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    if target.is_empty() || target.len() > MAX_TARGET_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mux target length {} out of range", target.len()),
        ));
    }
    let mut buf = Vec::with_capacity(2 + target.len());
    buf.extend_from_slice(&(target.len() as u16).to_be_bytes());
    buf.extend_from_slice(target.as_bytes());
    stream.write_all(&buf).await
}

/// 服务端：读客户端写在流开头的目标地址。
pub async fn read_preamble<S>(stream: &mut S) -> io::Result<String>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_TARGET_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("mux target length {len} out of range"),
        ));
    }
    let mut t = vec![0u8; len];
    stream.read_exact(&mut t).await?;
    String::from_utf8(t)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mux target is not UTF-8"))
}

/// 服务端：回开流结果。`ok=false` 时带上错误码与说明。
pub async fn write_status<S>(
    stream: &mut S,
    ok: bool,
    code: u8,
    msg: &str,
) -> io::Result<()>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    let msg = &msg.as_bytes()[..msg.len().min(u16::MAX as usize)];
    let mut buf = Vec::with_capacity(4 + msg.len());
    buf.push(u8::from(ok));
    buf.push(code);
    buf.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    buf.extend_from_slice(msg);
    stream.write_all(&buf).await
}

/// 客户端：读服务端回的开流结果。
pub async fn read_status<S>(stream: &mut S) -> io::Result<Result<(), (u8, String)>>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let ok = head[0] != 0;
    let code = head[1];
    let len = u16::from_be_bytes([head[2], head[3]]) as usize;
    let mut msg = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut msg).await?;
    }
    if ok {
        return Ok(Ok(()));
    }
    Ok(Err((code, String::from_utf8_lossy(&msg).to_string())))
}

// ============================================================================
//  会话
// ============================================================================

/// 一条复用流，实现 tokio 的 `AsyncRead + AsyncWrite`，可直接交给
/// `pump_bidirectional`。
pub struct MuxStream {
    inner: Compat<yamux::Stream>,
}

impl MuxStream {
    fn new(stream: yamux::Stream) -> Self {
        Self { inner: stream.compat() }
    }

    /// 拆分为读/写半部交给 `pump_split`：只在拆分时拆一次内部 Compat，之后每次
    /// poll_read / poll_write 不再经过 `tokio::io::split` 外层的 `Arc<Mutex>` 锁。
    pub fn into_split(
        self,
    ) -> (
        tokio::io::ReadHalf<Compat<yamux::Stream>>,
        tokio::io::WriteHalf<Compat<yamux::Stream>>,
    ) {
        tokio::io::split(self.inner)
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

enum Command {
    Open { reply: oneshot::Sender<io::Result<yamux::Stream>> },
    Shutdown,
}

struct SessionInner {
    cmd_tx: mpsc::Sender<Command>,
    alive: Arc<AtomicBool>,
    /// 服务端专用：driver 收到的入向流。客户端为 `None`。
    inbound: Option<tokio::sync::Mutex<mpsc::Receiver<io::Result<yamux::Stream>>>>,
}

/// 会话句柄。克隆廉价，内部全 `Arc`。
#[derive(Clone)]
pub struct MuxSessionHandle {
    inner: Arc<SessionInner>,
}

impl MuxSessionHandle {
    fn config() -> yamux::Config {
        let mut cfg = yamux::Config::default();
        cfg.set_max_num_streams(MAX_STREAMS);
        cfg.set_max_connection_receive_window(Some(MAX_CONNECTION_WINDOW));
        cfg
    }

    /// 客户端：发起一条承载多条流的隧道。
    pub fn client(stream: TcpStream, cipher: CuteBiCipher, prefill: Vec<u8>) -> Self {
        let io = XorStream::new(stream, cipher, prefill);
        let conn = yamux::Connection::new(io, Self::config(), yamux::Mode::Client);
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(8);
        let alive = Arc::new(AtomicBool::new(true));
        tokio::spawn(client_driver(conn, cmd_rx, Arc::clone(&alive)));
        Self {
            inner: Arc::new(SessionInner { cmd_tx, alive, inbound: None }),
        }
    }

    /// 服务端：接受一条 mux 隧道。
    pub fn server(stream: TcpStream, cipher: CuteBiCipher, prefill: Vec<u8>) -> Self {
        let io = XorStream::new(stream, cipher, prefill);
        let conn = yamux::Connection::new(io, Self::config(), yamux::Mode::Server);
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(8);
        let (inbound_tx, inbound_rx) = mpsc::channel::<io::Result<yamux::Stream>>(64);
        let alive = Arc::new(AtomicBool::new(true));
        tokio::spawn(server_driver(conn, inbound_tx, cmd_rx, Arc::clone(&alive)));
        Self {
            inner: Arc::new(SessionInner {
                cmd_tx,
                alive,
                inbound: Some(tokio::sync::Mutex::new(inbound_rx)),
            }),
        }
    }

    pub fn is_alive(&self) -> bool {
        self.inner.alive.load(Ordering::Acquire)
    }

    /// 主动作废会话。
    pub fn close(&self) {
        self.inner.alive.store(false, Ordering::Release);
        let _ = self.inner.cmd_tx.try_send(Command::Shutdown);
    }

    /// 客户端：开一条流到 `target`（`host:port`）。
    ///
    /// 开流 → 写目标前言 → 等对端回状态。状态为拒绝时返回
    /// `ConnectionRefused`，负载里带上对端给的错误码与说明。
    pub async fn open_stream(&self, target: &str) -> io::Result<MuxStream> {
        if !self.is_alive() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "mux session is dead"));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .cmd_tx
            .send(Command::Open { reply: reply_tx })
            .await
            .map_err(|e| {
                io::Error::new(io::ErrorKind::BrokenPipe, format!("mux session gone: {e}"))
            })?;

        let raw = match timeout(OPEN_TIMEOUT, reply_rx).await {
            Ok(Ok(Ok(s))) => s,
            Ok(Ok(Err(e))) => return Err(e),
            Ok(Err(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux session closed while opening",
                ))
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("mux open {target} timed out after {OPEN_TIMEOUT:?}"),
                ))
            }
        };

        let mut stream = MuxStream::new(raw);
        // 写前言 + 等状态共用一个超时窗口：两段各算 15 秒的话最坏要等 30 秒，
        // 而服务端连目标的上限本来就是 10 秒，没必要给双倍。
        let wait_status = async {
            write_preamble(&mut stream, target).await?;
            read_status(&mut stream).await
        };
        match timeout(OPEN_TIMEOUT, wait_status).await {
            Ok(Ok(Ok(()))) => Ok(stream),
            Ok(Ok(Err((code, msg)))) => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("mux open {target} rejected (code={code}): {msg}"),
            )),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("mux open {target} status timed out after {OPEN_TIMEOUT:?}"),
            )),
        }
    }

    /// 服务端：取一条客户端开进来的流。隧道关闭时返回 `None`。
    ///
    /// 返回的流尚未读目标前言 —— 调用方用 [`read_preamble`] 取目标，拨号后
    /// 用 [`write_status`] 回结果。
    pub async fn accept(&self) -> Option<io::Result<MuxStream>> {
        let guard = self.inner.inbound.as_ref()?;
        let mut rx = guard.lock().await;
        rx.recv().await.map(|r| r.map(MuxStream::new))
    }
}

// ============================================================================
//  driver
// ============================================================================

enum DriverEvent {
    Stream(yamux::Stream),
    Closed,
    Failed,
}

/// 客户端 driver：响应开流命令，并持续驱动连接。
///
/// 【退出条件只有三个】`Shutdown` 命令、`alive=false`、连接本身断了。
/// **`cmd_rx` 返回 `None` 不算退出** —— 它只表示「没人再发命令了」，
/// 连接上可能还有数据没发完（实测：服务端写完最后一个帧后 handle 被 drop，
/// 若此时 driver 退出，那个帧就永远留在 yamux 的内部缓冲里，对端只会看到
/// `early eof`）。
async fn client_driver(
    mut conn: yamux::Connection<XorStream>,
    mut cmd_rx: mpsc::Receiver<Command>,
    alive: Arc<AtomicBool>,
) {
    let mut pending: VecDeque<oneshot::Sender<io::Result<yamux::Stream>>> = VecDeque::new();
    let mut cmd_closed = false;

    loop {
        if !alive.load(Ordering::Acquire) {
            break;
        }
        let ev = poll_fn(|cx| {
            loop {
                // 1. 先把排队的开流请求满足掉
                while !pending.is_empty() {
                    match conn.poll_new_outbound(cx) {
                        Poll::Ready(Ok(s)) => {
                            if let Some(tx) = pending.pop_front() {
                                let _ = tx.send(Ok(s));
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            // 单个开流被拒（如 TooManyStreams）不该杀掉整条会话：
                            // 把错误回给该请求，继续处理后面的。
                            if let Some(tx) = pending.pop_front() {
                                let _ = tx.send(Err(io::Error::other(e)));
                            }
                        }
                        Poll::Pending => break,
                    }
                }
                // 2. 新命令
                if !cmd_closed {
                    match cmd_rx.poll_recv(cx) {
                        Poll::Ready(Some(Command::Open { reply })) => {
                            pending.push_back(reply);
                            continue;
                        }
                        Poll::Ready(Some(Command::Shutdown)) => {
                            return Poll::Ready(DriverEvent::Closed);
                        }
                        Poll::Ready(None) => cmd_closed = true,
                        Poll::Pending => {}
                    }
                }
                // 3. 入向流：客户端不该收到，但要驱动连接（顺带 drop 即 RST）
                match conn.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(_))) => continue,
                    Poll::Ready(Some(Err(_))) => return Poll::Ready(DriverEvent::Failed),
                    Poll::Ready(None) => {
                        return Poll::Ready(DriverEvent::Failed)
                    }
                    Poll::Pending => {}
                }
                return Poll::Pending;
            }
        })
        .await;

        match ev {
            DriverEvent::Closed | DriverEvent::Failed => break,
            DriverEvent::Stream(_) => continue,
        }
    }

    alive.store(false, Ordering::Release);
    // 让还在等开流的调用方立刻看到会话已死
    for tx in pending.drain(..) {
        let _ = tx.send(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "mux session closed",
        )));
    }
}

/// 服务端 driver：把入向流交给上层，并持续驱动连接。
///
/// 退出条件同客户端：`Shutdown` 命令、`alive=false`、连接断了。
/// `cmd_rx` 返回 `None` 只是「没人再发命令」，连接要继续驱动到对端关闭。
async fn server_driver(
    mut conn: yamux::Connection<XorStream>,
    inbound_tx: mpsc::Sender<io::Result<yamux::Stream>>,
    mut cmd_rx: mpsc::Receiver<Command>,
    alive: Arc<AtomicBool>,
) {
    let mut cmd_closed = false;
    loop {
        if !alive.load(Ordering::Acquire) {
            break;
        }
        let ev = poll_fn(|cx| {
            if !cmd_closed {
                match cmd_rx.poll_recv(cx) {
                    Poll::Ready(Some(Command::Shutdown)) => {
                        return Poll::Ready(DriverEvent::Closed)
                    }
                    Poll::Ready(Some(Command::Open { .. })) => {}
                    Poll::Ready(None) => cmd_closed = true,
                    Poll::Pending => {}
                }
            }
            match conn.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(s))) => Poll::Ready(DriverEvent::Stream(s)),
                Poll::Ready(Some(Err(_))) => Poll::Ready(DriverEvent::Failed),
                Poll::Ready(None) => Poll::Ready(DriverEvent::Closed),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;

        match ev {
            DriverEvent::Stream(s) => {
                // 【不能用 await send】那会把 driver 卡住 —— 上层取流慢时
                // Connection 停止被 poll，连读都读不动，更不可能回窗口更新。
                // 队列满就丢弃这条流（drop `yamux::Stream` 会向对端发 RST），
                // 这是可接受的：64 条已排队的流远超真实需求。
                if let Err(e) = inbound_tx.try_send(Ok(s)) {
                    // 只有「接收端已关闭」才该结束会话；队列满只是这一条流放弃。
                    if matches!(e, mpsc::error::TrySendError::Closed(_)) {
                        break;
                    }
                    debug!("mux 入向流队列已满，丢弃一条新流");
                }
            }
            DriverEvent::Closed | DriverEvent::Failed => break,
        }
    }

    alive.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// 前置协议：写进去的目标地址必须原样读出来。
    #[tokio::test]
    async fn preamble_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            write_preamble(&mut a, "example.com:443").await.unwrap();
        });
        assert_eq!(read_preamble(&mut b).await.unwrap(), "example.com:443");
    }

    /// 状态协议：拒绝时必须带回错误码与说明。
    #[tokio::test]
    async fn status_roundtrip_reject_carries_code() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            write_status(&mut a, false, code::CONNECT_REFUSED, "no route").await.unwrap();
        });
        let got = read_status(&mut b).await.unwrap();
        assert_eq!(got, Err((code::CONNECT_REFUSED, "no route".to_string())));
    }

    /// 状态协议：成功时不带说明。
    #[tokio::test]
    async fn status_roundtrip_ok() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            write_status(&mut a, true, 0, "").await.unwrap();
        });
        assert_eq!(read_status(&mut b).await.unwrap(), Ok(()));
    }

    /// 目标地址超长必须被拒，不能把畸形长度喂给对端。
    #[tokio::test]
    async fn preamble_rejects_oversized_target() {
        let (mut a, _b) = tokio::io::duplex(4096);
        let long = "x".repeat(MAX_TARGET_LEN + 1);
        assert!(write_preamble(&mut a, &long).await.is_err());
    }

    /// 端到端：客户端开流 → 服务端取流 → 双向各传一段。
    #[tokio::test]
    async fn client_server_stream_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let sess = MuxSessionHandle::server(s, CuteBiCipher::empty(), Vec::new());
            let mut st = sess.accept().await.unwrap().unwrap();
            let target = read_preamble(&mut st).await.unwrap();
            write_status(&mut st, true, 0, "").await.unwrap();
            let mut buf = [0u8; 4];
            st.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            st.write_all(b"pong").await.unwrap();
            st.shutdown().await.unwrap();
            target
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let sess = MuxSessionHandle::client(stream, CuteBiCipher::empty(), Vec::new());
        let mut st = sess.open_stream("example.com:443").await.unwrap();
        st.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        st.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");

        assert_eq!(server.await.unwrap(), "example.com:443");
    }

    /// 多条流复用同一条隧道，互不干扰。
    #[tokio::test]
    async fn multiple_streams_share_one_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let sess = MuxSessionHandle::server(s, CuteBiCipher::empty(), Vec::new());
            let mut targets = Vec::new();
            for _ in 0..3 {
                let mut st = sess.accept().await.unwrap().unwrap();
                let t = read_preamble(&mut st).await.unwrap();
                write_status(&mut st, true, 0, "").await.unwrap();
                targets.push(t);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8];
                    if st.read_exact(&mut buf).await.is_ok() {
                        let _ = st.write_all(&buf).await;
                    }
                });
            }
            targets
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let sess = MuxSessionHandle::client(stream, CuteBiCipher::empty(), Vec::new());

        let mut handles = Vec::new();
        for i in 0..3u8 {
            let sess = sess.clone();
            handles.push(tokio::spawn(async move {
                let mut st = sess.open_stream(&format!("host{i}.example:443")).await.unwrap();
                let msg = [i; 8];
                st.write_all(&msg).await.unwrap();
                let mut got = [0u8; 8];
                st.read_exact(&mut got).await.unwrap();
                assert_eq!(got, msg);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let targets = server.await.unwrap();
        assert_eq!(targets.len(), 3);
    }

    /// 服务端拒绝时，客户端要能拿到错误码而不是笼统的「连接被重置」。
    #[tokio::test]
    async fn open_stream_surfaces_server_reject_code() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let sess = MuxSessionHandle::server(s, CuteBiCipher::empty(), Vec::new());
            let mut st = sess.accept().await.unwrap().unwrap();
            let _ = read_preamble(&mut st).await;
            write_status(&mut st, false, code::CONNECT_TIMEOUT, "dial timed out").await.unwrap();
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let sess = MuxSessionHandle::client(stream, CuteBiCipher::empty(), Vec::new());
        let err = sess.open_stream("slow.example:443").await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(err.to_string().contains("dial timed out"), "{err}");
    }

    /// 会话窗口上限必须留出每流增长空间，否则每流窗口被锁死在 256 KiB。
    ///
    /// yamux 自动调优按 `max_connection_receive_window - max_num_streams *
    /// DEFAULT_CREDIT` 算可增长空间；相等时差值为 0，窗口永不翻倍。实测
    /// RTT 260ms 下单流被钉在 ~500 KB/s。
    #[test]
    fn connection_window_leaves_room_for_stream_growth() {
        const YAMUX_DEFAULT_CREDIT: usize = 256 * 1024;
        assert!(
            MAX_CONNECTION_WINDOW > MAX_STREAMS * YAMUX_DEFAULT_CREDIT,
            "会话窗口上限 {} 必须大于 {} × 256 KiB = {}，否则每流窗口锁死在 256 KiB",
            MAX_CONNECTION_WINDOW,
            MAX_STREAMS,
            MAX_STREAMS * YAMUX_DEFAULT_CREDIT
        );
    }

    /// XOR 适配器必须保持密钥流连续：跨多次读写都不能错位。
    #[tokio::test]
    async fn xor_adapter_keeps_cipher_stream_aligned() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cipher = CuteBiCipher::new(b"test-key");

        let server_cipher = cipher.clone();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let sess = MuxSessionHandle::server(s, server_cipher, Vec::new());
            let mut st = sess.accept().await.unwrap().unwrap();
            let _ = read_preamble(&mut st).await.unwrap();
            write_status(&mut st, true, 0, "").await.unwrap();
            let mut buf = [0u8; 10];
            st.read_exact(&mut buf).await.unwrap();
            st.write_all(b"0123456789").await.unwrap();
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let sess = MuxSessionHandle::client(stream, cipher, Vec::new());
        let mut st = sess.open_stream("xor.example:443").await.unwrap();
        st.write_all(b"abcdefghij").await.unwrap();
        let mut got = [0u8; 10];
        st.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"0123456789");
        server.await.unwrap();
    }
}
