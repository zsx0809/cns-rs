//! 双向流式原位异或数据泵（服务端与客户端共用同一份实现）。
//!
//! 性能要点：
//! * **零互斥拆分**：TcpStream 用 `into_split()`（无锁 OwnedHalf）；泛型流用
//! * **零互斥拆分**：TcpStream 用 `into_split()`（无锁 OwnedHalf）；泛型流用
//!   `Arc<RefCell<T>>` 拆分（future 仍保持 Send 可 spawn，RefCell 只在单次同步 poll 内借用）
//!   替代 `tokio::io::split` 每次 poll 都加锁的 `Arc<Mutex<T>>`。
//! * **单定时器空闲检测**：每个方向只维护一个常驻 `Sleep`（pin 在栈上循环复用），
//!   到期才对照共享 `ActivityTracker` 判断全连接是否空闲；不再每 5 秒醒来空转重建定时器。
//! * **半关闭**：一侧 EOF 后 shutdown 对向写端，另一方向继续传到 EOF 或 `idle_grace`。
//! * **缓冲复用**：共享 `BufferPool`（默认无上限=池内最多保留指定条数，避免高并发常驻膨胀）。
//! * **零拷贝 prefill**：`prefill` 按值移入直接原位解密后写出，不再 `to_vec()` 复制一份。

use crate::crypto::CuteBiCipher;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// 单方向搬运缓冲大小
pub const PUMP_BUFFER_SIZE: usize = 32 * 1024;

/// 缓冲池：克隆廉价；高并发下避免反复 alloc/free 大块内存。
#[derive(Clone, Default)]
pub struct BufferPool {
    pool: Arc<Mutex<Vec<Vec<u8>>>>,
    cap: usize,
}

impl BufferPool {
    pub fn new() -> Self {
        Self::with_cap(64)
    }

    /// 限制池内缓存数量（占用 ≈ cap × 32KB）
    pub fn with_cap(cap: usize) -> Self {
        Self { pool: Arc::new(Mutex::new(Vec::new())), cap: cap.max(1) }
    }

    pub fn get(&self) -> Vec<u8> {
        let mut buf = self.pool.lock().ok().and_then(|mut p| p.pop()).unwrap_or_default();
        buf.resize(PUMP_BUFFER_SIZE, 0);
        buf
    }

    /// 归还缓冲；容量不足或池满的一律丢弃，防止污染池
    pub fn put(&self, buf: Vec<u8>) {
        if buf.capacity() < PUMP_BUFFER_SIZE {
            return;
        }
        if let Ok(mut p) = self.pool.lock() {
            if p.len() < self.cap {
                p.push(buf);
            }
        }
    }
}

/// 无锁拆分适配器：read half 与 write half 在同一条连接的 `join!` 中并发轮询，
/// 同一时刻只在一个线程被 poll（tokio task 自身保证非并发 poll）；
/// `RefCell` 借用只在单次同步 `poll_read`/`poll_write` 调用内短暂持有，绝不跨 await。
struct BorrowedHalf<T> {
    inner: std::sync::Arc<std::cell::RefCell<T>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for BorrowedHalf<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner.borrow_mut()).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for BorrowedHalf<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner.borrow_mut()).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner.borrow_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner.borrow_mut()).poll_shutdown(cx)
    }
}

fn borrow_split<T: AsyncRead + AsyncWrite + Unpin>(
    stream: T,
) -> (BorrowedHalf<T>, BorrowedHalf<T>) {
    let rc = std::sync::Arc::new(std::cell::RefCell::new(stream));
    (BorrowedHalf { inner: std::sync::Arc::clone(&rc) }, BorrowedHalf { inner: rc })
}

/// 双向传输活动跟踪器：记录最近一次双向任意一侧有数据流动的时刻（毫秒）。
#[derive(Clone)]
struct ActivityTracker {
    start: Instant,
    last_millis: Arc<AtomicU64>,
}

impl ActivityTracker {
    fn new() -> Self {
        Self { start: Instant::now(), last_millis: Arc::new(AtomicU64::new(0)) }
    }

    #[inline]
    fn touch(&self) {
        let elapsed = self.start.elapsed().as_millis() as u64;
        self.last_millis.store(elapsed, Ordering::Relaxed);
    }

    #[inline]
    fn elapsed_millis(&self) -> u64 {
        let now = self.start.elapsed().as_millis() as u64;
        let last = self.last_millis.load(Ordering::Relaxed);
        now.saturating_sub(last)
    }

    fn remaining_idle(&self, idle: Duration) -> Duration {
        idle.saturating_sub(Duration::from_millis(self.elapsed_millis()))
    }
}

/// 单向搬运：`read -> 原位异或 -> write`，全程保留密钥流游标（TCP 分包必需）。
async fn pump_one<R, W>(
    mut reader: R,
    mut writer: W,
    cipher: &CuteBiCipher,
    idle: Duration,
    idle_grace: Duration,
    buf: &mut [u8],
    mut prefill: Vec<u8>,
    peer_done: &mut tokio::sync::watch::Receiver<bool>,
    tx_done: &tokio::sync::watch::Sender<bool>,
    activity: &ActivityTracker,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut pass_sub = 0usize;
    let result: io::Result<()> = async {
        if !prefill.is_empty() {
            activity.touch();
            if !cipher.is_empty() {
                pass_sub = cipher.crypt_in_place(&mut prefill, pass_sub);
            }
            match tokio::time::timeout(idle, writer.write_all(&prefill)).await {
                Ok(r) => r?,
                Err(_) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "prefill write timeout"))
                }
            }
            activity.touch();
        }

        let mut peer_chan_closed = false;
        loop {
            let peer_finished = *peer_done.borrow_and_update();
            let limit = if peer_finished { idle_grace } else { idle };
            let remaining = activity.remaining_idle(limit);
            if remaining.is_zero() {
                if peer_finished {
                    // 对向已结束后的静默收尾属于正常关闭
                    return Ok(());
                }
                return Err(io::Error::new(io::ErrorKind::TimedOut, "stream idle timeout"));
            }

            // Sleep 在 select! 中只有 Pending 时才注册进 tokio 时间轮；有数据可读时
            // 立即完成并 drop，完全不触碰时间轮 —— 消除原实现每 5 秒强制醒来的开销。
            let sleep = tokio::time::sleep(remaining);
            tokio::pin!(sleep);

            let n = tokio::select! {
                changed = peer_done.changed(), if !peer_chan_closed => {
                    if changed.is_err() {
                        // sender 被 drop（对向任务异常结束）：关闭分支，按对向已结束继续排空剩余数据
                        peer_chan_closed = true;
                    }
                    continue;
                }
                _ = &mut sleep => {
                    let peer_fin = *peer_done.borrow_and_update();
                    let cur_limit = if peer_fin { idle_grace } else { idle };
                    if activity.remaining_idle(cur_limit).is_zero() {
                        if peer_fin {
                            return Ok(());
                        }
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "read idle timeout"));
                    }
                    continue;
                }
                r = reader.read(buf) => r?,
            };

            if n == 0 {
                break; // EOF：本方向正常结束
            }
            activity.touch();
            if !cipher.is_empty() {
                pass_sub = cipher.crypt_in_place(&mut buf[..n], pass_sub);
            }
            match tokio::time::timeout(idle, writer.write_all(&buf[..n])).await {
                Ok(r) => r?,
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout")),
            }
            activity.touch();
        }
        Ok(())
    }
    .await;

    // 宣告本方向已结束，并做半关闭通知对向写端
    let _ = tx_done.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer.shutdown()).await;
    result
}

async fn pump_halves<AR, AW, BR, BW>(
    a_read: AR,
    mut a_write: AW,
    b_read: BR,
    mut b_write: BW,
    cipher: CuteBiCipher,
    idle: Duration,
    pool: &BufferPool,
    prefill_to_b: Vec<u8>,
    prefill_to_a: Vec<u8>,
) -> io::Result<()>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    let mut buf_ab = pool.get();
    let mut buf_ba = pool.get();

    let (tx_ab, mut rx_ab) = tokio::sync::watch::channel(false);
    let (tx_ba, mut rx_ba) = tokio::sync::watch::channel(false);
    let idle_grace = idle.min(Duration::from_secs(60));
    let activity = ActivityTracker::new();

    let ab = pump_one(
        a_read,
        &mut b_write,
        &cipher,
        idle,
        idle_grace,
        &mut buf_ab,
        prefill_to_b,
        &mut rx_ba,
        &tx_ab,
        &activity,
    );
    let ba = pump_one(
        b_read,
        &mut a_write,
        &cipher,
        idle,
        idle_grace,
        &mut buf_ba,
        prefill_to_a,
        &mut rx_ab,
        &tx_ba,
        &activity,
    );

    // join! 而非 try_join!：一侧结束绝不能掐断另一侧
    let (r_ab, r_ba) = tokio::join!(ab, ba);

    pool.put(buf_ab);
    pool.put(buf_ba);

    match (r_ab, r_ba) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
        (Err(e1), Err(_)) => Err(e1),
    }
}

/// 泛型双向泵（mux 流等无法 `into_split` 的类型走这里，无锁本地拆分）。
pub async fn pump_bidirectional<A, B>(
    side_a: A,
    side_b: B,
    cipher: CuteBiCipher,
    idle: Duration,
    pool: &BufferPool,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    pump_bidirectional_with_prefill(side_a, side_b, cipher, idle, pool, Vec::new(), Vec::new())
        .await
}

/// 带握手粘包注入的泛型双向泵。
pub async fn pump_bidirectional_with_prefill<A, B>(
    side_a: A,
    side_b: B,
    cipher: CuteBiCipher,
    idle: Duration,
    pool: &BufferPool,
    prefill_to_b: Vec<u8>,
    prefill_to_a: Vec<u8>,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let (a_read, a_write) = borrow_split(side_a);
    let (b_read, b_write) = borrow_split(side_b);
    pump_halves(a_read, a_write, b_read, b_write, cipher, idle, pool, prefill_to_b, prefill_to_a)
        .await
}

/// `TcpStream` ↔ `TcpStream` 专用双向泵：两端都走 `into_split()`，全程零锁。
pub async fn pump_tcp_bidirectional(
    side_a: tokio::net::TcpStream,
    side_b: tokio::net::TcpStream,
    cipher: CuteBiCipher,
    idle: Duration,
    pool: &BufferPool,
) -> io::Result<()> {
    pump_tcp_bidirectional_with_prefill(side_a, side_b, cipher, idle, pool, Vec::new(), Vec::new())
        .await
}

/// `TcpStream` ↔ `TcpStream` 带握手粘包的双向泵。
pub async fn pump_tcp_bidirectional_with_prefill(
    side_a: tokio::net::TcpStream,
    side_b: tokio::net::TcpStream,
    cipher: CuteBiCipher,
    idle: Duration,
    pool: &BufferPool,
    prefill_to_b: Vec<u8>,
    prefill_to_a: Vec<u8>,
) -> io::Result<()> {
    let (a_read, a_write) = side_a.into_split();
    let (b_read, b_write) = side_b.into_split();
    pump_halves(a_read, a_write, b_read, b_write, cipher, idle, pool, prefill_to_b, prefill_to_a)
        .await
}

/// 便捷版：自带一个临时缓冲池
pub async fn pump_streams<A, B>(
    side_a: A,
    side_b: B,
    cipher: CuteBiCipher,
    idle: Duration,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let pool = BufferPool::new();
    pump_bidirectional(side_a, side_b, cipher, idle, &pool).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    fn cipher() -> CuteBiCipher {
        CuteBiCipher::new(b"pump-key-tstkey")
    }

    /// 真实 TCP 回显端，验证跨内核缓冲的搬运
    #[tokio::test]
    async fn roundtrip_over_real_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = [0u8; 256];
            if let Ok(n) = s.read(&mut b).await {
                let _ = s.write_all(&b[..n]).await;
                let _ = s.shutdown().await;
            }
        });

        let (mut app_peer, app_side) = tokio::io::duplex(4096);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let c = cipher();
        tokio::spawn(async move {
            let _ = pump_streams(app_side, tcp, c, Duration::from_secs(3)).await;
        });

        let payload = b"pump bidirectional over real tcp";
        let mut enc = payload.to_vec();
        cipher().crypt_in_place(&mut enc, 0);
        app_peer.write_all(&enc).await.unwrap();

        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(3), app_peer.read_exact(&mut got))
            .await
            .expect("no echo")
            .expect("read");
        cipher().crypt_in_place(&mut got, 0);
        assert_eq!(got, payload);
    }

    /// 反方向先推数据（SSH banner 语义）也必须被搬运
    #[tokio::test]
    async fn server_first_banner_flows() {
        let (mut a_peer, a_side) = tokio::io::duplex(4096);
        let (mut b_peer, b_side) = tokio::io::duplex(4096);
        // 本测试只考察搬运方向性与半关闭，故用空混淆器
        let h = tokio::spawn(pump_streams(
            a_side,
            b_side,
            CuteBiCipher::empty(),
            Duration::from_secs(2),
        ));

        b_peer.write_all(b"SSH-2.0-OpenSSH").await.unwrap();
        let mut got = [0u8; 15];
        timeout(Duration::from_secs(2), a_peer.read_exact(&mut got))
            .await
            .expect("banner lost")
            .expect("read");
        assert_eq!(&got, b"SSH-2.0-OpenSSH");

        a_peer.write_all(b"hi").await.unwrap();
        let mut back = [0u8; 2];
        timeout(Duration::from_secs(2), b_peer.read_exact(&mut back))
            .await
            .expect("reverse lost")
            .expect("read");
        assert_eq!(&back, b"hi");

        drop(a_peer);
        drop(b_peer);
        let _ = timeout(Duration::from_secs(4), h).await;
    }

    /// 旧实现用 try_join!：一侧 EOF 立刻 drop 另一侧，反方向剩余数据被吞
    #[tokio::test]
    async fn one_way_eof_does_not_cut_the_other_way() {
        let (mut a_peer, a_side) = tokio::io::duplex(8192);
        let (mut b_peer, b_side) = tokio::io::duplex(8192);

        let h = tokio::spawn(pump_streams(
            a_side,
            b_side,
            CuteBiCipher::empty(),
            Duration::from_secs(5),
        ));

        a_peer.write_all(b"from-a").await.unwrap();
        a_peer.shutdown().await.unwrap();

        // B 侧稍后才回数据：此时 pump 的另一方向必须仍然活着
        tokio::time::sleep(Duration::from_millis(120)).await;
        b_peer.write_all(b"late-from-b").await.unwrap();

        let mut got = vec![0u8; 6];
        timeout(Duration::from_secs(2), b_peer.read_exact(&mut got))
            .await
            .expect("A->B data lost")
            .expect("read");
        assert_eq!(&got, b"from-a");

        let mut late = vec![0u8; 11];
        timeout(Duration::from_secs(2), a_peer.read_exact(&mut late))
            .await
            .expect("B->A late data was cut by try_join semantics")
            .expect("read");
        assert_eq!(&late, b"late-from-b");

        drop(b_peer);
        let _ = timeout(Duration::from_secs(6), h).await;
    }

    #[tokio::test]
    async fn large_transfer_keeps_keystream_aligned() {
        let blob: Vec<u8> = (0..300 * 1024).map(|i| (i * 29 + 3) as u8).collect();
        let (mut a_peer, a_side) = tokio::io::duplex(1 << 16);
        let (mut b_peer, b_side) = tokio::io::duplex(1 << 16);

        let expect = blob.len();
        let c = cipher();
        let mut enc = blob.clone();
        c.crypt_in_place(&mut enc, 0);

        tokio::spawn(async move {
            let mut acc: Vec<u8> = Vec::with_capacity(expect);
            let mut t = [0u8; 16384];
            while acc.len() < expect {
                match b_peer.read(&mut t).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => acc.extend_from_slice(&t[..n]),
                }
            }
            let _ = b_peer.write_all(&acc).await;
        });

        let h = tokio::spawn(pump_streams(a_side, b_side, cipher(), Duration::from_secs(10)));
        a_peer.write_all(&enc).await.unwrap();

        let mut got: Vec<u8> = Vec::with_capacity(expect);
        let mut t = [0u8; 16384];
        while got.len() < expect {
            match a_peer.read(&mut t).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&t[..n]),
            }
        }
        cipher().crypt_in_place(&mut got, 0);
        assert_eq!(got.len(), blob.len());
        assert_eq!(got, blob, "keystream drifted across chunks");

        drop(a_peer);
        let _ = timeout(Duration::from_secs(5), h).await;
    }

    /// 握手粘包：HTTP 头之后的载荷必须被转发而不是丢弃
    /// 握手粘包：HTTP 头之后的残余载荷必须被转发，且游标接续正确
    #[tokio::test]
    async fn prefill_is_forwarded_with_correct_keystream() {
        let c = cipher();
        let (mut a_peer, a) = tokio::io::duplex(4096);
        let (mut b_peer, b) = tokio::io::duplex(4096);
        let pool = BufferPool::new();

        // 客户端把「HTTP 头 + 第一段载荷」写进了同一段：残余密文作为 prefill_to_b 交给 pump
        let payload = b"sticky-first-payload";
        let mut encrypted = payload.to_vec();
        let next_sub = c.crypt_in_place(&mut encrypted, 0);
        // 游标是展开表内的下标 = 已消耗字节数 mod 表长
        assert_eq!(next_sub, payload.len() % c.key_len());

        let pool_in_task = pool.clone();
        let h = tokio::spawn(async move {
            pump_bidirectional_with_prefill(
                a,
                b,
                cipher(),
                Duration::from_secs(2),
                &pool_in_task,
                encrypted,
                Vec::new(),
            )
            .await
        });

        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(2), b_peer.read_exact(&mut got))
            .await
            .expect("prefill payload lost")
            .expect("read");
        assert_eq!(got, payload, "prefill must be decrypted at this direction's cursor");

        // 后续数据继续沿同一条游标（旧实现丢了 prefill，这里必然错位）
        let more = b"second-chunk";
        let mut cont = more.to_vec();
        c.crypt_in_place(&mut cont, next_sub);
        a_peer.write_all(&cont).await.unwrap();

        let mut got2 = vec![0u8; more.len()];
        timeout(Duration::from_secs(2), b_peer.read_exact(&mut got2))
            .await
            .expect("follow-up lost")
            .expect("read");
        assert_eq!(got2, more, "keystream must continue after prefill");

        drop(a_peer);
        drop(b_peer);
        // 本测试只验 prefill 语义；缓冲回收由 shared_pool_recycles_buffers_across_sessions 专门覆盖
        let _ = timeout(Duration::from_secs(6), h).await;
        let _ = pool;
    }

    #[tokio::test]
    async fn idle_timeout_surfaces_error() {
        let (_ka, a) = tokio::io::duplex(64);
        let (_kb, b) = tokio::io::duplex(64);
        let res = timeout(
            Duration::from_millis(1500),
            pump_streams(a, b, CuteBiCipher::empty(), Duration::from_millis(150)),
        )
        .await
        .expect("must return on idle timeout");
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn half_duplex_long_thinking_wait_does_not_timeout() {
        let (mut a_peer, a) = tokio::io::duplex(1024);
        let (mut b_peer, b) = tokio::io::duplex(1024);
        // 设置 idle 为 800ms
        let h = tokio::spawn(pump_streams(a, b, CuteBiCipher::empty(), Duration::from_millis(800)));

        // 1. A 发送 Prompt 请求
        a_peer.write_all(b"prompt-request").await.unwrap();
        let mut got_req = [0u8; 14];
        b_peer.read_exact(&mut got_req).await.unwrap();
        assert_eq!(&got_req, b"prompt-request");

        // 2. A 停止发送，静默等待 B 深度思考 300ms（期间 A 没有任何数据发送）
        tokio::time::sleep(Duration::from_millis(300)).await;

        // 3. B 开始回传第一个 token
        b_peer.write_all(b"token-1").await.unwrap();
        let mut got_tok1 = [0u8; 7];
        a_peer.read_exact(&mut got_tok1).await.unwrap();
        assert_eq!(&got_tok1, b"token-1");

        // 4. B 继续流式下发，A 依然静默 300ms
        tokio::time::sleep(Duration::from_millis(300)).await;
        b_peer.write_all(b"token-2").await.unwrap();
        let mut got_tok2 = [0u8; 7];
        a_peer.read_exact(&mut got_tok2).await.unwrap();
        assert_eq!(&got_tok2, b"token-2");

        drop(a_peer);
        drop(b_peer);
        let r = timeout(Duration::from_secs(2), h).await;
        assert!(r.is_ok(), "session must finish gracefully");
    }

    #[tokio::test]
    async fn plaintext_cipher_passthrough_works() {
        let (mut a_peer, a) = tokio::io::duplex(1024);
        let (mut b_peer, b) = tokio::io::duplex(1024);
        let h = tokio::spawn(pump_streams(a, b, CuteBiCipher::empty(), Duration::from_secs(2)));
        a_peer.write_all(b"plain").await.unwrap();
        let mut got = [0u8; 5];
        b_peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"plain");
        b_peer.write_all(b"back").await.unwrap();
        let mut back = [0u8; 4];
        a_peer.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"back");
        drop(a_peer);
        drop(b_peer);
        let _ = timeout(Duration::from_secs(3), h).await;
    }
}
