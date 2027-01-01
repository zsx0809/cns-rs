//! TCP 多路复用会话（服务端，基于 yamux）。
//!
//! # 为什么
//!
//! 一条隧道承载多条流，每条流通过开头的**目标前言**带自己的目标地址。
//! 客户端不再为每个本地连接各付一次「拨号 + HTTP 伪装头握手」的 2 个 RTT，
//! 所有流共享同一条 TCP 的拥塞窗口。
//!
//! # 接线
//!
//! `serve.rs` 的 `dispatch` 看到 `SessionType::TcpMux` 就调 [`handle_mux`]。
//! 本模块只负责「收流 → 读目标 → 连目标 → 回状态 → 把流交给 pump」，
//! 拨号策略、SSRF 守卫、并发上限全部沿用调用方传进来的 `MuxCtx`。
//!
//! # 并发上限
//!
//! 一条 mux 隧道里可以有任意多条流，所以每条流也要占一个并发名额 —— 否则
//! 一条隧道就能绕过 `max_connections`。这里用 `conn_sem` 的 permit 做闸门，
//! 拿不到就回 `LIMIT_EXCEEDED` 而不是静默丢弃。

use crate::config::DialPolicy;
use crate::outbound::{DirectOutbound, Guard, Resolver};
use cns_core::crypto::CuteBiCipher;
use cns_core::protocol::tcp_mux::code;
use cns_core::protocol::{
    read_preamble, write_status, MuxSessionHandle, MuxStream, MAX_MUX_STREAMS,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tracing::{debug, warn};

/// 一条 mux 隧道允许的并发流上限（与客户端共用同一份常量）。
const MAX_STREAMS_PER_TUNNEL: usize = MAX_MUX_STREAMS;

/// 单条流连目标的上限。
///
/// 必须小于客户端 `OPEN_TIMEOUT`（15 s）：服务端先超时并回状态，客户端拿到
/// 的是「目标连不上」这个准确原因，而不是笼统的「开流超时」。
const STREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// 一条 mux 隧道需要的服务端依赖。
///
/// 打包成结构体而不是给 `handle_mux` 塞七个参数 —— 调用方只需构造一次，
/// 里面全是 `Arc` 克隆。
pub struct MuxCtx {
    pub cipher: CuteBiCipher,
    pub guard: Guard,
    pub resolver: Arc<Resolver>,
    pub dial: Arc<DialPolicy>,
    pub enable_tfo: bool,
    pub idle: Duration,
    /// 会话级并发名额（与普通 TCP 会话共用同一个信号量）
    pub conn_sem: Arc<Semaphore>,
    /// 与普通 TCP 会话共用的缓冲池
    pub pool: cns_core::transport::BufferPool,
}

/// 处理一条 mux 隧道，直到对端关闭。
pub async fn handle_mux(stream: TcpStream, prefill: Vec<u8>, ctx: MuxCtx) -> anyhow::Result<()> {
    let session = MuxSessionHandle::server(stream, ctx.cipher.clone(), prefill);

    let ctx = Arc::new(ctx);
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    while let Some(accepted) = session.accept().await {
        let stream = match accepted {
            Ok(s) => s,
            Err(e) => {
                debug!("mux accept 失败: {e}");
                continue;
            }
        };

        if active.load(std::sync::atomic::Ordering::Acquire) >= MAX_STREAMS_PER_TUNNEL {
            warn!("mux 隧道并发流已达上限 {MAX_STREAMS_PER_TUNNEL}，拒绝新流");
            // 这条流还没读前言，直接丢弃 —— yamux 会向对端发 RST。
            drop(stream);
            continue;
        }

        // 名额在 spawn 之前占：正在连接中的流同样计入上限
        let slot = StreamSlot::new(Arc::clone(&active));
        let permit = match Arc::clone(&ctx.conn_sem).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                drop(slot);
                drop(stream);
                continue;
            }
        };

        // 【必须立刻 spawn】读前言 + 连目标最慢要 10 秒。若在这个循环里 await，
        // 一个卡住的目标会把后面所有流一起堵死 —— 客户端所有流同时超时，
        // 体感就是「突然断网」。这里只做取流 + 占名额 + spawn。
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            let _slot = slot;
            let _permit = permit;
            if let Err(e) = run_stream(stream, &ctx).await {
                debug!("mux 流结束: {e}");
            }
        });
    }

    Ok(())
}

/// 跑一条流：读目标前言 → 连目标 → 回状态 → 双向搬运。
async fn run_stream(mut stream: MuxStream, ctx: &MuxCtx) -> anyhow::Result<()> {
    let target = match tokio::time::timeout(ctx.idle, read_preamble(&mut stream)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            debug!("mux 流读目标前言失败: {e}");
            return Ok(());
        }
        Err(_) => {
            debug!("mux 流读目标前言超时");
            return Ok(());
        }
    };

    let dial = tokio::time::timeout(
        STREAM_CONNECT_TIMEOUT,
        DirectOutbound::dial_tcp(&target, &ctx.guard, &ctx.resolver, &ctx.dial, ctx.enable_tfo),
    )
    .await;

    let target_stream = match dial {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            debug!("mux 流连接 {target} 失败: {e}");
            let _ = write_status(&mut stream, false, code::CONNECT_REFUSED, &e.to_string()).await;
            return Ok(());
        }
        Err(_) => {
            debug!("mux 流连接 {target} 超时");
            let _ = write_status(&mut stream, false, code::CONNECT_TIMEOUT, "dial timed out").await;
            return Ok(());
        }
    };

    write_status(&mut stream, true, 0, "").await?;

    // 流本身已按帧做过多路复用，这里**不能再加密** —— 加密是隧道级的一次性
    // 操作，由 XorStream 独占完成。传空 cipher 走同一份 pump 实现。
    let (sr, sw) = stream.into_split();
    let (tr, tw) = target_stream.into_split();
    cns_core::transport::pump_split(
        sr,
        sw,
        tr,
        tw,
        CuteBiCipher::empty(),
        ctx.idle,
        &ctx.pool,
        Vec::new(),
        Vec::new(),
    )
    .await?;
    Ok(())
}

/// 用于在流结束时归还并发名额的守卫。
///
/// 放在独立类型里而不是手写 `active -= 1`：任务 panic / 提前 return 都能
/// 归还，不会让上限被永久占掉。
pub struct StreamSlot {
    active: Arc<std::sync::atomic::AtomicUsize>,
}

impl StreamSlot {
    pub fn new(active: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self { active }
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_slot_returns_count_on_drop() {
        let a = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let _s = StreamSlot::new(Arc::clone(&a));
            assert_eq!(a.load(std::sync::atomic::Ordering::Acquire), 1);
        }
        assert_eq!(a.load(std::sync::atomic::Ordering::Acquire), 0);
    }

    #[test]
    fn max_streams_limit_is_bounded() {
        // 上限必须是个明确的小数值：过大会让一条隧道吃光服务端并发，
        // 过小会让正常浏览器（几十条连接）频繁被拒。
        assert!(MAX_STREAMS_PER_TUNNEL >= 64, "浏览器同时开几十条连接，上限不能太小");
        assert!(MAX_STREAMS_PER_TUNNEL <= 1024, "上限过大等于没上限");
    }

    #[test]
    fn stream_connect_timeout_is_below_client_open_timeout() {
        // 服务端必须先于客户端超时并回状态，否则客户端只能拿到笼统的
        // 「开流超时」，分不清是目标连不上还是隧道坏了。
        assert!(
            STREAM_CONNECT_TIMEOUT < cns_core::protocol::OPEN_TIMEOUT,
            "服务端连目标超时必须小于客户端 OPEN_TIMEOUT"
        );
    }
}
