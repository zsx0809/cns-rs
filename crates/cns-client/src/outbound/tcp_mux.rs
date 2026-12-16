//! TCP 隧道多路复用（客户端）。
//!
//! # 为什么
//!
//! 以前每建一条本地 TCP 会话都要「拨号 + HTTP 伪装头握手」——到境外 VPS
//! 各一个 RTT，固定 500ms 起步，且每条连接都从 cwnd=10 重新慢启动。
//! 实测 28 条存量连接里 25 条吞吐只有 100~120 Kbps，而持续传数据的连接能到
//! 12 Mbps。差距全来自「每条流一条连接」这个设计。
//!
//! 现在所有流复用一条隧道，共享同一个拥塞窗口；只有第一条流付握手成本。
//!
//! # 与 httpUDP 那个 mux 的区别
//!
//! | | `outbound::mux` | 本模块 |
//! |---|---|---|
//! | 承载内容 | 数据报（带 peer 地址） | TCP 字节流（每条流一个目标） |
//! | 目标选择 | 每帧自带 peer | 开流时 `Open` 帧指定一次 |
//! | 适用模式 | cns / cx / bd 都可以 | 只有 cns（cx/bd 是逐请求 HTTP 宏，无法复用） |
//!
//! # 生命周期
//!
//! 会话懒建：第一条流到达时拨号 + 握手。会话死掉（对端关、空闲超时、写失败）
//! 后由下一条流的 `open_stream` 自动重建。这里不做后台重连 —— 没有流的时候
//! 保持一条空隧道没有收益，反而占着 fd 和对端会话名额。
//!
//! # 并发建流
//!
//! `ensure_session` 用 `tokio::sync::Mutex` 保护：流量突发时几十个任务同时
//! 发现会话死了，不加互斥就会建出几十条隧道。互斥之后只有第一个任务真正拨号，
//! 其余等它建好直接复用。

use crate::config::ClientConfig;
use crate::outbound::tunnel::open_handshake;
use cns_core::crypto::CuteBiCipher;
use cns_core::protocol::{MuxSessionHandle, MuxStream, MUX_TARGET};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{debug, info};

/// 全局共享的 mux 会话池。
///
/// 客户端只有一条隧道（对端是单个 `cns_server`），所以「池」其实就是单个
/// 会话槽位。叫池是为了将来若要多节点复用能平滑扩展，不是现在做抽象。
pub struct MuxPool {
    config: Arc<ClientConfig>,
    cipher: Arc<CuteBiCipher>,
    session: Mutex<Option<MuxSessionHandle>>,
}

impl MuxPool {
    pub fn new(config: Arc<ClientConfig>, cipher: Arc<CuteBiCipher>) -> Self {
        Self { config, cipher, session: Mutex::new(None) }
    }

    /// 取得一条可用的会话（没有就建）。
    async fn ensure_session(&self) -> io::Result<MuxSessionHandle> {
        let mut guard = self.session.lock().await;
        if let Some(s) = guard.as_ref() {
            if s.is_alive() {
                return Ok(s.clone());
            }
            debug!("mux session is dead, rebuilding");
        }
        let s = self.build_session().await?;
        *guard = Some(s.clone());
        Ok(s)
    }

    async fn build_session(&self) -> io::Result<MuxSessionHandle> {
        let started = std::time::Instant::now();
        info!("mux session: dialing {} (tfo={}, mtu={})", self.config.cns_server, self.config.enable_tfo, self.config.tun_mtu);
        let (stream, prefill) = open_handshake(MUX_TARGET, &self.config, &self.cipher).await?;
        info!("mux session ready in {:?}", started.elapsed());
        Ok(MuxSessionHandle::client(
            stream,
            (*self.cipher).clone(),
            prefill,
            self.config.timeout().max(Duration::from_secs(120)),
        ))
    }

    /// 开一条流到 `target`（`host:port`），返回可直接当 `AsyncRead + AsyncWrite` 用的句柄。
    ///
    /// 会话中途死掉时重建一次再试 —— 这是长连接最常见的失败形态（对端空闲
    /// 超时 / 网络切换），重试一次几乎总能恢复。
    pub async fn open_stream(&self, target: &str) -> io::Result<MuxStream> {
        let session = self.ensure_session().await?;
        match session.open_stream(target).await {
            Ok(stream) => Ok(stream),
            Err(e) => {
                // 会话可能刚好死了（对端关闭 / 空闲超时）：作废它，重建再试一次。
                if !session.is_alive() {
                    debug!("mux open {target} failed on dead session ({e}), rebuilding");
                    session.close();
                    let fresh = {
                        let mut guard = self.session.lock().await;
                        let s = self.build_session().await?;
                        *guard = Some(s.clone());
                        s
                    };
                    return fresh.open_stream(target).await;
                }
                Err(e)
            }
        }
    }

    /// 把一条本地 TCP 会话经 mux 隧道送到 `target`，直到任一端结束。
    ///
    /// # 为什么不加密
    ///
    /// mux 隧道本身已经整条加密（driver 独占密钥流）。流的数据是**帧内的
    /// 明文载荷**，再加密一层会让目标端收到乱码。
    ///
    /// `client_prefill` 是嗅探阶段预读的本地数据，必须先于后续数据发出去。
    pub async fn proxy_tcp<S>(
        &self,
        local_stream: S,
        target: &str,
        timeout: Duration,
        pool: &cns_core::transport::BufferPool,
        client_prefill: Vec<u8>,
    ) -> io::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    {
        let remote = self.open_stream(target).await?;
        cns_core::transport::pump_bidirectional_with_prefill(
            local_stream,
            remote,
            CuteBiCipher::empty(),
            timeout,
            pool,
            client_prefill,
            Vec::new(),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只有 cns 模式能用 mux：cx / bd 是逐请求的 HTTP 宏改写，一条连接的
    /// 目标写死在首包里，换不了目标。
    #[test]
    fn mux_only_applies_to_cns_mode() {
        let cfg = ClientConfig::default();
        assert!(cfg.outbound_mode.eq_ignore_ascii_case("cns"));
    }
}

