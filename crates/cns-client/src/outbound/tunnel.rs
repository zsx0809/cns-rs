//! 客户端 TCP 会话：本地应用 <-> CNS 服务端。
//!
//! 数据泵复用 `cns_core::transport::pump`（与服务端同一份实现），这里只负责
//! 发起并校验免流 HTTP 握手。

use crate::config::ClientConfig;
use cns_core::crypto::CuteBiCipher;
use cns_core::transport::{
    connect_any_mss, pump_bidirectional_with_prefill, read_response_head, response_is_ok,
    BufferPool,
};
use crate::logutil::info_throttled;
use std::io;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tracing::warn;

pub struct CnsClientTunnel;

/// 拨号到服务端并完成伪装头握手，返回 `(已握手的流, 响应头之后的粘包)`。
///
/// # 抽出来的理由
///
/// 普通 TCP 会话、DNS 会话、mux 会话三处都要做「拨号 → 写伪装头 → 读响应头
/// → 校验状态行」。以前 DNS 那条自己复制了一份，mux 再复制一份就是三份 ——
/// 同一个握手 bug 要修三遍（本仓库历史上正是这样漏过粘包问题的）。
///
/// 返回的 `sticky` 是**密文**：它属于该方向密钥流的开头，调用方必须按游标 0
/// 解密后再用，绝不能丢弃或另起游标。
pub async fn open_handshake(
    target_host: &str,
    config: &ClientConfig,
    cipher: &CuteBiCipher,
) -> io::Result<(tokio::net::TcpStream, Vec<u8>)> {
    let mut server_stream =
        connect_any_mss(&config.cns_server, config.enable_tfo, config.tun_mtu).await?;

    let handshake_bytes = match config.outbound_mode.to_ascii_lowercase().as_str() {
        "cx" => format!(
            "CONNECT {target_host} HTTP/1.1\r\n\
             Host: {target_host}\r\n\
             Proxy-Connection: Keep-Alive\r\n\r\n"
        )
        .into_bytes(),
        "bd" => {
            let whitelist = config.get_bd_whitelist();
            format!(
                "CONNECT {target_host}@{whitelist}:443 HTTP/1.1\r\n\
                 Host: 153.3.236.22:443\r\n\
                 User-Agent: baiduboxapp\r\n\
                 With-At: {whitelist}\r\n\
                 X-T5-Auth: 683556433\r\n\
                 Proxy-Connection: Keep-Alive\r\n\r\n"
            )
            .into_bytes()
        }
        _ => {
            let encrypted = if cipher.is_empty() {
                target_host.to_string()
            } else {
                cipher.encrypt_host(target_host)
            };
            config.render_fake_header(&encrypted)
        }
    };

    timeout(config.timeout(), server_stream.write_all(&handshake_bytes))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake write timed out"))??;

    let (head, sticky) =
        read_response_head(&mut server_stream, config.timeout(), config.max_handshake_response())
            .await?;
    if !response_is_ok(&head) {
        let text = String::from_utf8_lossy(&head).to_string();
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("CNS handshake rejected by {}: {}", config.cns_server, text.trim()),
        ));
    }
    Ok((server_stream, sticky.to_vec()))
}

impl CnsClientTunnel {
    /// 与 CNS 服务端握手，然后建立双向代理泵。
    ///
    /// 修复清单：
    /// * 旧实现只 `read()` 一次 1024 字节就认定拿到完整响应，HTTP 响应被拆包时直接失败；
    /// * 响应头之后粘在同一 TCP 段里的数据（目标服务器率先推送的 banner 等）
    ///   被整包丢弃 —— 现在作为 `prefill_to_a` 交给 pump，并按本方向游标 0 解密，
    ///   后续数据继续沿同一条密钥流，不会错位。
    pub async fn handle_tcp_proxy<S>(
        local_stream: S,
        target_host: String,
        config: ClientConfig,
        cipher: CuteBiCipher,
        pool: BufferPool,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        Self::handle_tcp_proxy_with_prefill(
            local_stream,
            target_host,
            config,
            cipher,
            pool,
            Vec::new(),
        )
        .await
    }

    /// 与 CNS 服务端握手，注入客户端预读数据并建立双向代理泵。
    pub async fn handle_tcp_proxy_with_prefill<S>(
        local_stream: S,
        target_host: String,
        config: ClientConfig,
        cipher: CuteBiCipher,
        pool: BufferPool,
        client_prefill: Vec<u8>,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        // tun_mtu 非 0 时在 connect 之前钳 MSS —— MTU 黑洞（大文件传到固定字节数就卡死）
        // 的用户态解法，与 README 承诺的字段对齐；默认 0 = 保持原行为。
        // TCP 会话这条路以前**一条日志都没有** —— 于是「连接被 reset」
        // 只能看到最外层一句 os error 104，完全无法区分是：
        //   a) 拨号到服务端就失败（网络/端口不通）
        //   b) 拨通了但握手被服务端拒
        //   c) 握手成功、数据泵中途被打断
        // 三者修法完全不同，所以拨号 / 握手 / 泵三个阶段各留一条。
        //
        // 日志合并原则：`dial` 与 `ready` 必须能对上同一个 target。
        // 之前两者用不同 tag 各自限流，结果日志里出现
        //   dial ... -> 43.163.180.168:443
        //   ready 129.226.103.149:80
        // 看起来像「拨号目标和实际建立的目标不一致」这种严重 bug，
        // 实际上只是两条不同连接的日志被限流各自保留了一条 —— 白白浪费一轮排查。
        // 现在只打一条，把「开始/结果」写在同一行里。
        let started = Instant::now();
        let dial_desc = format!(
            "{} -> {target_host} (tfo={}, mtu={}, mode={})",
            config.cns_server, config.enable_tfo, config.tun_mtu, config.outbound_mode
        );

        let mut server_stream =
            connect_any_mss(&config.cns_server, config.enable_tfo, config.tun_mtu)
                .await
                .map_err(|e| {
                    warn!(
                        "TCP tunnel dial FAILED {} for {target_host} after {:?}: {e}",
                        config.cns_server,
                        started.elapsed()
                    );
                    e
                })?;

        // 根据出站模式构造首包并确定 pump 的 cipher
        let (handshake_bytes, effective_cipher, error_prefix) =
            match config.outbound_mode.to_ascii_lowercase().as_str() {
                "cx" => {
                    // 电信 5G CTWAP 彩信免流：标准 RFC HTTP CONNECT
                    let req = format!(
                        "CONNECT {target_host} HTTP/1.1\r\n\
                         Host: {target_host}\r\n\
                         Proxy-Connection: Keep-Alive\r\n\r\n"
                    );
                    (req.into_bytes(), CuteBiCipher::empty(), "CTWAP proxy handshake failed")
                }
                "bd" => {
                    // 联通百度直连免流：实测钉死专属穿透首包（首行 target@whitelist:443 穿透百度 Squid）
                    let whitelist = config.get_bd_whitelist();
                    let req = format!(
                        "CONNECT {target_host}@{whitelist}:443 HTTP/1.1\r\n\
                         Host: 153.3.236.22:443\r\n\
                         User-Agent: baiduboxapp\r\n\
                         With-At: {whitelist}\r\n\
                         X-T5-Auth: 683556433\r\n\
                         Proxy-Connection: Keep-Alive\r\n\r\n"
                    );
                    (req.into_bytes(), CuteBiCipher::empty(), "Baidu proxy handshake rejected")
                }
                _ => {
                    // 默认 CNS 私有协议自建隧道
                    let encrypted_target = if cipher.is_empty() {
                        target_host.clone()
                    } else {
                        cipher.encrypt_host(&target_host)
                    };
                    (
                        config.render_fake_header(&encrypted_target),
                        cipher,
                        "CNS handshake failed",
                    )
                }
            };

        // 必须带超时：`enable_tfo=true`（默认）时 TCP_FASTOPEN_CONNECT 让 connect()
        // 不产生 SYN，真正的建连发生在这一次 write 上。没有超时的话，一旦路由黑洞，
        // 单个会话会卡到内核超时（实测可达 ~127 s），期间一直占着并发 permit。
        timeout(config.timeout(), server_stream.write_all(&handshake_bytes))
            .await
            .map_err(|_| {
                warn!(
                    "TCP tunnel handshake write TIMEOUT for {target_host} after {:?}",
                    started.elapsed()
                );
                io::Error::new(io::ErrorKind::TimedOut, "handshake write timed out")
            })??;

        // 严格流式读取响应头
        let (head, sticky) = read_response_head(
            &mut server_stream,
            config.timeout(),
            config.max_handshake_response(),
        )
        .await?;
        if !response_is_ok(&head) {
            let text = String::from_utf8_lossy(&head).to_string();
            warn!(
                "TCP tunnel {error_prefix} for {target_host}: {}",
                text.trim()
            );
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("{error_prefix}: {}", text.trim()),
            ));
        }
        info_throttled("tcp-tunnel-ready", 1000, || {
            format!(
                "TCP tunnel ready in {:?} (sticky={}B): {dial_desc}",
                started.elapsed(),
                sticky.len()
            )
        });

        // 借用共享池：BufferPool 内部是 Arc，按引用传给 pump 即可
        let pump_started = Instant::now();
        let result = pump_bidirectional_with_prefill(
            local_stream,
            server_stream,
            effective_cipher,
            config.timeout(),
            &pool,
            client_prefill,
            // 服务端响应之后的粘包（密文，由 pump 按本方向游标解密）
            sticky.to_vec(),
        )
        .await;

        // 泵阶段结束（正常关闭或出错）。区分两者很重要：
        // 正常关闭 = 应用主动断开；出错 = 隧道中途被打断（reset/timeout）。
        match &result {
            Ok(()) => {
                info_throttled("tcp-pump-ok", 2000, || {
                    format!("TCP tunnel {target_host} closed cleanly after {:?}", pump_started.elapsed())
                });
            }
            Err(e) => {
                // 用 warn 而不是 info：隧道中途被打断是**故障**，简略模式
                // （`config.ini` 的 `log='0'`）会吞掉所有 info 明细，
                // 唯独不该吞掉「这条连接为什么断了」。
                crate::logutil::warn_throttled("tcp-pump-err", 1000, || {
                    format!(
                        "TCP tunnel {target_host} pump FAILED after {:?}: {e}",
                        pump_started.elapsed()
                    )
                });
            }
        }
        result
    }

    /// 为 DNS 查询开一条到服务端的裸 TCP 会话，交给调用方做长度分帧。
    ///
    /// # 为什么需要独立入口
    ///
    /// 服务端按**目标端口**分流：`CONNECT <dns>:53` 会被识别成
    /// `SessionType::DnsTcpOverUdp`，随后把 TCP 流上的
    /// `[2 字节大端长度][DNS 报文]` 逐个拆开、转成 UDP 打给它的
    /// `dns_upstream`，再按同格式回写。这条路径已经在服务端完整实现
    /// （含粘包多查询、双向密码流游标、上游竞速、SSRF 守卫）。
    ///
    /// 所以客户端**不需要**任何 DNS 策略：只要把目标写成公网 DNS 并
    /// 复用同一个伪装握手头，服务端就会接管。握手头与普通 TCP 会话
    /// 完全一致 —— 区别只在 `target_host` 的端口是 53。
    ///
    /// 返回的流是**已握手**的 TCP，调用方负责分帧与生命周期。
    pub async fn open_dns_session(
        dns_upstream: &str,
        config: &ClientConfig,
        cipher: &CuteBiCipher,
    ) -> io::Result<(tokio::net::TcpStream, Vec<u8>)> {
        // 服务端在 `build_response` 里对非 CONNECT 请求会回
        // `Transfer-Encoding: chunked`，但那只是握手响应的装饰 ——
        // `handle_dns_tcp_over_udp` 之后直接按 `[2字节长度][DNS报文]` 读写裸流，
        // 不会真的做 chunked 编码。所以响应头之后若粘了字节，那**就是**
        // 第一个应答的开头，不能丢，交给调用方按帧解析。
        open_handshake(dns_upstream, config, cipher).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cns_core::transport::BufferPool;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    const KEY: &[u8] = b"tunnel-test-key";

    fn config_for(server: SocketAddr) -> ClientConfig {
        ClientConfig {
            socks5_listen: String::new(),
                tproxy_listen: None,
            gid: None,
            cns_server: server.to_string(),
            cns_password: String::from_utf8(KEY.to_vec()).unwrap(),
            proxy_key: "Meng".to_string(),
            udp_flag: "httpUDP".to_string(),
            header_host: "mclient.alipay.com".to_string(),
            custom_header: None,
            enable_tfo: false,
            timeout_seconds: 3,
            ..Default::default()
        }
    }

    /// 一个「够用」的 CNS 服务端替身：解析伪装头 -> 回 200 -> 与目标做双向搬运。
    /// 用真实 cns-core API 而非手搓协议，减少测试自身的假象。
    async fn fake_cns_server(
        listener: TcpListener,
        cipher: Arc<CuteBiCipher>,
        target_addr: SocketAddr,
    ) {
        let Ok((mut cns, _)) = listener.accept().await else {
            return;
        };
        // 读明文伪装头
        let mut acc: Vec<u8> = Vec::new();
        let mut t = [0u8; 512];
        let header_end;
        loop {
            let n = cns.read(&mut t).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            acc.extend_from_slice(&t[..n]);
            if let Some(idx) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = idx + 4;
                break;
            }
            if acc.len() > 8192 {
                return;
            }
        }
        let idx = header_end;
        // 头之后的残余属于「客户端 -> 目标」方向，从游标 0 解密
        let mut client_prefill = acc[idx..].to_vec();
        if !cipher.is_empty() {
            cipher.crypt_in_place(&mut client_prefill, 0);
        }

        cns.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();

        let target = TcpStream::connect(target_addr).await.unwrap();
        let c2 = Arc::clone(&cipher);
        let c3 = Arc::clone(&cipher);
        let (mut cr, mut cw) = cns.into_split();
        let (mut tr, mut tw) = target.into_split();

        // 残余之后的游标 = 已消耗字节数 mod 展开表长
        let fwd_sub =
            if client_prefill.is_empty() { 0 } else { client_prefill.len() % c2.key_len().max(1) };
        let fwd = async move {
            let prefill = client_prefill;
            if !prefill.is_empty() {
                // 已在上面按游标 0 解出明文，这里直接送目标
                let _ = tw.write_all(&prefill).await;
            }
            let mut buf = vec![0u8; 4096];
            let mut sub = fwd_sub;
            loop {
                let n = match cr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let mut chunk = buf[..n].to_vec();
                if !c2.is_empty() {
                    sub = c2.crypt_in_place(&mut chunk, sub);
                }
                if tw.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        };

        let rev = async move {
            let mut buf = vec![0u8; 4096];
            let mut sub = 0usize;
            loop {
                let n = match tr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let mut chunk = buf[..n].to_vec();
                if !c3.is_empty() {
                    sub = c3.crypt_in_place(&mut chunk, sub);
                }
                if cw.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        };
        let _ = tokio::join!(fwd, rev);
    }

    async fn echo_target() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut b = vec![0u8; 8192];
                    loop {
                        match s.read(&mut b).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&b[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    use tokio::net::TcpStream;

    #[tokio::test]
    async fn proxy_roundtrip_with_handshake_residue() {
        let target = echo_target().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cns_addr = listener.local_addr().unwrap();
        let cipher = Arc::new(CuteBiCipher::new(KEY));
        let c = Arc::clone(&cipher);

        tokio::spawn(async move {
            fake_cns_server(listener, c, target).await;
        });

        let (mut app, local) = tokio::io::duplex(8192);
        let cfg = config_for(cns_addr);
        let pool = BufferPool::new();
        let cipher2 = (*cipher).clone();
        let handle = tokio::spawn(async move {
            let target_str = target.to_string();
            CnsClientTunnel::handle_tcp_proxy(local, target_str, cfg, cipher2, pool).await
        });

        let payload = b"GET /echo HTTP/1.1\r\nHost: mock\r\n\r\n";
        app.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(std::time::Duration::from_secs(5), app.read_exact(&mut got))
            .await
            .expect("no echo through tunnel")
            .expect("read");
        assert_eq!(&got, payload);

        drop(app);
        let _ = handle.await;
    }

    /// 关键回归：目标端先推数据且与 200 响应粘在同一段，旧实现会丢这段数据
    #[tokio::test]
    async fn server_first_banner_survives_sticky_response() {
        let banner: &[u8] = b"SSH-2.0-OpenSSH_9.9\r\n";
        let cipher = Arc::new(CuteBiCipher::new(KEY));

        // 目标端：一连上就先推 banner
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = target_listener.accept().await.unwrap();
            let _ = s.write_all(banner).await;
            let mut sink = [0u8; 64];
            let _ = s.read(&mut sink).await;
        });

        // 假 CNS 服务端：把 banner 加密后与 200 响应写进同一段
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cns_addr = listener.local_addr().unwrap();
        {
            let c = Arc::clone(&cipher);
            let mut enc_banner = banner.to_vec();
            c.crypt_in_place(&mut enc_banner, 0);
            tokio::spawn(async move {
                let (mut cns, _) = listener.accept().await.unwrap();
                let mut acc: Vec<u8> = Vec::new();
                let mut t = [0u8; 512];
                loop {
                    let n = cns.read(&mut t).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    acc.extend_from_slice(&t[..n]);
                    if acc.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                // 响应头 + 残余 一次写出
                let mut out: Vec<u8> = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
                out.extend_from_slice(&enc_banner);
                cns.write_all(&out).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            });
        }

        let (mut app, local) = tokio::io::duplex(8192);
        let cfg = config_for(cns_addr);
        let pool = BufferPool::new();
        let c = Arc::clone(&cipher);
        tokio::spawn(async move {
            let _ = CnsClientTunnel::handle_tcp_proxy(
                local,
                target.to_string(),
                cfg,
                (*c).clone(),
                pool,
            )
            .await;
        });

        let mut got = vec![0u8; banner.len()];
        timeout(std::time::Duration::from_secs(5), app.read_exact(&mut got))
            .await
            .expect("banner must not be lost")
            .expect("read");
        assert_eq!(&got, banner);
    }

    /// 服务端拒绝握手时必须报错而不是当作可用隧道
    #[tokio::test]
    async fn handshake_rejection_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cns_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut b = [0u8; 256];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.0 403 Forbidden\r\n\r\n").await;
            }
        });

        let (app, local) = tokio::io::duplex(1024);
        let cfg = config_for(cns_addr);
        let pool = BufferPool::new();
        let cipher = CuteBiCipher::new(KEY);
        let err = CnsClientTunnel::handle_tcp_proxy(
            local,
            "example.com:443".to_string(),
            cfg,
            cipher,
            pool,
        )
        .await
        .expect_err("must fail");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        drop(app);
    }

    /// 明文伪装头里必须带上被混淆的目标（免流的根本），且目标解析正确
    #[tokio::test]
    async fn fake_header_carries_encrypted_target() {
        let seen = Arc::new(AtomicU64::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cns_addr = listener.local_addr().unwrap();
        let cipher = Arc::new(CuteBiCipher::new(KEY));
        let s = Arc::clone(&seen);
        let c = Arc::clone(&cipher);
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut b = [0u8; 1024];
            let n = sock.read(&mut b).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&b[..n]).to_string();
            // 头必须是明文 HTTP + Meng 头，且值不等于明文目标（已被混淆）
            if text.starts_with("GET / HTTP/1.1\r\n")
                && text.contains("Host: mclient.alipay.com\r\n")
                && text.contains("Meng: ")
                && !text.contains("203.0.113.7:443")
            {
                // 反向解出目标验证
                if let Some(line) = text.lines().find(|l| l.starts_with("Meng:")) {
                    if let Some(val) = line.split(':').nth(1) {
                        if let Ok(host) = c.decrypt_host(val.trim().as_bytes()) {
                            if host == "203.0.113.7:443" {
                                s.store(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        });

        let (app, local) = tokio::io::duplex(1024);
        let cfg = config_for(cns_addr);
        let pool = BufferPool::new();
        let cipher_owned = (*cipher).clone();
        let h = tokio::spawn(CnsClientTunnel::handle_tcp_proxy(
            local,
            "203.0.113.7:443".to_string(),
            cfg,
            cipher_owned,
            pool,
        ));
        // 立刻断开本地侧让会话结束
        drop(app);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), h).await;
        assert_eq!(seen.load(Ordering::Relaxed), 1, "obfuscated header wrong");
    }

    #[tokio::test]
    async fn cx_mode_sends_standard_rfc_connect_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let seen = Arc::new(AtomicU64::new(0));
        let s = Arc::clone(&seen);

        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut b = [0u8; 1024];
            let n = sock.read(&mut b).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&b[..n]).to_string();
            if text.starts_with("CONNECT 198.51.100.1:443 HTTP/1.1\r\n")
                && text.contains("Host: 198.51.100.1:443\r\n")
                && text.contains("Proxy-Connection: Keep-Alive\r\n")
            {
                s.store(1, Ordering::Relaxed);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await;
        });

        let (app, local) = tokio::io::duplex(1024);
        let mut cfg = config_for(proxy_addr);
        cfg.outbound_mode = "cx".to_string();
        let pool = BufferPool::new();
        let h = tokio::spawn(CnsClientTunnel::handle_tcp_proxy(
            local,
            "198.51.100.1:443".to_string(),
            cfg,
            CuteBiCipher::empty(),
            pool,
        ));
        drop(app);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), h).await;
        assert_eq!(seen.load(Ordering::Relaxed), 1, "CX CONNECT handshake failed");
    }

    #[tokio::test]
    async fn bd_mode_sends_baidu_connect_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let seen = Arc::new(AtomicU64::new(0));
        let s = Arc::clone(&seen);

        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut b = [0u8; 1024];
            let n = sock.read(&mut b).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&b[..n]).to_string();
            if text.starts_with("CONNECT 198.51.100.2:443@mclient.alipay.com:443 HTTP/1.1\r\n")
                && text.contains("Host: 153.3.236.22:443\r\n")
                && text.contains("With-At: mclient.alipay.com\r\n")
                && text.contains("X-T5-Auth: 683556433\r\n")
                && text.contains("User-Agent: baiduboxapp\r\n")
                && text.contains("Proxy-Connection: Keep-Alive\r\n")
            {
                s.store(1, Ordering::Relaxed);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await;
        });

        let (app, local) = tokio::io::duplex(1024);
        let mut cfg = config_for(proxy_addr);
        cfg.outbound_mode = "bd".to_string();
        cfg.bd_whitelist = Some("mclient.alipay.com".to_string());
        let pool = BufferPool::new();
        let h = tokio::spawn(CnsClientTunnel::handle_tcp_proxy(
            local,
            "198.51.100.2:443".to_string(),
            cfg,
            CuteBiCipher::empty(),
            pool,
        ));
        drop(app);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), h).await;
        assert_eq!(seen.load(Ordering::Relaxed), 1, "BD CONNECT handshake failed");
    }
}
