use serde::Deserialize;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

/// 客户端配置。
///
/// 兼容旧版字段名；新增项全部有默认值，旧 `client.json` 不改也能跑。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// SOCKS5 监听地址，空串 = 不启用
    #[serde(default = "default_socks5_listen")]
    pub socks5_listen: String,

    #[serde(default)]
    pub tproxy_listen: Option<String>,

    /// 进程 GID（防回环，配合 iptables `--gid-owner`）
    #[serde(default)]
    pub gid: Option<u32>,

    /// 出站隧道 socket 的 `SO_MARK`（十进制或 `0x...` 由 JSON 数字给出；0/None 不设置）。
    /// 与带策略路由表的 TUN 模块共存时用于直连底层蜂窝/Wi-Fi 网卡（如 0x1234 = 305419896）。
    #[serde(default)]
    pub outbound_mark: Option<u32>,

    /// CNS 服务端地址
    #[serde(default = "default_cns_server")]
    pub cns_server: String,

    #[serde(default)]
    pub cns_password: String,

    #[serde(default = "default_proxy_key")]
    pub proxy_key: String,

    #[serde(default = "default_udp_flag")]
    pub udp_flag: String,

    #[serde(default = "default_header_host")]
    pub header_host: String,

    /// 出站模式：`cns` (默认自建), `cx` (电信彩信), `bd` (百度直连)
    #[serde(default = "default_outbound_mode", alias = "mode")]
    pub outbound_mode: String,

    /// 百度模式专属白名单域名（留空默认 wx.tenpay.com）
    #[serde(default)]
    pub bd_whitelist: Option<String>,

    #[serde(default)]
    pub custom_header: Option<String>,

    #[serde(default = "default_true")]
    pub enable_tfo: bool,

    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,

    /// 是否启用 httpUDP 隧道（SOCKS5 UDP ASSOCIATE 依赖它）
    #[serde(default = "default_true")]
    pub enable_udp_tunnel: bool,

    /// eBPF cgroup v2 挂载路径（留空则自动检测）
    #[serde(default)]
    pub cgroup_path: Option<String>,

    /// SOCKS5 UDP relay 的监听地址；空串 = 自动复用 socks5_listen 的端口（推荐，
    /// 因为 SOCKS5 回复里的 BND.PORT 必须与 App 实际发送 UDP 的端口一致）
    #[serde(default)]
    pub socks5_udp_listen: String,

    /// 共享缓冲池容量（每方向 32KB）。默认 64 个 ≈ 2MB，适配手机内存。
    #[serde(default = "default_pool_cap")]
    pub buffer_pool_cap: usize,

    /// 出站隧道的 MTU 口径：非 0 时按它推导 TCP_MAXSEG 并**在 connect 之前**下发，
    /// 用来绕开「链路 MTU 小于隧道 MTU」造成的黑洞（大文件传到某个字节数就卡死）。
    /// 0 = 不钳制（默认，保持历史行为）。
    ///
    /// 取值建议：1350（对应 MSS 1310，覆盖 4G/5G 常见的 1400~1460 链路 MTU）。
    #[serde(default)]
    pub tun_mtu: u16,

    /// DNS 查询用的公网上游（`host:port`）。空串 = 用默认公网 DNS。
    ///
    /// # 为什么是公网地址而不是设备的运营商 DNS
    ///
    /// DNS 报文只含「查什么域名」，**不含「问哪台服务器」**，回包同样只是应答。
    /// 所以把上游换成公网 DNS，语义完全不变 —— 但能用了：设备的运营商 DNS
    /// （如中国移动 `120.80.80.80`）只在运营商网内可达，隧道对端在境外够不着，
    /// 原样转发必然有去无回（现象就是「TCP 正常、DNS 全挂」）。
    ///
    /// 这条查询走服务端的 `DnsTcpOverUdp`：TCP 流上 `[2字节长度][DNS报文]`，
    /// 由服务端转成 UDP 打给它自己配置的 `dns_upstream` 再回写。
    ///
    /// # 首选 / 兜底
    ///
    /// 这里指定的上游是**首选组**，服务端配置的 `dns_upstream` 列表是**备用组**
    /// （让后一个 RTT，约 20ms，才发出）。默认 v6 首选、v4 兜底：v6 出口正常时 v4 那条
    /// 根本不会发出去，v6 断掉时自动落到 v4，不会让 DNS 全挂。
    #[serde(default = "default_dns_upstream")]
    pub dns_upstream: String,
}

fn default_socks5_listen() -> String {
    "127.0.0.1:1080".to_string()
}
fn default_cns_server() -> String {
    "127.0.0.1:1254".to_string()
}
fn default_proxy_key() -> String {
    "Meng".to_string()
}
fn default_udp_flag() -> String {
    "httpUDP".to_string()
}
fn default_header_host() -> String {
    "mclient.alipay.com".to_string()
}
fn default_outbound_mode() -> String {
    "cns".to_string()
}
fn default_true() -> bool {
    true
}
fn default_timeout() -> u64 {
    60
}
fn default_pool_cap() -> usize {
    64
}
fn default_dns_upstream() -> String {
    // v6 首选。服务端把这里指定的上游当**首选组**立即发出，配置里的
    // `dns_upstream` 列表作为备用组让后一个 RTT（约 20ms）—— 所以 v6 挂掉时会自动落到 v4。
    "[2001:4860:4860::8888]:53".to_string()
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            socks5_listen: default_socks5_listen(),
            tproxy_listen: None,
            gid: None,
            outbound_mark: None,
            cns_server: default_cns_server(),
            cns_password: String::new(),
            proxy_key: default_proxy_key(),
            udp_flag: default_udp_flag(),
            header_host: default_header_host(),
            outbound_mode: default_outbound_mode(),
            bd_whitelist: None,
            custom_header: None,
            enable_tfo: default_true(),
            timeout_seconds: default_timeout(),
            enable_udp_tunnel: default_true(),
            cgroup_path: None,
            socks5_udp_listen: String::new(),
            buffer_pool_cap: default_pool_cap(),
            tun_mtu: 0,
            dns_upstream: default_dns_upstream(),
        }
    }
}

impl ClientConfig {
    /// 从 JSON 读取。解析失败必须返回错误（不再静默使用默认配置）。
    pub fn from_file<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let content = fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))?;
        let cfg: ClientConfig = serde_json::from_str(&content)
            .map_err(|e| anyhow::anyhow!("invalid JSON in {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.cns_server.trim().is_empty() {
            anyhow::bail!("cns_server must not be empty");
        }
        // 空 udp_flag 会让服务端 `header_str.contains("")` 恒真 —— 每个 TCP 会话都被
        // 判成 httpUDP。但彩信 (cx) 与百度 (bd) 模式无需自建 VPS 头，仅 cns 模式需要。
        if self.outbound_mode.eq_ignore_ascii_case("cns") {
            if self.udp_flag.is_empty() {
                anyhow::bail!("udp_flag must not be empty in cns mode");
            }
            if self.proxy_key.trim().is_empty() {
                anyhow::bail!("proxy_key must not be empty in cns mode");
            }
        }
        // 伪装头是逐字节拼出来的，值里混进 CR/LF 会直接产出畸形请求
        for (name, value) in [
            ("header_host", self.header_host.as_str()),
            ("proxy_key", self.proxy_key.as_str()),
            ("udp_flag", self.udp_flag.as_str()),
        ] {
            if value.contains('\r') || value.contains('\n') || value.contains('\0') {
                anyhow::bail!("{name} must not contain CR/LF/NUL");
            }
        }
        if let Some(extra) = self.custom_header.as_deref() {
            if extra.contains("\r\n\r\n") || extra.contains('\0') {
                anyhow::bail!("custom_header must not contain an empty line or NUL");
            }
        }
        // 让明显写错的地址在启动时就报错，而不是等第一个请求
        if !self.socks5_listen.is_empty() {
            self.socks5_listen.parse::<SocketAddr>().map_err(|e| {
                anyhow::anyhow!("invalid socks5_listen '{}': {e}", self.socks5_listen)
            })?;
        }
        if self.timeout_seconds == 0 {
            anyhow::bail!("timeout_seconds must be > 0");
        }
        match self.outbound_mode.to_ascii_lowercase().as_str() {
            "cns" | "cx" | "bd" => {}
            other => anyhow::bail!("outbound_mode must be \"cns\", \"cx\" or \"bd\", got \"{other}\""),
        }
        if !self.socks5_udp_listen.is_empty() {
            self.socks5_udp_listen.parse::<SocketAddr>().map_err(|e| {
                anyhow::anyhow!("invalid socks5_udp_listen '{}': {e}", self.socks5_udp_listen)
            })?;
        }
        if self.buffer_pool_cap == 0 {
            anyhow::bail!("buffer_pool_cap must be > 0");
        }
        // 每项 32 KB：写错一个零就是几百 MB 常驻，手机直接被系统杀掉
        if self.buffer_pool_cap > 4096 {
            anyhow::bail!(
                "buffer_pool_cap={} 过大（每项 32KB，4096 项已约 128MB），请用 64~512",
                self.buffer_pool_cap
            );
        }
        // 0 = 不钳制；非 0 必须落在 IPv6 最低 MTU（1280）到以太网 MTU（1500）之间，
        // 否则钳出来的 MSS 反而制造新的黑洞。
        if self.tun_mtu != 0 && !(1280..=1500).contains(&self.tun_mtu) {
            anyhow::bail!(
                "tun_mtu={} 非法：0=不钳制，或 1280..=1500（4G/5G 建议 1350）",
                self.tun_mtu
            );
        }
        // 写错的 DNS 上游不会在启动时报错，而是等到第一条查询才静默失败 ——
        // 表现成「TCP 正常、网页打不开」，排查成本极高。空串是合法的
        // （= 不接管 DNS），非空则必须是带端口的 `host:port`。
        //
        // 这里**不**自动补 `:53`：拼 CONNECT 时用的是原始字符串，
        // 校验时补了端口而使用时不补，会变成两套语义。
        // 端口必须是 53 —— 服务端靠 `ends_with(":53")` 识别 DnsTcpOverUdp。
        let dns = self.dns_upstream.trim();
        if !dns.is_empty() {
            let addr: std::net::SocketAddr = dns.parse().map_err(|e| {
                anyhow::anyhow!(
                    "invalid dns_upstream '{dns}': {e} (expected `host:port`, IPv6 needs brackets)"
                )
            })?;
            if addr.port() != 53 {
                anyhow::bail!(
                    "dns_upstream '{dns}' 的端口必须是 53：服务端靠 `:53` 结尾识别 \
                     DnsTcpOverUdp 会话，其它端口会走普通 TCP 隧道"
                );
            }
        }

        Ok(())
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_seconds)
    }

    /// 握手响应缓冲上限
    pub fn max_handshake_response(&self) -> usize {
        16 * 1024
    }

    /// 提取百度模式白名单（若配置多条逗号分隔，取首个有效域名；留空默认 wx.tenpay.com）
    pub fn get_bd_whitelist(&self) -> &str {
        if let Some(w) = self.bd_whitelist.as_deref() {
            let trimmed = w.trim();
            if !trimmed.is_empty() {
                return trimmed.split(',').next().unwrap_or(trimmed).trim();
            }
        }
        "wx.tenpay.com"
    }

    /// 渲染免流伪装头。
    ///
    /// `[PROXY_KEY]` 占位符在模板里出现两次是合法的（既要带目标也要带标志），
    /// 这里保持与旧实现相同的单一替换语义，避免模板行为漂移。
    pub fn render_fake_header(&self, encrypted_target: &str) -> Vec<u8> {
        if let Some(tpl) = self.custom_header.as_ref() {
            let rendered = tpl
                .replace("[HOST_HEADER]", &self.header_host)
                .replace("[PROXY_KEY]", &self.proxy_key)
                .replace("[ENCRYPTED_TARGET]", encrypted_target);
            return normalize_header(&rendered);
        }
        normalize_header(&format!(
            "GET / HTTP/1.1\r\nHost: {}\r\n{}: {}\r\n\r\n",
            self.header_host, self.proxy_key, encrypted_target
        ))
    }

    /// httpUDP 会话的开关头（旧实现定义了但**从未被调用**，导致新客户端
    /// 完全无法使用 UDP 免流通道）
    pub fn render_udp_header(&self) -> Vec<u8> {
        normalize_header(&format!(
            "GET / HTTP/1.1\r\nHost: {}\r\n{}: on\r\n\r\n",
            self.header_host, self.udp_flag
        ))
    }
}

/// 保证头以 `\r\n\r\n` 结尾且不含裸 `\n`（部分模板手写容易漏 CRLF，
/// 服务端会一直等不到头部结束符）
fn normalize_header(s: &str) -> Vec<u8> {
    let unified = s.replace("\r\n", "\n").replace('\n', "\r\n");
    let mut out = unified.into_bytes();
    if !out.ends_with(b"\r\n\r\n") {
        if out.ends_with(b"\r\n") {
            out.extend_from_slice(b"\r\n");
        } else {
            out.extend_from_slice(b"\r\n\r\n");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_write(name: &str, content: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("cns-client-cfg-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn legacy_json_still_loads_with_new_defaults() {
        let p = tmp_write(
            "legacy.json",
            r#"{
  "socks5_listen": "127.0.0.1:1080",
  "cns_server": "1.2.3.4:1254",
  "cns_password": "pw",
  "proxy_key": "Meng",
  "udp_flag": "httpUDP",
  "header_host": "mclient.alipay.com",
  "custom_header": null,
  "enable_tfo": true,
  "timeout_seconds": 60
}"#,
        );
        let cfg = ClientConfig::from_file(&p).unwrap();
        assert!(cfg.enable_udp_tunnel);
    }

    #[test]
    fn broken_json_is_an_error_not_a_default() {
        let p = tmp_write("broken.json", r#"{"cns_server": "1.2.3.4:1254" "timeout_seconds": 60}"#);
        let err = ClientConfig::from_file(&p).unwrap_err();
        assert!(err.to_string().contains("invalid JSON"), "{err}");
    }

    #[test]
    fn semantic_validation_rejects_dangerous_values() {
        assert!(ClientConfig { timeout_seconds: 0, ..Default::default() }.validate().is_err());

        assert!(ClientConfig { cns_server: "  ".to_string(), ..Default::default() }
            .validate()
            .is_err());

        // socks5_listen 空串 = 不启用，必须合法
        assert!(ClientConfig { socks5_listen: String::new(), ..Default::default() }
            .validate()
            .is_ok());

        assert!(ClientConfig { socks5_listen: "not-an-addr".to_string(), ..Default::default() }
            .validate()
            .is_err());

        // 默认配置本身必须自洽
        ClientConfig::default().validate().unwrap();
    }

    #[test]
    fn cx_and_bd_modes_can_have_empty_proxy_key_and_udp_flag() {
        let cx_json = r#"{
            "mode": "cx",
            "cns_server": "10.0.0.200:80",
            "proxy_key": "",
            "udp_flag": ""
        }"#;
        let p = tmp_write("cx.json", cx_json);
        assert!(ClientConfig::from_file(&p).is_ok());

        let bd_json = r#"{
            "mode": "bd",
            "cns_server": "163.177.17.189:443",
            "proxy_key": "",
            "udp_flag": "",
            "bd_whitelist": "wx.tenpay.com"
        }"#;
        let p2 = tmp_write("bd.json", bd_json);
        assert!(ClientConfig::from_file(&p2).is_ok());
    }

    #[test]
    fn new_relay_options_validate_and_parse() {
        // 非法 socks5_udp_listen 被拒绝，空串合法
        assert!(ClientConfig { socks5_udp_listen: "abc".to_string(), ..Default::default() }
            .validate()
            .is_err());
        assert!(ClientConfig { socks5_udp_listen: String::new(), ..Default::default() }
            .validate()
            .is_ok());

        // buffer_pool_cap = 0 会让缓冲池永远拿不到复用收益，直接拒绝
        assert!(ClientConfig { buffer_pool_cap: 0, ..Default::default() }.validate().is_err());

        // 默认值必须自洽
        let d = ClientConfig::default();
        d.validate().unwrap();
        assert_eq!(d.buffer_pool_cap, 64);
    }

    #[test]
    fn fake_header_contains_required_parts() {
        let cfg = ClientConfig::default();
        let h = cfg.render_fake_header("abc123=");
        let s = String::from_utf8(h).unwrap();
        assert!(s.starts_with("GET / HTTP/1.1\r\n"));
        assert!(s.contains("Host: mclient.alipay.com\r\n"));
        assert!(s.contains("Meng: abc123=\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[test]
    fn udp_header_uses_udp_flag_not_proxy_key() {
        let cfg = ClientConfig { udp_flag: "httpUDP".to_string(), ..Default::default() };
        let s = String::from_utf8(cfg.render_udp_header()).unwrap();
        assert!(s.contains("httpUDP: on\r\n"), "{s}");
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[test]
    fn custom_header_template_is_rendered_and_normalized() {
        let cfg = ClientConfig {
            custom_header: Some(
                "GET /index.html HTTP/1.1\nHost: [HOST_HEADER]\n[PROXY_KEY]: [ENCRYPTED_TARGET]\nConnection: keep-alive\n".to_string(),
            ),
            ..Default::default()
        };
        let s = String::from_utf8(cfg.render_fake_header("XYZ=")).unwrap();
        let bytes = s.as_bytes();
        assert!(bytes.ends_with(b"\r\n\r\n"));
        assert!(!s.contains("[HOST_HEADER]"));
        assert!(!s.contains("[PROXY_KEY]"));
        assert!(!s.contains("[ENCRYPTED_TARGET]"));
        assert!(s.contains("Host: mclient.alipay.com"));
        assert!(s.contains("Meng: XYZ="));
    }

    #[test]
    fn normalize_header_idempotent_on_good_input() {
        let good = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(normalize_header(good), good.as_bytes());
        // 单 \n 输入必须被升级为 CRLF
        let out = normalize_header("GET / HTTP/1.1\nHost: a\n");
        assert_eq!(String::from_utf8(out).unwrap(), "GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    }

    /// 默认上游必须是 v6 —— 「优先 v6、v4 兜底」里 v6 这一半的落点。
    #[test]
    fn default_dns_upstream_is_ipv6_port_53() {
        let cfg = ClientConfig::default();
        let addr: std::net::SocketAddr =
            cfg.dns_upstream.parse().expect("默认 dns_upstream 必须可解析");
        assert!(addr.is_ipv6(), "默认上游必须是 v6，实际 {}", cfg.dns_upstream);
        assert_eq!(addr.port(), 53);
        assert!(cfg.dns_upstream.ends_with(":53"), "服务端靠 :53 结尾分流");
    }

    /// 写错的 dns_upstream 必须在启动时就被拒，而不是等第一条查询静默失败。
    #[test]
    fn validate_rejects_broken_dns_upstream() {
        // 空串合法（= 不接管 DNS）
        ClientConfig { dns_upstream: String::new(), ..Default::default() }.validate().unwrap();

        // 缺端口：拼出来的 CONNECT 目标不以 :53 结尾，服务端会当成普通 TCP
        let e = ClientConfig { dns_upstream: "8.8.8.8".to_string(), ..Default::default() }
            .validate()
            .unwrap_err();
        assert!(e.to_string().contains("dns_upstream"), "{e}");

        // v6 少了方括号
        assert!(ClientConfig {
            dns_upstream: "2001:4860:4860::8888:53".to_string(),
            ..Default::default()
        }
        .validate()
        .is_err());

        // 端口不是 53：服务端不会识别成 DnsTcpOverUdp
        let e = ClientConfig { dns_upstream: "8.8.8.8:5353".to_string(), ..Default::default() }
            .validate()
            .unwrap_err();
        assert!(e.to_string().contains("53"), "{e}");

        // 合法形态
        for up in ["[2001:4860:4860::8888]:53", "8.8.8.8:53"] {
            ClientConfig { dns_upstream: up.to_string(), ..Default::default() }
                .validate()
                .unwrap();
        }
    }
}
