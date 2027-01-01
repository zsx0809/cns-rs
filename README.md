# cns-rs (CuteBi Network Suite - Rust Edition)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg)](https://www.rust-lang.org)
[![Platform](https://img.shields.io/badge/Server-Linux%20(musl%20static)-green)]()
[![Platform](https://img.shields.io/badge/Client-Android%20arm64%20(musl%20static)-blue)]()
[![Release](https://img.shields.io/github/v/release/zsx0809/cns-rs?color=brightgreen)](https://github.com/zsx0809/cns-rs/releases)

基于纯异步 Rust（**Tokio 1.x** + **Socket2** + **Tokio-Util**）对经典免流/网络穿透工具 **CuteBi Network Suite (CNS / CLNC)** 的重构。

标准 **Cargo Workspace** 多组件架构：**单一二进制 `cns`**（同一份文件既是服务端也是客户端，
角色由调用名决定）、**Android Magisk / KernelSU / APatch 模块**。与原版 Go/C 保持**协议级双向兼容**
（伪装头格式、`(%>w<%)` 特征串、`httpUDP` 帧、`tcpDNS` 报文、粘包与密钥流游标语义全部逐字节对齐）。

> **免流原理说明**：CNS 类工具的免流本质是**用合法免流域名的 HTTP 伪装头替换真实目标地址**，隧道里所有 TCP/UDP/DNS 会话都必须携带这个请求头。`cns-rs` 不做任何"绕过计费系统"的事，它只是一个协议实现与性能工程；能否免流取决于你的运营商规则。**请仅在你拥有合法使用权的 SIM 与自建服务端上使用。**

---

## ⚡ 与原版 Go/C 实现的差异（可验证部分）

| 维度 | 原版 Go 服务端 / C 客户端 | cns-rs | 依据 |
| :--- | :--- | :--- | :--- |
| 运行模型 | Go GC + 每连接 goroutine | Tokio 多线程调度、无 GC 抖动 | 语言层事实 |
| 转发热路径 | 每包一次日志/拷贝 | 原位异或 + 32KB 缓冲池复用（`BufferPool`） | `cns-core::transport::pump` |
| 代理入口 | TUN 虚拟网卡（用户态拷贝） | **eBPF 内核双栈透明代理**（cgroup/connect4+connect6，无需 `ip6table_nat` 与 TUN） | 见「eBPF 双栈透明代理」 |
| 半关闭 | `try_join!`：单向 EOF 掐断另一向 | `join!` + 显式 `shutdown`，SSH/HTTPS banner 不丢 | `pump.rs` 有回归测试 |
| 并发保护 | 无（原版靠系统 fd 上限） | 全局信号量 + 单 IP 并发上限 + 排水式优雅停机 | `cns-server::serve` |
| 监听地址 | 只绑一个族 | `[::]:port` 默认**双栈**（v4-mapped 一并接受） | 回归测试 `dualstack_listener_accepts_ipv4_clients` |
| 坏帧处理 | 解码失败原地不动 → 会话活锁 | 解码失败即终止会话并计数 | `tunnel::udp` 回归测试 |
| 目标滥用 | 服务端可对任意内网地址回源（SSRF 跳板） | **默认拒绝私网/环回/链路本地/云元数据**，需显式放行 | `config::is_restricted_ip` |
| IPv6 地址 | 各处手写 `host:port` 拼接 | 单一归一化入口，**IPv6 进 URL 必带方括号**，shell 与进程同源 | `cns-core::net_addr` |
| 远程二进制 | 无校验直接落地 | `sha256sums.txt` 强校验，取不到清单即拒绝安装 | `install.sh::verify_sha256` |

关于**内存与吞吐**：本仓库不写"1.5MB 微内核""降低 10 倍"这类无法复核的数字。想验证请用 `bash scripts/bench.sh` —— 它跑单向吞吐、并发建连、DNS 延迟分位、RSS 与 fd 数，方法学细节写在脚本头部注释里。手机上的真实体验请用 `su -c /data/adb/modules/cns_rs/检测.sh` 在设备上复测。

---

## 🔄 兼容性矩阵

| 组合 | 状态 | 说明 |
| :--- | :--- | :--- |
| 新客户端 ↔ 新服务端 | ✅ | 完整支持 TCP / tcpDNS / httpUDP / httpDNS |
| 新客户端 ↔ 老服务端 (Go/C) | ✅ | 伪装头、`(%>w<%)`、粘包与游标语义逐字节对齐；`httpUDP` 依赖老服务端已具备的帧格式 |
| 老客户端 (`clnc`) ↔ 新服务端 | ✅ | 支持特征头、`httpUDP` 帧、`tcpDNS`、首包粘包还原 |
| 老客户端 ↔ 新客户端（同机） | ⚠️ | 老 `clnc` 需要 TUN；本实现已不提供 TUN（见下） |

---

## 🚀 核心机制

### 1. 伪装头与会话目标

所有会话（TCP、`tcpDNS`、`httpUDP`）都以一个 HTTP 请求头开场：

```http
GET / HTTP/1.1
Host: mclient.alipay.com
Meng: <base64(XOR("1.1.1.1:443\0"))>
```

* `Host` 为运营商免流白名单域名（可配 `header_host`）；
* `Meng`（`proxy_key` 可配）携带被**混淆**后的真实目标；未设口令时该值为明文 `host:port`；
* `custom_header` 支持模板占位符 `[HOST_HEADER]` / `[PROXY_KEY]` / `[ENCRYPTED_TARGET]`，脚本自动补全 CRLF。

⚠️ **关于「加密」**：CNS 的 `mask[i] = password[i] | i` 是**混淆**，不是密码学加密。密钥流仅由口令决定、每个会话都从 0 开始，而明文起始是固定的 `GET / HTTP/1.1` —— 已知明文可直接恢复密钥流前缀。它的作用是躲过 DPI 特征匹配，不提供机密性与完整性。若需要真正的加密，请自行在隧道外再叠一层。

### 2. 隧道复用

免流的代价是「每个会话都要一次 HTTP 握手」。老客户端**每个 DNS 查询新建一条到 VPS 的 TCP 连接**，App 冷启动几十个域名 = 几十个并发外连，握手开销远超查询本身，也是发热与断流主因。

`cns-client` 用 `outbound::mux`：一条长连接承载同一目标的多个并发请求，读写两个方向各自维护连续密钥流。

### 3. DNS：全程直连

**eBPF 模式只劫持 TCP。** UDP/53 由系统网络栈直接发往运营商 DNS（~30ms），
不进隧道、不做本地中继，也不拦截 AAAA。

曾经实现的本地 DNS 中继（含 `IP_RECVORIGDSTADDR` 原始目标捕获、`IP_TRANSPARENT`
源地址镜像回包、AAAA NODATA 拦截、上游竞速与缓存）已整体移除，原因是这台设备上三条硬约束：

* `cgroup/udp4_sendmsg` 钩子实测 `calls=0` —— Android 的 netd 与各 App 的 DNS 库一律先 `connect()` 再 `send()`，走的是 `connect4/connect6`，sendmsg 钩子永远等不到调用；
* `cgroup/udp4_recvmsg` 无法读取 `ctx->msg_src_ip4`（只读即 EACCES），拿不到「谁在收包」，无法还原回包来源；
* 在 `connect4` 里改写已连接的 UDP/53 会让 netd 校验源地址失败、超时 5s 后整机断网 —— 因为 connected UDP socket 的 peer 已被改写，内核只接受源地址等于 peer 的回包，而伪造原 DNS 源地址又不匹配 peer，两头堵死。

隧道本身仍支持 IPv6 目标（`connect6` + `tuple_dst_map` 双栈对称），只是不在 DNS 层做任何干预。

### 4. httpUDP 通道

> 透明代理（eBPF）**不转发 UDP**。这里说的是 **SOCKS5 UDP ASSOCIATE** 显式走隧道的路径，供需要让 UDP 走免流域名的应用手动指定 SOCKS5 代理使用。

免流场景下 UDP 只有 53 端口在网关侧可达，且 53 有严格网关限制，因此 UDP 若要同行只能靠 `httpUDP`。帧格式：

```
[2 字节小端 pkg_len][flag0][0][0][addr_type][IP][2 字节大端 port][payload]
```

客户端已接通：`SOCKS5 UDP ASSOCIATE → UdpRelay → httpUDP 隧道`。relay 维护**来源 allowlist**，未做过 ASSOCIATE 的地址一律拒绝，避免被当成开放 UDP 反射器。

### 5. 抗断流

* `SO_KEEPALIVE` + `TCP_KEEPIDLE=30/INTVL=10/CNT=6`：基站/光猫 NAT 表项老化才是「假连接」主因；
* `TCP_FASTOPEN_CONNECT`：客户端出站首写携带 SYN 数据；
* 隧道空闲超时后自动回收并在下一次请求时重建；驱动任务退出时立即让所有在途请求失败，不干等到超时。

### 6. eBPF 双栈透明代理（唯一劫持路径）

Android GKI 内核默认没有编译 `ip6table_nat`（没有 IPv6 NAT 表），传统的
`iptables -t nat -j REDIRECT` 只能拦 IPv4。`cns-rs` 的答案是**原生零依赖 eBPF 双栈透明代理**，
它是**唯一**的劫持路径，iptables REDIRECT / TPROXY 两条老路已整体删除：

* **拦截点**：内核 cgroup v2 挂载点上附加 `cgroup/connect4` 与 `cgroup/connect6`，
  在 `connect()` 系统调用时捕获真实目的地址并把目标改写成
  `127.0.0.1:proxy_port` / `[::1]:proxy_port`；
* **原始目标还原**：`sockops` 的 `BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB` 把客户端
  源端口四元组与原始目标关联写进 `tuple_dst_map`，代理端 accept 后用
  `peer_addr()` 回查（5 次 × 1ms 自旋），查到即删防 LRU 堆积；
* **防回环**：判据全在内核里 —— **服务端 IP + 端口双重匹配**（放行连服务端自己的
  连接，两者必须同时成立）→ 回环地址（`127/8`、`::1`、`::ffff:127/8`、`fe80::/10`）→
  `bpf_get_current_pid_tgid() >> 32` 匹配自身 PID → `bpf_get_current_uid_gid() >> 32`
  匹配自身 GID。PID 判据规避了 Android Bionic 下 `setgid` 不跨线程广播的缺陷。
  服务端判据必须 IP + 端口同时匹配：只按端口放行等于把「任何主机的这个端口」都当
  服务端直连放出去（用户访问别人同端口的服务会绕过隧道、泄露真实 IP），只按 IP
  不放行端口又会让隧道连接自己被劫持成环；
* **挂载语义**：`flags=0`（独占替换）。开机后 netd 已用 `flags=0` 占住
  connect4 / connect6 / sock_ops 槽位；槽位上已有独占程序时再挂 `BPF_F_ALLOW_MULTI`
  会被内核直接 EPERM。`flags=0` 是**替换**语义，把 netd 的钩子顶掉、自己独占 ——
  实测顶掉 netd 的 cgroup 钩子不影响联网；
* **零外部 C 库依赖**：客户端纯 Rust 实现 ELF 字节码解析、重定位与 `bpf()`
  系统调用（aarch64 上 `__NR_bpf = 280`），不依赖 `libbpf`，单二进制独立运行；
* **优雅解挂**：`Drop` 自动 detach；`cns_rules.sh stop` 另有一段内嵌 ctypes
  脚本用 `BPF_PROG_QUERY` / `BPF_PROG_GET_ID_BY_FD` / `BPF_PROG_DETACH`
  清残留，兼容被 `kill -9` 过的场景，不会留下孤儿挂载拦截全机流量。

> ⚠️ **eBPF 模式下的两个已知缺口**：
> - `allowApps`（按 UID 放行）尚未生效：UID 白名单还没进 BPF 表。当前逃逸口只有
>   GID 3004 与 cns-client 自身 PID。
> - `allowWifi`（WiFi 下不走代理）尚未生效：cgroup/connect 钩子拿不到出口网卡。

---

## 📦 产物与部署

**产物不入库**，GitHub Releases 是唯一权威来源。CI 在打 tag 时上传两个二进制、
`sha256sums.txt` 与模块 zip，`install.sh` 从 `releases/latest/download/` 拉取。

```text
cns-rs/
├── configs/         # 配置样例：client.json（手机端）、server.json（VPS 端）
├── scripts/         # build.sh / build_bpf.sh / build_module.py / bench.sh
├── android-module/  # Magisk / KernelSU / APatch 模块源码（源码目录内不存二进制副本）
├── crates/          # Rust workspace
├── dist/            # 本地构建产物目录（不入库）
└── install.sh       # 对外安装入口，必须留在根目录
```

**单一二进制**：客户端与服务端是同一个文件，**角色由调用名决定**（见
`crates/cns/src/main.rs`）。部署时改个名字就行 —— 模块脚本里的
`pkill -x cns-client`、systemd unit 的 `ExecStart=`、OpenRC 的 `command=`
全都不用改。

| 调用名 | 角色 |
| :--- | :--- |
| `cns-client` | 客户端：透明代理 + SOCKS5 + eBPF |
| `cns-server` | 服务端：隧道中继 |
| `cns run` / `cns serve` | 同上（没改名时的显式子命令写法） |

| 产物 | 目标三元组 | 链接方式 | 编译角色 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `cns-x86_64` | `x86_64-unknown-linux-musl` | **静态** | `--features server`（不链 eBPF/客户端） | VPS（改名 `cns-server`） |
| `cns-aarch64` | `aarch64-unknown-linux-musl` | **静态** | 双角色（默认） | ARM 服务器 |
| `cns-client-aarch64` | `aarch64-unknown-linux-musl` | **静态** | `--features client`（不链服务端） | 手机模块 `Core/cns-client` |
| `sha256sums.txt` | — | — | — | `install.sh` 下载校验依据 |

`cns` crate 提供 `client` / `server` feature（默认全开保持双角色兼容），按部署角色
`--no-default-features --features server|client` 构建可让 fat LTO 完全剔除另一角色代码与
`aya`/`object` 依赖，显著缩小静态二进制体积。

```bash
bash scripts/build.sh                 # 构建 dist/cns-x86_64（server-only）与 dist/cns-aarch64（双角色）
bash scripts/build.sh --arch aarch64  # 只构建指定架构
python3 scripts/build_module.py       # 打包模块 zip（优先注入 dist/cns-client-aarch64，回退 dist/cns-aarch64）
```

`scripts/build.sh` 会**断言**产物为 `statically linked`，并对同架构产物实跑
`--version` 自检；不满足即中止。

> **为什么不再有 Android 专用产物**：musl 静态二进制在 Android 上用 root
> 本来就能直接跑，不需要 NDK 交叉编译链，也不需要 `/system/bin/linker64`。
> 砍掉这条链路后，每个架构只剩一个产物，CI 也少一个 job 步骤。

---

## ⚡ 一键部署服务端（Linux VPS）

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/zsx0809/cns-rs/main/install.sh)
```

脚本行为：
* 识别发行版与架构，配置 systemd / OpenRC 守护与开机自启；
* 预编译静态二进制从 **GitHub Releases → 加速镜像 → raw 兜底** 顺序获取，并与 `sha256sums.txt` 逐字节比对；**取不到清单或校验不通过即拒绝安装**；
* 交互式设置端口/口令/伪装域名，结束后打印可直接粘进手机模块的配置块；
* `bash install.sh update` 原子替换并重启（先停服务再覆盖，避免 `ETXTBSY`），更新同样走 SHA-256 校验；
* 安装与更新结束后执行 `verify_running()`：确认进程活着 **且** `listen_addr` 的端口真的处于 LISTEN
  （`ss` → `netstat` → `/proc/net/tcp*` 状态 `0A` 三级兜底）。「进程在跑但一个端口都没 bind 上」在旧版会被打印成「安装成功」。

服务端 `configs/server.json`（全部字段可省略，省略即取默认）：

```json
{
  "listen_addr": ["[::]:1254"],
  "proxy_key": "Meng",
  "udp_flag": "httpUDP",
  "encrypt_password": "换成你的口令",
  "tcp_timeout": 300,
  "udp_timeout": 30,
  "enable_dns_tcp_over_udp": true,
  "enable_tfo": false,
  "dns_upstream": ["[2001:4860:4860::8888]:53", "[2606:4700:4700::1111]:53", "8.8.8.8:53"],
  "prefer_family": "auto",
  "outbound_mss": 1260,
  "happy_eyeballs_ms": 200
}
```

**安全默认值**（这些都会导致行为变化）：

1. **配置解析失败即拒绝启动**。旧版会 `warn` 后静默使用默认配置，而默认 `encrypt_password` 为空 = 明文开放代理；一个逗号写错就把节点变成公开转发器。
2. **默认拒绝回源到私网/环回/链路本地/云元数据**。协议允许客户端在头里指定任意目标，无守卫即是打内网和偷 `169.254.169.254` 凭据的跳板。需要内网回源时设 `allow_private_targets: true`。
3. **`enable_httpdns` 默认 false**：公开递归解析器有滥用面。
4. **默认双栈监听**：`[::]:port` 同时接受 IPv4。v0.1.x 无条件 `set_only_v6(true)`，导致 IPv4-only 移动网络完全连不上。

---

## 📱 Android 模块

```bash
python3 scripts/build_module.py  # 自动使用 dist/cns-client-aarch64（改名为 Core/cns-client）
# 产物：dist/cns-rs-v<版本>-magisk-ksu-apatch-arm64.zip (+ .sha256)
```

在 Magisk / KernelSU / APatch 中刷入，模块安装到 `/data/adb/modules/cns_rs/`（另有软链接 `/data/免流模式/`）。

**端口只有一个真源**：运行参数全部来自 `modes/<模式>.json`（`tproxy_listen` / `socks5_listen`），`config.ini` 只做模式选择与调度开关。脚本从 JSON 读出 `cns_server` 的端口**与解析出的 IP** 逐条写进内核白名单。

控制命令（ASCII 别名 `start.sh/stop.sh/status.sh` 与中文名等价，规避部分终端对中文路径的编码问题）：

```bash
su -c /data/adb/modules/cns_rs/开启.sh      # 或 start.sh
su -c /data/adb/modules/cns_rs/关闭.sh      # 或 stop.sh
su -c /data/adb/modules/cns_rs/检测.sh      # 或 status.sh（含连通性自检）
su -c /data/adb/modules/cns_rs/检测.sh -q   # 只跑 status + ebpf，跳过联网探测
```

KSU / APatch 可在模块列表点【操作 / Action】一键开关。

客户端 `modes/联通.json`：

> **`cns_server` 的地址写法（IPv6 必读）**
>
> | 写法 | 结果 |
> |---|---|
> | `14.215.182.75:1254` | 正常 |
> | `[2001:db8::1]:13872` | **IPv6 推荐写法**（RFC 3986） |
> | `2001:db8::1:13872` | 兼容接受：脚本会自动补方括号 |
> | `example.com:443` | 正常，并解析出全部 A/AAAA 逐条放行 |
> | `[fe80::1%wlan0]:1254` | **拒绝**：链路本地地址带 zone id 无意义，报错而不是静默改地址 |
>
> 为什么必须方括号：curl 严格按 RFC 3986 解析 URL，`http://2a0c:…::12c:13872/` 是**非法 URL**
> （curl `exit 3`，`%{http_code}` 恒为 `000`）。而 Rust 的 `getaddrinfo` 反而能猜出这个串——
> 于是旧版检测脚本把「脚本自己拼错 URL」报成「服务端不可达」，白查半天。
>
> 歧义的根源：IPv6 分组最长 4 个十六进制字符，`::12c` 后面再跟 5 位数字必然是端口；
> 但 `::1:80` 就是一个合法 IPv6 地址（`0:0:0:0:0:1:80:0`），不是「`::1` 的 80 端口」。
> 需要「完整地址 + 自定义端口」时，唯一无歧义的写法是方括号。

```json
{
  "cns_server": "你的服务端IP:1254",
  "cns_password": "与服务端一致的口令",
  "proxy_key": "Meng",
  "header_host": "mclient.alipay.com",
  "tproxy_listen": "[::]:7750",
  "socks5_listen": "127.0.0.1:1080",
  "gid": 3004,
  "enable_tfo": true,
  "enable_udp_tunnel": false,
  "buffer_pool_cap": 64,
  "tun_mtu": 1350
}
```

* `tun_mtu`：**非 0 时**按它推导 MSS（v4 = `tun_mtu - 40`，v6 = `tun_mtu - 60`）并**在 connect 之前**下发 `TCP_MAXSEG` 到出站隧道 socket。`0`（默认）= 不钳制；蜂窝链路建议 `1350`，范围 1280..=1500。
* `gid: 3004` 必须保留：它是 BPF 里「放行 cns-client 自身出站」的最后一道判据，缺失会自连成环。**进程先建好所有监听 socket、之后才切 GID**（顺序反了会让监听口落进劫持范围）。
* `enable_udp_tunnel`：eBPF 模式下只影响 SOCKS5 UDP ASSOCIATE。透明代理本身**不处理 UDP** —— BPF 只有 `connect4`/`connect6`/`sockops` 三个 TCP 钩子，UDP/53 与 UDP/443 全部直连。
* 配置里**不允许出现未知字段**（`deny_unknown_fields`）：写错名字或写了一个并不存在的字段会直接启动失败，而不是静默忽略 —— 后者曾让"按文档配好了却没生效"变成一类查不出来的故障。

---

## 🎯 用户态 MSS：解决「图片加载失败」

现场实测的三条硬约束决定了只能走用户态：

```text
$ cat /sys/class/net/rmnet_data1/mtu
1400                                    # 蜂窝数据面，不是 1500
$ cat /proc/sys/net/ipv4/tcp_mtu_probing
0                                       # PMTUD 失败后不会自愈
$ iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
iptables: No chain/target/match by that name.   # 内核没有 xt_TCPMSS
```

也就是说：MSS 一直按 1500 算（1460），真实路径只有 1400，中间设备把大包
**静默丢弃且不回 ICMP too big** —— 小请求（HTML）能过，图片/视频封面这类大响应永久重传。

对策（全部在代码里，不依赖任何 iptables target）：

* `tun_mtu` → 监听与出站 socket 在 **connect/listen 之前**下发 `TCP_MAXSEG`。顺序是硬要求：实测 connect 后再设，内核会按已有路由重夹一次（设 1310 读回 1288），等于没做。
* 启动时把 `net.ipv4.tcp_mtu_probing` 置 1，作为「路径中段更小」时的第二道防线。
* `--stats` 会打印 `mtu=1300 mss(v4=1260 v6=1240)` 与本机**最小可用接口 MTU**。

### 回源双栈择优

`prefer_family=auto`（默认）时，服务端对目标域名的 v4/v6 候选按 RFC 8305
**先 v6 首发、`happy_eyeballs_ms` 后错峰并发 v4**，第一个成功者胜出、其余立即释放。
显式写 `ipv4` / `ipv6` 会锁族（不再竞速），适用于「机房 v6 出口是黑洞」的场景。

---

## 🛠 关于 TUN 与 iptables 劫持（均已移除）

v0.1.x 的 `--tun` 实现只处理 UDP/53，其余 IP 报文全部丢弃——挂上 `tunDev` 等于全网断流，已删除。v0.2.x～v0.3.x 走 NAT REDIRECT（`--mode redirect`），一度还有 TPROXY（`--mode tproxy`，需策略路由 + `IP_TRANSPARENT`），现在**两条 iptables 路径连同 `--mode` 参数一起删除**，只剩 eBPF。

如果你依赖老脚本的 `tunDev` 启动方式：那条路回不去了，请改用 `开启.sh`。

---

## 🧪 测试与验证

```bash
bash scripts/build_bpf.sh                     # eBPF 字节码（cargo 之前必须跑）
cargo test --workspace --all-targets          # 单元 + 真实服务端集成 + 端到端
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
bash scripts/bench.sh                         # 吞吐 / 建连 / DNS 分位 / RSS / fd
```

* **集成测试直接起真实服务端**（`cns_server::serve::RunningServer`，真实监听、真实握手），不手搓 mock——旧测试的 mock 与被测代码不同源，测过不代表能用。
* 端到端断言包含：IPv4 客户端能连上 `[::]` 监听；粘包 banner 不丢；`httpUDP` 回帧的 IPv4-mapped 地址族被正确规范化（`::ffff:127.0.0.1` 必须写成 addr_type=1，否则客户端按 IPv6 解析丢包）。
* CI 是唯一的类型检查器：本地不跑 `cargo build`（产物在 CI 编）。eBPF 字节码由 `scripts/build_bpf.sh` 用 clang 编出，`.o` 不入库 —— 唯一真源是 `cns_sockops.c`。

---

## 📄 License

MIT，见 [LICENSE](LICENSE)。

---

## 🔒 私有资产与运维凭证（仅限本地·红线禁区）

> [!CAUTION]
> ### 🛑 绝对安全红线 (STRICT RED LINE)
> **本文件及本仓库的任何文件都不得写入真实凭据。**
> 仓库管理令牌（PAT）、服务器 IP、SSH 端口与密码一律存放在**仓库之外**
> （本机 `../服务器访问凭据（勿入库）.md` 或密码管理器）。
>
> 历史教训：早期版本曾把两台节点的 IP、SSH 端口和密码写在本文件里，靠
> `git update-index --assume-unchanged README.md` 这个**约定**勉强挡住提交 ——
> 但一次 `git add -A` 就能打破它，而泄露一旦进入公开历史就很难真正清除。
> 现在起：凭据不落仓库，README 里只放占位符。
>
> **历史泄露的教训（2026-10 实际处理过一次）**：本仓库曾把节点地址与生产口令写进
> 文档并被推送。事后处理时实测确认：**改写历史 + `git push --force` 并不等于清除** ——
> 旧提交只是变成「不可达」，通过旧 SHA 仍能直接读取内容
> （`GET /repos/<owner>/<repo>/contents/<file>?ref=<旧SHA>` 照样返回 200），
> GitHub 不会主动回收不可达对象。所以真正的处置顺序是：
>
> 1. **先作废已泄露的凭据**（换口令 / 换端口 / 换密钥）—— 这一步才是止损，
>    其余都是补救；
> 2. 再让远端彻底消失：联系 GitHub Support 请求对仓库执行 `git gc`
>    （说明「误提交凭据，已 force push，请回收不可达对象」），或直接**删库重建**；
> 3. 最后才轮到「本地改写历史」这类动作 —— 它只保证以后不再泄露，救不了已经推送出去的。
>
> 预防永远比补救便宜：凭据从一开始就不该进工作树。

### GitHub 仓库管理凭证 (PAT)

* **仓库地址**: `https://github.com/zsx0809/cns-rs.git`
* **账号**: `zsx0809`
* **Personal Access Token**: **不写在这里**（见仓库外凭据文件或密码管理器）

### 生产服务端节点

节点地址、SSH 端口与密码见仓库外凭据文件。本仓库只记录**配置约定**：

| 项 | 约定 |
| :--- | :--- |
| 二进制路径 | 由 `install.sh` 决定（`/usr/local/bin/cns-server` 或 `/usr/local/cns/cns-server`） |
| 配置文件 | 与二进制同目录的 `cns.json` / `config.json` |
| 服务端口 | 默认 `1254`，可配 |
| 服务名 | systemd 用 `cns-server`，OpenRC 用 `cns` |
