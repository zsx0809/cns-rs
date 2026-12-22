# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循语义化版本。

## 未发布

### 变更

- **合并为单一二进制（客户端 / 服务端同一个文件）**：新增 `crates/cns`，把
  `cns-client` 与 `cns-server` 的 `main` 各自改成 `run(argv)` 库入口，由统一
  入口按**调用名**（`argv[0]`）分派角色 —— 叫 `cns-client` 就是客户端，
  叫 `cns-server` 就是服务端；没改名时可用 `cns run` / `cns serve` 显式指定。
  部署时改个名字即可，模块脚本的 `pkill -x cns-client`、systemd unit 的
  `ExecStart=`、OpenRC 的 `command=` 一行都不用动。
- **产物从三个减到两个**：`cns-x86_64` 与 `cns-aarch64`，统一走 musl 静态。
  不再有 Android 专用产物 —— musl 静态二进制在 Android 上用 root 本来就能
  直接跑，NDK 交叉编译链（`aarch64-linux-android` / bionic / `linker64`）
  整条链路删除，CI 的 `Setup Android NDK` 与 `Build cns-client` 两步一并去掉。
  模块 zip 里的 `Core/cns-client` 改从 `dist/cns-aarch64` 注入。
- **脚本跟上新命名**：`scripts/build.sh` 只构建两个架构（`--server-only` /
  `--client-only` 两个开关随拆分一起删掉）、`install.sh` 下载 `cns-<arch>`、
  `scripts/bench.sh` 改用 `cns serve` / `cns run`、
  `smoke_real_binary.sh` 用符号链接验证「改名即换角色」这条分派路径。
- **退役 `sniff` 模块（TLS SNI / HTTP Host 首包嗅探）**：该模块是早期 DNS 被投毒、
  拿不到正确解析结果时用来还原真实域名的。DNS 改走服务端 `DnsTcpOverUdp` 之后
  已无存在意义 —— 客户端现在直接用 eBPF 记下的原始目的地址，不再为每条 TCP
  连接预读首包。顺带删掉 `sniff.rs` 745 行与 `main.rs` 里 60 行调用点，
  `tproxy-peek-err` 日志 tag 一并消失。

### 修复 / 清理

- **日志初始化去掉 `env-filter`**：`tracing-subscriber` 不再开 `env-filter`
  与 `ansi`，`RUST_LOG` 改为 `LevelFilter::from_str` 只解析纯级别名
  （error/warn/info/debug/trace/off 或 0..5）。带 target 的 `foo=debug` 写法
  不再生效，解析失败回落到 warn。整套 `matchers → regex-automata →
  regex-syntax + aho-corasick` 正则栈从静态二进制里消失。
- **`tracing` 关掉 `attributes`**：项目没有一处 `#[instrument]`，去掉后
  `tracing-attributes` 与它单独带进来的 `syn 2.x` 不再进编译产物。
- **清理无效字段**：`OutFrame.queued_at` 只写不读（每包白付一次
  `Instant::now()`）、`MuxTunnel.failures` 只加不读，两个字段整个删掉。
- **合并重复实现**：
  - cx/bd/cns 三种首包构造在两处重复了 60 行 → 抽成 `build_handshake`；
  - `MAX_DNS_MSG` / `MAX_QUERIES_PER_SESSION` / `MAX_STREAMS` 在 client 与
    server 各定义一份 → 统一移到 `cns-core::protocol::limits`；
  - v4-mapped 归一的三份实现 → 统一用 `net_addr::canonicalize_ip` / std 的
    `to_ipv4_mapped`；
  - `MuxPool::open_stream` 里重建会话那段重复的锁与超时逻辑 → `rebuild_session`。
- **删除薄封装与遗留物**：`cns-server/tunnel/tcp.rs`（25 行只是
  `pump_bidirectional` 的转发）、`cns-client/tests/probe.rs`（遗留调试探针，
  还会去跑 `iptables`）、`cns-server` 的 `[dev-dependencies] cns-core` 重复项。
- **`pump` 里 idle 超时的 `io::Error` 重复构造**：只建一份，交给下游分支赋值。

## 1.1.1

### 修复

- **`status` 把本模块的 sockops 钩子误报成「别人的程序」**（`cns_rules.sh`）：
  状态文件里客户端写的键是 `sockops`（`cns-ebpf` 的 `label`），脚本却按
  `sock_ops` 去查 —— 六个查询点全部落空。后果有三：
  - `prog id` 行第三个位置恒显示 `?`；
  - 「同槽位上还有别的 eBPF 程序（非本模块）」恒误报，把 sockops 自己的
    prog id 当成第三方透明代理的残留；
  - `ebpf_hijack_ready` / `ebpf_missing_hooks` / 残留检测里 sockops 这一项
    被当作「状态文件里没有这个键 = 本次没挂它」，从而跳过核对。

  正确行为是键名与客户端写入侧严格一致：`sockops`。内核 attach type 的枚举名
  仍是 `sock_ops`（`cgroup/sock_ops`），注释与显示标签保留原样不受影响。

- 同步修正 `cns-ebpf` 里 `write_state` 的文档注释：它写的是 `sock_ops=<...>`，
  与代码实际写入的 `sockops` 不符 —— 正是这处文档与实现的不一致埋下了上述 bug。

## 1.1.0

> 自 v1.0.0 起的 70 个提交。主线是**把 UDP 从 TC 整体搬到 cgroup**，以及
> 让 :53 真正走隧道。这一版之前，UDP 路径长期处于「钩子挂上了但不生效」的状态。

### 新增

- **UDP 改由 cgroup 接管**（`cns-ebpf-kern`、`cns-client`）：
  TC（`classifier/ingress` + `classifier/egress`）方案全部拆除，改为
  `udp4/6_sendmsg` + `udp4/6_recvmsg` + `connect4/6` 的 cgroup 双向钩子。
  TC 的致命缺陷是**执行时机在路由决策之后** —— 改完 `dst` 的包照旧从原出接口
  发出去，必然被丢。cgroup 侧改写发生在路由之前，改完再 `bpf_redirect` 到 `lo`
  即可正确投递。token 机制沿用 bpf2socks 的 `127.128.0.0/9` 与
  `fd7a:7374:6572:6973::/64` 两段地址。
- **DNS :53 走服务端 `DnsTcpOverUdp` 会话**（`cns-client`）：
  免流场景下 UDP 只有 53 端口在网关侧通，且 53 还有严格网关限制，因此 DNS
  只能与隧道一起走。此前该路径在客户端侧不通。
- **DNS 上游优先 v6、v4 让后兜底**（`cns-server`）：首选组立即发出，备用组
  让后一个 RTT（20ms）。首选健康时备用组形同不存在。
- **`config.ini` 增加日志开关**（`android-module`）：默认只留启动信息与告警，
  高频明细需显式开启。

### 修复

- **六个 UDP attach type 常量值全错**，导致 UDP 钩子挂不上（`cns-ebpf`）：
  照 `include/uapi/linux/bpf.h` 逐个核对。该枚举中间夹着大量无关类型，序号
  完全不连续，按「从 1 起数」推算必然错位。
- **回包源地址必须是 token 而非原始目标**（`cns-client`）：connected UDP
  socket 收包先做严格匹配（IP 与端口都必须相等，差一项就丢）。早期实现
  bind 到原始目标再 sendto，回包在到达 `recvmsg` 钩子**之前**就被内核丢掉 ——
  `to_app` 照涨但 App 一个包都收不到，这就是「DNS 解析失败」的直接原因。
- **DNS 长度前缀必须与报文共用同一条 cipher 游标**（`cns-client`）：
  两处各用一条游标会导致加密错位。
- **不能丢弃响应头后的粘包字节**（`cns-server`）：粘包残余此前被直接丢掉，
  表现为「目标先推的数据随机丢失」。
- **`bpf_get_prandom_u32` / `bpf_get_socket_cookie` 需要 unsafe**（内核侧）。
- **宏改用 `sendmsg4`/`recvmsg4`**（aya 不认 `udp4_sendmsg` 这种写法）。
- **`SYS_BPF` 按架构分开**：arm64 是 280，不是 x86_64 的 321。写错报
  `ENOSYS`，而错误信息「Function not implemented」完全指不到 syscall 号。
- **netlink 不等 ACK**（`cns-client`）：路由加成功时内核不回报 ACK（只有出错
  才回 `NLMSG_ERROR`），在此阻塞 `recv` 会让进程卡死在启动路径上。
- **`bpf_redirect` 到 `lo` 必须显式做**，否则改写后的包从物理网卡发出去被丢。
- 修掉一批 verifier 拒绝：`R11 is invalid`、`invalid zero-sized read`、
  动态栈索引、`BPF-to-BPF` 超出 5 参、`memset` 变量偏移写栈等。
- **`install.sh` 探测已安装路径与服务名**，避免 `update` 装到服务不读的位置。

### 性能

- **`PEEK_TIMEOUT` 2s → 200ms**（`sniff`）：死连接不再白等两秒。
- **未知协议零延迟 + 覆盖 TLS record 上限 + 输出合法性校验**（`sniff`）。

### 变更

- **`cns_rules.sh` 删除全部 iptables 残留**：eBPF 接管后这些规则既冗余又会
  与 cgroup 钩子互相干扰。
- **eBPF 加载器迁移到 aya**，弃用手写 ELF 解析。
- **死代码清理与重复实现精简**：净减 398 行。删除生产代码零引用的遗留项
  （TC 时代的放行判据、手写 `BPF_MAP_*` 封装、`connect_any`、
  `enable/restore_tcp_mtu_probing` 等），并合并 `send_udp_pktinfo4/6` 里
  逐行重复的 `sendmsg` 骨架。

### 已知问题

- 旧版 TC 过滤器挂在 qdisc 上**不随进程退出解绑**。升级上来的机器上可能还
  留着一份（指向已释放的 map，会把 UDP 改写到没人监听的端口）。启动/退出时
  按 `cns_tc_ingress` / `cns_tc_egress` 两个名字各摘一遍；新内核对象里已无
  这两个程序。

## 0.3.2

### 架构演进与优化

- **全面收敛为 Android 原生 REDIRECT 架构，彻底移除 TPROXY 模式**（`cns_rules.sh`）：
  - **移除原因与权衡**：TPROXY 体系在 Android 本机出站场景下极为脆弱（本机应用打 mark 经策略路由回环到 lo，极易与 Android Netd 的 fwmark 发生位冲突；服务端回包进 PREROUTING 容易误入劫持形成三次握手死锁，导致 HTTP/HTTPS 全网断流）。决定彻底精简剔除 TPROXY 策略路由与 mangle 链注入逻辑。
  - **统一专注稳定**：规则调度全面收敛至 Linux/Android 内核开箱即用且高度稳定的 NAT REDIRECT 模式，并在 `stop_rules` 中增加对历史残留 TPROXY 策略路由与 mangle 规则的彻底清理，保证纯净与幂等。
- **DNS 53 端口直连放行**（`cns_rules.sh`）：
  - 在分流规则中将 UDP/TCP 53 端口明确标记为 `RETURN` 直连放行，不走隧道，彻底解决 Android `rp_filter`（反向路径过滤）源地址错乱丢包，消除 DNS 经隧道查询导致的延迟，网页首包秒开。
- **IPv6 0ms 快速促退（REJECT）机制**（`cns_rules.sh`）：
  - 由于 Android 内核通常未编译 `ip6table_nat`（无法做 IPv6 REDIRECT），为防止双栈 App 的 IPv6 优先解析落入黑洞，通过 `CNS_V6_OUT` 链以 0ms TCP RST 与 ICMPv6 port-unreachable 快速拒绝，配合客户端 Happy Eyeballs 机制瞬间秒级回退至 IPv4 免流隧道。
- **IPv6 服务端连接增强**（`crates/cns-core/src/transport/listener.rs`）：
  - 在 `connect_any_mss` 中接入 `normalize_socket_str`，即使配置中填写未加方括号的 IPv6 地址加端口（如 `2a10::1b4:13872`）也能正确解析并稳定建立连接。
- **模块脚本健壮性**（`cns_rules.sh`）：
  - 修复 Android toybox `sed` 在基础正则下无法解析 `\(true\|false\)` 导致 `json_get_bool` 误判的 Bug（改用 `sed -E -n`）。
  - 在调度脚本头部注入 `export PATH="/system/bin:/system/xbin:/sbin:$PATH"`，确保在 Termux 或精简 shell 下正确调用系统网络工具。

## 0.3.1

> **字节不变，可与 v0.3.0 服务端直接混用。** 这一版修的是「日志里查不到的那三类
> 故障」：进程活着但全站不通、偶发握手失败、一发 UDP 就烧 CPU；外加把文档承诺过
> 但代码里不存在的客户端字段补齐。全部改动都有本机实测（`cargo check` / `cargo test`
> 250 项全绿）与代码级证据，未触碰任何线上字节格式。

### 修复

- **TPROXY 模式一发 UDP 就把一个 worker 线程烧死**（`inbound/tproxy.rs`）。
  收包循环用 `socket.readable()` + 裸 `recvmsg(MSG_DONTWAIT)`，绕过了 `try_io`；
  tokio 只在 `try_io` 路径上清除 readiness 位，于是第一个包之后 `readable()` 恒为
  Ready → `recvmsg` 返回 `EAGAIN` → `continue` 的纯自旋，该 worker 永不让出。
  现场表现是「发热、掉电、其它会话变卡」，而默认 `redirect` 模式下这个 socket
  根本没人给它导流，所以问题长期被掩盖。现改为 `try_io` + 单次唤醒最多抽 64 个包。
- **偶发握手失败：响应头被用「请求方法表」判定**（`cns-core/transport/handshake_io.rs`）。
  `read_until_header_end` 里的 HTTP 启发式只认 `CONNECT `/`GET ` 这些**请求**前缀，
  而响应以 `HTTP/1.1` 开头；一旦 `HTTP/1.1 200 OK` 的首段恰好在 `"HTTP/1."`(7B)
  或 `"HTTP/1.1"`(8B) 处被切开，两个判定都为 false → 直接
  `UnexpectedEof: connection closed before response header completed`。
  握手成败因此与 TCP 分段强相关，是最难复现的一类随机失败。现在响应方向走独立
  循环（只找 `\r\n\r\n`），并在前缀已足以否定 HTTP 时立刻给出可读错误。
- **监听 bind 失败只 `warn!`，进程带病常驻**（`main.rs`）。IPv4 透明代理或本地 DNS
  中继绑定失败时，iptables 规则仍然把流量导到那个没人监听的端口 ——
  用户看到的是「进程活着、日志干净、全站断网」。现在 IPv4 TCP 透明代理与 DNS
  中继绑定失败一律终止启动并给出排查指引；IPv6 不可用仍按可容忍降级处理，
  但若最终一个 TCP 监听都没起来也会拒绝启动。
- **`SIGTERM` 未处理，优雅退出是死代码**（`main.rs`）。模块脚本用的是 `kill`
  （SIGTERM）而非 `^C`，旧代码只 `ctrl_c()`，于是 `drain` 与「删除 pid 文件」
  从不执行，每次关闭都是等 2 秒后被 `kill -9`，pid 文件还会残留。现已处理
  SIGTERM / SIGHUP。
- **一个慢查询会拆掉承载几十个并发查询的共享隧道**（`outbound/mux.rs`）。
  `dns_query` 的任何 `Err` 都触发 `close()`，把同一条 mux 隧道上所有在途查询一起
  判死并级联重建。现在只有非超时类错误才拆隧道，超时只让该查询失败。
- **`select!` 的 `biased;` 让读分支饿死**（`outbound/mux.rs`）。请求队列持续非空时
  「先收请求、后读应答」的固定顺序会让入向应答无限期推迟，表现为「查得到但不回」。
- **出站首写没有超时，单会话可卡 ~127 秒**（`outbound/tunnel.rs`、`mux.rs`）。
  `enable_tfo=true`（默认）时 `TCP_FASTOPEN_CONNECT` 让 `connect()` 不产生 SYN，
  真正的建连发生在首次 `write` 上；这次写没有超时，遇到路由黑洞就要等内核超时，
  期间一直占着并发 permit。现在首写按 `timeout_seconds` 限时。
- **透明回包 socket 缺 `SO_REUSEADDR`，每条 DNS 应答白白降级**
  （`inbound/dns.rs`、`inbound/tproxy.rs`）。REDIRECT 模式下 `orig_dst` 常常就是
  中继自己的监听地址，bind 必然 `EADDRINUSE`，于是每条应答都要多建一两个 socket
  再走 raw / relay 兜底。现在先开 `SO_REUSEADDR`。
- **UDP relay 会话表只增不减**（`inbound/udp_relay.rs`）。`SessionMap::evict_older_than`
  直接 `return 0`（注释写「随 relay 会话整体回收」，但 relay 是常驻的），
  长时间运行是稳定的内存增长。现在记录最后活跃时刻并在 sweep 里真正回收。
- **`block_ipv6` 的 IPv6 告警从来没打出来过**（`inbound/dns.rs`）。
  `local_interface_addresses()` 对 `/proc/net/if_inet6` 用了 `read_dir`，
  而那是个**文件**不是目录，永远返回空 → 「本机有全局 IPv6 却拦掉 AAAA」的提醒
  形同不存在。现已按文件解析。
- **`DNS 没有可用上游` 只在 `debug!` 里**（`inbound/dns.rs`）。这是
  「`dns_mode=orig` 在 REDIRECT 下失效」的唯一症状，默认 `warn` 级别看不见。
  现已用 `warn_once` 打出来（附配置修复指引），并在启动期对
  `tproxy_mode=redirect` + `dns_mode=orig` 这个必然失效的组合直接告警。
- **`transport::mss` 的一条测试在非 Android 内核上必红**。它断言
  `connect` 之后设 `TCP_MAXSEG` 会读回 `≤1460`，而 Linux 只在连接建立**前**认这个
  选项：connect 后设置被静默忽略，loopback 上读数就是 32767。断言改为「绝不会把
  MSS 抬高」，并保留「顺序很重要」这一原始意图，避免 CI 长期红着掩盖真回归。

### 新增

- **客户端 `tun_mtu`**（`configs/client.json` 已带注释、默认样例值 `1350`）。
  非 0 时按 `mss_for_mtu` 推导 MSS，并在**connect 之前**下发 `TCP_MAXSEG`
  （`connect_tfo_mss` / `connect_any_mss`）。这是 v0.3.0 只做在服务端那条腿上的
  MTU 黑洞治理，《CHANGELOG》与 `mss.rs` 注释里一直引用却并不存在的客户端字段。
  **`tun_mtu: 0` = 不钳制（保持历史行为）**，取值范围 1280..=1500。
- **用户可见的 `version` 与 `--version` 现在一致**：脚本打包时从
  `Cargo.toml` 的 `[workspace.package] version` 单一真源读取。

### 变更（开发者可见）

- **模块脚本不再容忍"双真源"配置**（`android-module/Core/cns_rules.sh`）。此前
  `config.ini` 的 `tproxy_mode` 与 `modes/<模式>.json` 的 `tproxy_mode` 各写一份，
  脚本用前者生成 iptables、客户端读后者解析原始目的地址：**只改一处就会让规则与
  客户端对不上（TPROXY 规则 + REDIRECT 解析，或反过来），表现是全站断网且没有任何
  报错**。现在新增 `preflight_check()`，在动任何规则之前比对两边，冲突即中止启动并
  指明「改哪个文件、哪个字段」。这是本版唯一的行为收紧：**以前单边覆盖 `tproxy_mode`
  会静默生效，现在会拒绝启动**（JSON 写 `auto` 仍按兼容处理，只提示）。
- **QUIC 拦截与 `block_ipv6` 联动**（`cns_rules.sh`）。`blockQuic=1` 过去一律用
  `REJECT --reject-with icmp-port-unreachable` 硬拒 UDP/443；当模式 JSON 里
  `block_ipv6=true`（AAAA 已被本地 NODATA 拦掉）时，双栈 App 会同时失去 IPv6 和
  QUIC 两条路并直接报网络错误，而不是平滑回退 TCP TLS。现在该组合改用 `-j DROP`
  （软失败），其余情况保持 REJECT；`stop` 路径能把 DROP/REJECT 两种形态都清干净。
  同处还修掉三个真实缺陷：`ip6tables` 无 nat 表导致 v6 的 QUIC 规则一直是死代码、
  `stop` 清不掉上一形态残留、`status` 的模式显示可能为空。
- **`scripts/build.sh` 现在能在一台干净的机器上跑通**。musl 目标此前依赖仓库外的
  `.cargo/config.toml` 提供链接器（而 `.cargo/` 在 `.gitignore` 里），于是全新 clone
  执行 `bash scripts/build.sh` 必然失败，报的还是 `cc: error: unrecognized
  command-line option '-m64'` 这种与真实原因无关的信息。现在脚本自己把
  `CARGO_TARGET_<TRIPLE>_LINKER` 指向 `scripts/zig-musl-cc.py`。
- **模块出厂配置关闭 httpUDP 隧道**（`modes/*.json` 的 `enable_udp_tunnel: false`）。
  受限网络（如停机卡）下 UDP 本身已经是经 TCP 通道承载的，再叠一层 UDP 隧道反而让
  UDP 被拦，现场表现就是「图片裂开」。需要 UDP 隧道的模式单独打开即可。
- **服务端样例配置脱敏**（`configs/server.json`）。它此前是某台机器的真实部署快照，
  连口令一起躺在仓库里；现在是纯模板（口令写 `换成你的口令`、监听写默认端口），
  对应的测试也不再断言任何具体部署值 —— 只验证「样例能被解析、展开并通过校验」。
- **配置面硬化**：`ClientConfig` 加 `deny_unknown_fields` —— 此前按文档写
  `fakeip*` / `v6_faithful_ports` 等并不存在的字段会被静默忽略，用户以为生效了。
  现在启动即报错。同时拒绝空 `udp_flag`（空串会让服务端把**每个** TCP 会话判成
  httpUDP）、空 `proxy_key`、头部值里的 CR/LF/NUL，以及越界的
  `buffer_pool_cap` / `dns_cache_size` / `session_max_age_seconds` / `tun_mtu`。
- **仓库布局**：产物统一进 `dist/`（三个二进制 + 模块 zip + `sha256sums.txt`），
  配置样例进 `configs/`（`client.json`、`server.json`），打包脚本进 `scripts/`。
  根目录只留源码、`install.sh`（对外 `curl .../main/install.sh` 的入口）与构建元文件。
  `install.sh` 的下载源同步改为 `raw/main/dist/…`，并保留根目录兜底以覆盖推送窗口期。
- 修掉 `cns-server` 里读 `../../config.json` 的测试：目录整理后它会静默跳过，
  现在指向 `configs/server.json` 且读不到就显式失败。

## 0.3.0

> 从「能连上」到「能用」：根治 MTU 黑洞与 IPv6 无法劫持这两个把体验打死的问题。

### 修复（直接对应现场症状：网页慢、图片与视频封面加载失败）

- **MTU 黑洞根治（用户态，不再依赖 iptables）**。现场实测三件事决定了只能这么做：
  `rmnet_data1` 的 MTU 是 **1400**（不是 1500）、`net.ipv4.tcp_mtu_probing` 是 **0**、
  而这台机器的内核**根本没有 `xt_TCPMSS`** —— `iptables -t mangle -j TCPMSS` 报
  `No chain/target/match`。也就是说旧脚本里那行 `--clamp-mss-to-pmtu` 从 v0.2.0 起
  一直在 `2>/dev/null` 的掩护下静默失败，MSS 始终按 1500 算（1460），
  真实路径只有 1400 —— 大包被中间设备**静默丢弃**（连 ICMP too big 都不发），
  于是「小请求能通、图片/视频封面加载失败」。
  现在：
  * `tun_mtu`（默认 1300）→ 监听与出站 socket 一律在 connect/listen **之前**
    下发 `TCP_MAXSEG`（实测 connect 后再设会被内核按路由重夹：设 1310 读回 1288，
    所以顺序错了等于没做）；
  * 启动时把 `net.ipv4.tcp_mtu_probing` 置 1 作第二道防线（路径中段更小时靠它自愈）；
  * 可用 `--stats` 看到 `mtu=1300 mss(v4=1260 v6=1240)` 与最小可用接口 MTU。
- **IPv6 无法劫持 → fakeip + `table local` 路由**。`ip6tables -t nat` 表在这台机器上
  **不存在**，`ip6tables -t mangle` 的 `MARK/REDIRECT/TPROXY` 也全部不可用，
  所以「照抄 v4 的 REDIRECT」在 v6 上无解。现在的做法：
  * 本地 DNS 直接返回 fakeip（v4 `198.18.0.0/15`、v6 默认 `fd53::/48`，
    可配置成从**本机自己的前缀**推导，避免过期段被栈判定不可达）；
  * `ip route add local <段> dev lo table local`（v4/v6 各一条）把假地址吸进本机，
    通配监听拿到的 `local_addr` 就是原始目的地址；
  * **必须是 `table local`（pref 0）**：Android netd 在 pref 11000~29040 塞了
    per-UID/netid 策略路由，下进 `main` 表会被它们抢先劫走 ——
    这正是「fakeip 在浏览器能用、在某些 App 失灵」的唯一原因。
  * `local` 路由**不改写目的端口**，所以新增「端口忠实监听」`v6_faithful_ports`
    （默认 443/80/8080/8443），且这些监听**必须 `IPV6_V6ONLY`**，
    否则双栈 `[::]:443` 会抢走本该由 REDIRECT 处理的 v4 流量。
- **DNS 从「每个域名一次隧道往返」降到毫秒级**：fakeip 命中时**零网络包**，
  实测 1.3~2.5 秒 → **0.8~1.3 毫秒**；同域名同族地址稳定复用（实测连查两次同址）。
  真实解析仍在后台经 tcpDNS 隧道完成，写入 `FakeIpPool::set_real` 供择优使用。
- **隧道内 v4/v6 择优**：`server_family_mode=auto` 时对 `cns_server` 的 v4/v6 候选
  **并发拨号竞速**，第一个成功者胜出，其余立即释放；族 RTT 走 EWMA 并带
  `family_switch_penalty_ms` 惩罚，避免来回抖动（服务端本来就是双栈 `[::]:port`）。
- **服务端回源改 RFC 8305 风格**：v6 首发、`happy_eyeballs_ms` 后错峰并发 v4，
  胜者留下、败者 abort；出站 socket 同样在 connect 前钳 MSS。
- **fakeip 泄漏守卫**：`fakeip_guard_cidrs` 内的目标一律拒绝回源，
  报「目标落在客户端 fakeip 段（疑似回环解析）」，而不是打一个必然失败的回源。

### 修复（正确性 / 生命周期）

- **SIGTERM 现在会优雅退出并撤销 fakeip 路由**。旧实现只挂 `ctrl_c()`，
  而模块脚本、Magisk/KernelSU 的「关闭」、`kill <pid>` 走的都是 SIGTERM ——
  进程直接消失、`Drop` 不执行，`table local` 里的 fakeip 段会**永久留在内核里**
  （实测复现）。后果不只是断网：那一整段 13 万个地址从此被本机吞掉，
  卸了模块也连不上落在该段的真实服务。现在 SIGTERM/SIGHUP/Ctrl-C 三条路径都收尾。
- **路由下发移到所有监听绑定成功之后**。早先放在建池之后、bind 之前，一次
  「端口已被占用」的启动失败会带着 `Drop` 跑掉，把**另一个仍在运行的实例**
  刚下好的路由撤销（实测日志：`bind SOCKS5: Address already in use` 紧跟两行
  `local route removed`）。两个实例互相踩的表现是「DNS 回假地址、连接却超时」。
- **`canonicalize_ip` 下沉到 `net_addr`**：它是地址规范化而非协议编解码，
  放在叶子模块后 `net_addr` 不再反向依赖 `protocol` ——
  否则 `scripts/addr_parity.sh` 那种把 `net_addr.rs` 单独编成 harness 的隔离测试
  会直接编不过。

### 新增

- 客户端配置：`enable_fakeip` `fakeip_v4` `fakeip_v6` `fakeip_v6_from_own_prefix`
  `fakeip_v6_marker` `fakeip_ttl` `fakeip_persist` `fakeip_direct_domains`
  `fakeip_direct_suffixes` `tun_mtu` `enable_mtu_probing` `server_family_mode`
  `family_probe_count` `family_probe_timeout_ms` `family_switch_penalty_ms`
  `enable_local_route` `local_route_table` `v6_faithful_ports` `v6_dns_servers`
- 服务端配置：`prefer_family` `happy_eyeballs_ms` `dial_probe_count` `outbound_mss`
  `fakeip_guard_cidrs`
- `cns-core::dns`（DNS 报文构造/解析，含压缩指针、NODATA/NXDOMAIN/SERVFAIL 最短应答）、
  `cns-core::fakeip 相关`（`IpCidr`、`derive_fakeip_v6_prefix`、`first_usable/nth_usable`）、
  `cns-core::transport::mss`（用户态 MSS 钳制与 MTU 探测开关）。
- 默认上游 DNS 改为**本机实测**下发的运营商地址（广东电信 `202.96.128.86` 等），
  而不是写死公共 DNS；仓库内 `modes/联通.json` 已填入真实服务端参数。

### 测试

- 全量 **336 项**单测/集成测试通过（core 94 + client 146 + server 9 + 其余集成）。
- 新增端到端验证（真实二进制 + 假 CNS 服务端）：
  * v6：`AAAA → fd53::1 → [fd53::1]:18860 → 端口忠实劫持 → 反查 → 隧道目标
    v6.example.com:18860`，回包 `HELLO-FROM-v6.example.com:18860`；
  * v4：`A → 198.18.0.1 → 198.18.0.1:443 → REDIRECT → 反查 → 隧道目标
    v4.domain.cn:443`，回包 `HELLO-FROM-v4.domain.cn:443`；
  * SIGTERM 后 `table local` 与 iptables 均无残留。
- `scripts/addr_parity.sh`（shell ↔ Rust 地址解析）36 条语料全一致；
  `cns_rules.sh selftest` **201 条**断言全绿（含 fakeip 段 CIDR、族判定、
  表名合法性、以及「本机无 v6 nat 时必须走 fakeip 分支」的路径判定）。

## 0.2.1

### 修复（IPv6 地址在 URL / 配置 / bind 三条链路上被误判或失败）

- **模块检测脚本不再把「拼错 URL」报成「服务端不可达」**：`cns_rules.sh` 原先直接拼
  `http://$SERVER_HOST:$SERVER_PORT/`。当 `cns_server` 是 IPv6 时（`2001:db8::1:13872`），
  curl 按 RFC 3986 判定为非法 URL，`exit 3` + `%{http_code}` 恒为 `000`，于是 `[4/4] 服务端可达`
  永远打 `×`，而服务端其实完全可达。现在所有 URL 一律经 `to_url()` 拼装，IPv6 字面量自动加方括号。
- **`probe()` 回传 curl 退出码并翻译成人话**：`000` 有三种完全不同的成因
  （`exit 3` = URL 非法 / `exit 7` = 端口未监听 / `exit 28` = 无回程路径）。
  旧输出只有一句「不可达（检查防火墙）」，把人往错的方向引。现在直接写明原因，
  且 URL 拼装错误会被单独标为脚本 bug，不再冒充网络故障。无 curl 时用 `nc` 做 TCP 层兜底探测。
- **`resolve_server()` 括号感知 + 严格 IP 族判定**：
  * 支持 `[v6]:port`、裸 `v6:port`、`v4:port`、`域名[:port]`、误填 `scheme://` 与路径、
    并显式拒绝 zone id（`fe80::1%wlan0`）与非法端口（`0`、`99999`、前导零、方括号不成对）。
  * 旧的 `case "$SERVER_HOST" in *[0-9]*.*)` 会把 **example.com 当成字面 IP**，
    于是完全跳过 DNS 解析、`SERVER_IPS` 只有一条无法用于 `iptables -d` 的串，
    域名服务端换 IP 后放行规则失效——这是「用域名就偶发断流」的根因。
  * 新增 `selftest` 子命令：`sh Core/cns_rules.sh selftest`，40 条断言无需 root/网络即可跑。
- **客户端配置层统一归一化地址**（新增 `cns-core::net_addr`）：`cns_server` / `dns_listen` /
  `socks5_listen` / `tproxy_listen` / `dns_upstream` 全部在 `validate()` 之前归一化成
  「IPv6 带方括号 + 端口显式存在」。这样 `parse::<SocketAddr>()`、`lookup_host()` 与
  shell 侧看到的是同一个字符串，不再出现「脚本放行 `[2a0c::12c]:13872`、进程连
  `2a0c::12c:13872` 行为不同」的分裂。
- **`2001:db8:0:1:2:3:4:5` 这类完整 8 段地址不再两侧行为不一致**：
  shell 会补默认端口，而 Rust 的 `getaddrinfo` 直接 `Name or service not supported`。
  现在 Rust 侧同样补默认端口并加括号。
- **服务端 `listen_addr` 写错不再静默变空壳**：`bind_listeners()` 原先对无法解析的 spec
  只是 `error!` + `continue`，若全部非法就得到一个「进程活着、端口没监听」的服务端。
  `Config::validate()` 现在启动前直接拒绝。`install.sh` 同步增加：
  * 端口输入的严格校验（旧版完全不校验，`99999` 能直接写进 config.json）；
  * `listen_addr` 语法检查（引号状态 + 括号配对的字符级扫描；`grep -o '"listen_addr"[^]]*]'`
    这类写法会在 `[::]:1254` 的第一个内层 `]` 处截断，只读到半条 spec）；
  * 安装/改配置后 `verify_running()` 真实确认端口处于 LISTEN
    （`ss` → `netstat` → `/proc/net/tcp*` 状态 `0A` 三级兜底，适配无 ss 的最小系统）。

### 变更（部署链路）

- **取消 `bin/` 产物镜像**：`scripts/build.sh` 的 `publish()` 只写仓库根目录一份。
  此前同一二进制存在 3~4 份，是「装了过期那份」的直接成因，也与 README「产物只存一份」自相矛盾。
- **`install.sh` 下载源修正**：旧脚本先猜 `raw/.../main/bin/cns-server-<arch>` 及加速镜像同路径 ——
  仓库里**从来没有** `bin/` 目录（`.gitignore` 只放行根目录三件套），每次安装必然空跑两轮超时才落到
  Releases。现在顺序为「根目录 raw → GitHub Releases → 加速镜像」，三处均指向真实存在的对象。
- **远程二进制强制 SHA-256 校验**（`install.sh::verify_sha256`）：安装与 `update` 两条路径都校验，
  取不到 `sha256sums.txt` 或比对不通过即拒绝落地。旧版首次安装完全不校验 —— 等于把「装什么」交给中间人；
  只有 `update` 拿哈希做过「是否同版本」的比较。本地已存在的预编译产物不做校验（用户自己编译的场景无意义）。
- **`cns_rules.sh` 变量命名规约**：`selftest` 遍历模式配置时改用 `_mf/_mn/_saved_conf`。
  此前循环变量 `_n` 会被 `split_endpoint` 内部的 `_n=$(_colons …)` 覆盖，导致模式名被静默清空
  （实测出现过「ok 后面空白」的输出），这类同名临时变量在 POSIX sh 里没有作用域隔离可依赖。

### 测试

- 新增 `cns-core::net_addr` 56 项单测（含 `::1:80` 是地址而非端口的歧义锁定）。
- 新增 **`scripts/addr_parity.sh`**（shell ↔ Rust 地址解析一致性测试，固化进仓库而非临时脚手架）：
  同一份 36 条语料分别喂给 `cns_rules.sh::split_endpoint` 与 `net_addr::parse_endpoint`，
  逐条比对 host / 端口 / 地址族 / 是否失败。锁死了 `:1254`（仅端口）与 `::1:13899`（裸 IPv6+端口）
  的分支优先级 —— 这个顺序 bug 就是差分测试当场抓出来的。
  脚本按**函数名**抽取 shell 侧纯函数（不用行号锚点，避免代码重排后静默抽错），
  并在抽取失败时明确报错而不是给出假绿。
  **已用变异测试验证它能真的失败**：改默认端口(1254→1255)、移除裸 IPv6 消歧保护、
  zone id 由拒绝改为静默剥离，三种注入全部报警；恢复后归零。
- CI `test` job 增加两个步骤：`bash scripts/addr_parity.sh` 与
  `sh android-module/Core/cns_rules.sh selftest`，让这两类回归在合并前就拦住。
- `cns-client` 新增回归：裸 IPv6 归一化、非法端点在启动期被拒绝、`dns_upstream` 归一化后仍受
  「端口必须 53（tcpDNS 快速通道）」约束。

## 0.2.0

### 修复（会导致连不上/断流级别）

- **服务端双栈监听**：`[::]:port` 不再强制 `IPV6_V6ONLY`。旧实现无条件 `set_only_v6(true)`，IPv4-only 移动网络的客户端**完全连不上**。
- **模块脚本端口不再硬编码**：旧版 `cns_rules.sh` 固定放行 `13872`，而 install.sh 默认 `1254`。不一致时 `cns-client` 的出站被自己的 REDIRECT 抓回，形成回环、全网断流。现在所有端口从 `modes/<模式>.json` 推导，并同时写入 iptables 与命令行。
- **DNS 上游不再写死 8.8.8.8**：改用 `IP_RECVORIGDSTADDR` 捕获到的原始查询目标（`dns_mode: orig`，默认），国内 VPS/被劫持链路不再解析全挂。
- **DNS 应答粘包不再丢弃**：旧实现只 `read()` 一次并丢掉超出响应头的字节，导致后续 `read_exact` 死等 —— 表现为「图片时好时坏」的随机超时。
- **握手残余交回数据泵**：目标端率先推送的数据（SSH banner 等）不再丢失。
- **httpUDP 坏帧不再活锁**：解码失败时旧实现不消费字节，缓冲区永远卡在同一前缀，会话既不报错也不断开。现在直接终止并计数。
- **IPv4-mapped 地址族规范化**：双栈 socket 的 `recv_from` 会把 v4 对端报成 `::ffff:a.b.c.d`，旧实现按 IPv6（addr_type=3）写回帧，客户端解出的对端地址族错误。
- **SOCKS5 UDP 来源白名单按 IP 判定**：按 `IP:port` 精确匹配会把所有正常客户端全部拒绝（UDP 源端口必然不同于 TCP 控制端口）。
- **`SO_ORIGINAL_DST` 环路防护**：Android 内核即使没有 NAT 规则也会让该选项返回成功，旧实现据此可能把「自己的监听地址」当成转发目标造成自连死循环。
- **XOR 向量化路径的未对齐裸指针解引用（UB）** 已移除，改为对齐安全的分块处理。
- **DNS 应答游标**：`tcpDNS` 会话的收发两个方向各自维护连续密钥流；旧实现对每个响应都从 0 重新混淆，一条连接复用第二个查询必然解不开。
- **DNS 竞速任务全部带超时并 abort 落败方**：不再悬挂 socket/fd 直至 EMFILE。
- **`msghdr`/`msg_controllen` 的可移植性**：musl 与 bionic 的 `msghdr` 含私有 padding 字段，结构体字面量写法在这两个目标上直接编译失败。

### 变更（行为与默认值）

- **配置解析失败即拒绝启动**（新增 `--allow-defaults` 显式降级）。默认口令为空 = 明文开放代理，静默回落不可接受。
- **服务端默认拒绝回源到私网/环回/链路本地/云元数据**；`allow_private_targets` / `allow_target_cidrs` 显式放行。
- **`enable_httpdns` 默认 false**：公开递归解析器有滥用面。
- **删除 TUN 虚拟网卡路径**：旧实现只转发 UDP/53、其余 IP 报文全部丢弃，挂上 `tunDev` 等于断网。代理统一走 REDIRECT / TPROXY（`--mode`、`tproxy_mode` 可配）。
- **新增隧道复用**（`outbound::mux`）：一条长连接承载同一目标的多个并发 DNS/httpUDP 请求 + 本地 DNS 缓存。
- **`client.json` 新增**：`dns_mode`、`dns_upstream`、`block_ipv6`、`dns_cache_size`、`enable_udp_tunnel`、`tproxy_mode`、`socks5_udp_listen`、`buffer_pool_cap`、`session_max_age_seconds`。
- **`config.json` 新增**：`max_connections`、`max_connections_per_ip`、`handshake_timeout`、`dial_timeout`、`workers`、`ipv6_only`、`transparent`、`enable_httpdns`、`dns_upstream`、`allow_private_targets`、`allow_target_cidrs`、`default_target_port`、`header_host`。
- CLI 参数优先级改为 **命令行 > 配置文件 > 内置默认**（旧版 `default_value` 使配置文件项永不生效）。
- 客户端出站启用 `TCP_FASTOPEN_CONNECT`（旧版只在服务端开 TFO，所谓 0-RTT 从未生效）；连接加 `SO_KEEPALIVE`/`TCP_KEEPIDLE`。
- 数据泵下沉到 `cns-core::transport::pump`，服务端与客户端共用，半关闭语义与缓冲池统一。
- 服务端默认优雅停机（排水窗口 + 计数），不再 `ctrl_c` 后硬切。
- 服务端产物 `*-linux-musl` 真静态；客户端产物 `aarch64-linux-android`（bionic）。**产物只保存在仓库根目录一份**。

### 安全

- SOCKS5 UDP relay 增加来源白名单，并在控制连接关闭时解除登记（避免成为开放 UDP 反射器）。
- 服务端目标地址守卫（SSRF）。
- `install.sh` 二进制必须通过 `sha256sums.txt` 校验；本地探测拒绝 Android/bionic 产物装到 Linux；更新走 Releases-only，并修复覆盖运行中二进制导致的 `ETXTBSY`。

### 文档

- README 与实现逐条对齐，删除无法复核的宣传数字，改为引用 `scripts/bench.sh` 的可复现方法（含一份实测输出）。
- 明确 XOR 是**混淆**而非加密，并说明已知明文恢复密钥流的前提。
- 补齐 `LICENSE`（此前 README 挂着 MIT badge 但仓库无许可证文件）。

### 测试

- 集成测试改为启动**真实** `RunningServer`（旧测试手搓 mock，与被测代码不同源）。
- 新增回归用例：双栈 IPv4 可达、粘包不丢、8 并发查询只用 1 条连接、坏帧终止会话、IPv4-mapped 规范化、SOCKS5 UDP ASSOCIATE 应答、配置 fail-fast、私网目标拒绝、短 HTTP 前缀不误判 UDP。
- `cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo fmt --check` 全绿。

## 0.1.x

- 初始 Rust 重构：workspace 三组件、Magisk/KernelSU 模块、协议双向兼容。
