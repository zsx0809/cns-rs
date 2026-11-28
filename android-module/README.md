# cns-rs Android 模块

安装路径：`/data/adb/modules/cns_rs/`（另有软链接 `/data/免流模式/`）

## 配置只有一个真源

运行参数全部来自 `modes/<模式名>.json`。**端口不要写在 `config.ini` 里**——
脚本会从 JSON 推导 `tproxy_listen` / `dns_listen` / `socks5_listen` 的端口，并以
`-t` 覆盖 `cns-client` 命令行，因此不可能出现「脚本按一个端口调度、程序听另一个端口」。

必改两项：

```jsonc
{
  "cns_server": "你的服务端IP:1254",     // ← 必填，且必须带端口
  "cns_password": "与服务端一致的口令",   // ← 必填
  ...
}
```

`config.ini` 只负责调度：模式选择、开机自启、WiFi 放行、QUIC 拦截、放行 App 列表。

## 开关

```sh
su -c /data/adb/modules/cns_rs/开启.sh      # 或 start.sh
su -c /data/adb/modules/cns_rs/关闭.sh      # 或 stop.sh
su -c /data/adb/modules/cns_rs/检测.sh      # 或 status.sh（含 4 项连通性自检）
```

KernelSU / APatch 可在模块列表点【操作 / Action】一键开关。

> 中文文件名在个别终端 + `su -c` 引号嵌套下编码不稳，因此同时提供 ASCII 别名
> `start.sh` / `stop.sh` / `status.sh`，内容与中文名脚本完全等价。

## 劫持方式（唯一路径：eBPF 双栈）

| 模式 | 实现方式 | 说明 |
| :--- | :--- | :--- |
| `ebpf`（唯一） | 内核 `cgroup/connect4` + `connect6` + `sockops` 双栈零 iptables 拦截 | 系统调用层拦截，原生支持 IPv4 + IPv6，零 iptables 表依赖，零策略路由冲突 |

> **为什么只剩 eBPF（v0.4.0 起）**
>
> 旧版同时维护 `ebpf` 与 `redirect` 两条劫持路径，代价是三处硬伤：
>
> 1. **IPv6 在 REDIRECT 下不可用**。Android 内核普遍没有 `ip6table_nat`，
>    `SO_ORIGINAL_DST` 的 v6 版本永远取不到值，旧实现只能靠 `CNS_V6_OUT` 链
>    把 v6 流量 0ms REJECT 掉，强迫双栈 App 回退 IPv4；V6-only 网络直接全断。
> 2. **TPROXY 与 netd 抢 fwmark**。TPROXY 需要 `ip rule fwmark` + `ip route local 0/0`，
>    而 Android 的 netd 自己就在用 fwmark 做多网卡选路，两者叠加出回包进
>    PREROUTING 的死锁，表现为「开代理后 DNS 全挂但 ping 通」。
> 3. **两套实现各写一半**。`allowApps` / `allowWifi` 只有 iptables 分支真的实现了，
>    eBPF 分支完全没接 —— 同一个配置项在两种模式下语义不同，是反复踩坑的根源。
>
> 因此 `redirect` / `tproxy` / `auto` 三个值已从客户端代码、模式 JSON、`config.ini`
> 中一并删除。**填旧值会直接启动失败并打印迁移提示**，不会静默按 eBPF 跑
> （那会让「以为自己在用 REDIRECT」的人完全查不出行为差异）。

## 防回环与 DNS 直连放行机制

1. **防回环机制**（全部在 BPF 程序内完成，没有 iptables 规则）：
   `cns-client` 以 GID 3004 运行，`cns_connect4` / `cns_connect6` 的放行判据依次是
   「服务端端口 → 代理监听端口 → DNS 53 → 回环地址 → 自身 PID → 自身 GID」，
   命中任一条即 `return 1` 放行，不写 Map、不改写目标。
   程序内部严格按序：**先建好所有监听 socket，之后才 `setgid`**。

2. **DNS 53 直连放行铁律**：
   BPF 程序里 `dport == 53 → return 1`，DNS 包在系统调用层就被放行，**不进入隧道**。
   这一设计避免了 Android `rp_filter`（反向路径过滤）源地址错乱丢包，并彻底消除了
   DNS 走隧道查上游带来的解析延迟，网页加载首包秒开。

## 已知取舍与联动关系

### 唯一真源只有一份

`modes/<模式名>.json` 是**运行参数唯一真源**：`cns-client` 直接读它（`-c ../modes/X.json`）。
`config.ini` 只负责「模式选择 + 调度开关」。

脚本会把 JSON 里的值**翻译成命令行参数**再交给客户端（`-t` / `--dns-listen` / `-g`），
所以下面这些字段存在「两边都写」的情况，只改一边不会报错但会让脚本与客户端各按一套跑：

| 参数 | 文件 A（脚本用） | 文件 B（客户端自己读） | 改错一边的后果 | 当前处理 |
| :--- | :--- | :--- | :--- | :--- |
| 透明代理端口 | `config.ini` → `tproxy_port`（可留空） | `modes/*.json` → `tproxy_listen` | 不留空时脚本会用 `-t` 把客户端拉过去，运行期仍一致；但手敲命令启动客户端（不带 `-t`）就会听在 JSON 的端口 → 分叉 | 不一致时**警告**并提示同步 JSON（因为脚本确实做了同步，属设计内的覆盖） |
| DNS 端口 | 脚本 `--dns-listen 0.0.0.0:<端口>` | `modes/*.json` → `dns_listen` | 同上，脚本强制覆盖，实际以 JSON 端口为准 | 端口不一致报错；JSON 缺该字段则警告 |
| 防回环 GID | 脚本 `-g 3004` | `modes/*.json` → `gid` | JSON 的 `gid` **永远不生效**（被 `-g` 覆盖）；写别的值不会出问题，但会误导 | 不一致时警告 |
| 服务端 | 无（只有 JSON） | `modes/*.json` → `cns_server` | BPF 表里的「放行服务端地址」判据、探活目标都由它推导 | **必须带端口**，解析不出端口即中止启动 |

> **`cns_server` 必须显式写端口**（v0.4.0 起的硬约束）。
> 该值解析出的 **IP 与端口一起**喂给 BPF 的「服务端直连放行」判据，用来放行客户端
> 自己连服务端的隧道连接。只写端口是不够的 —— 那样任何主机的该端口都会被当服务端
> 直连放出去，用户访问别人同端口的服务就绕过了隧道。
> 旧实现解析失败会静默退化成 `0`，于是判据被整个跳过 —— 客户端连服务端的连接
> 被自己的 `connect4` 抓回本地监听端口，表现为 CPU 100%、握手永远超时且无任何日志。
> 现在端口解析不出来会直接启动失败：`2a10:e780:11:13::1b4:13872` 这种裸 IPv6+端口
> 写法是支持的，`[2a10:e780:11:13::1b4]:13872` 也可以。

### 三条已知取舍

1. **QUIC 拦截是唯一保留的 iptables 动作。**
   `blockQuic=1` 且模式 JSON 的 `block_ipv6=true` 时，UDP/443 用 `-j DROP`（软失败）；
   其余情况维持 `-j REJECT --reject-with icmp-port-unreachable`。
   原因：`block_ipv6=true` 已经把 AAAA 打成 NODATA（客户端默认值就是 `true`），
   双栈 App 若再收到 ICMP 不可达，部分实现会判定为「网络错误」直接报错而不回退；
   `DROP` 表现为「没有响应」，App 按超时回退到 TCP/443 —— 而 TCP/443 正是被劫持进隧道的路径。
   `stop` 路径把 DROP 与 REJECT 两种形态**都**清掉，切换该开关不会留下残留规则。
   为什么不能用 eBPF 做：`cgroup/connect` 与 `cgroup/sendmsg` 只在 socket 建立/发送时
   触发，拿不到「这条包要不要放行」这层决策；而且拦截 UDP 443 需要看到端口号，
   `sendmsg4` 钩子在非首包时读不到完整 UDP 头，靠它做拦截会误伤。

2. **`enable_udp_tunnel` 在 eBPF 模式下只影响 SOCKS5 UDP ASSOCIATE。**
   旧版 `redirect` / `tproxy` 下 7750 端口还会开一个 UDP 透明代理 socket，
   靠 `IP_RECVORIGDSTADDR` 取原始目的地址。BPF 程序只有 `connect4`/`connect6`，
   **没有 `sendmsg4`/`sendmsg6`**，UDP 出站根本不会被劫持，那条 socket 永远收不到包。
   随着 iptables 路径一起删掉了。现在要 UDP 走隧道只有 SOCKS5 UDP ASSOCIATE 一条路。

3. **IPv6 现在由 eBPF 原生接管，不需要促退。**
   `cns_connect6` 把目标改写成 `[::1]:proxy_port`，与 v4 完全对称；
   `get_original_dst_with_ebpf` 用 `ClientTupleKey{family, port, ip_raw[16]}` 统一回查，
   v4/v6 走同一张 `tuple_dst_map`。旧版那条 `CNS_V6_OUT` 0ms REJECT 链已删除
   （它的存在目的就是「v6 劫持不了就赶紧退回 v4」，现在没这个问题了）。
   `stop_rules` 仍会清理设备上可能残留的 `CNS_V6_OUT`，兼容从旧版升级。

### 改错了怎么判断

开启脚本会先跑一致性自检，输出形如：

```
❌ config.ini 的 tproxy_mode='redirect' 已不再支持。
   iptables REDIRECT / TPROXY 两条劫持路径已从 cns-client 中整体删除，
   现在只有 eBPF（cgroup/connect4 + connect6）一种。
   → 修法：把 config.ini 里的 tproxy_mode 改成 'ebpf'，或整行删掉（默认即 eBPF）。
```

自检不通过时**不会**改动任何 iptables 规则、也不会启动 `cns-client`（网络保持原状），
所以「开启失败」是安全的失败方式：照着提示改完文件再开启一次即可。

## 检测项

`检测.sh` 依次验证：DNS 解析（UDP 53）→ HTTP（TCP 80）→ HTTPS（TLS 443）→ 服务端端口可达。
任何一项失败都会打印具体状态码，并提示 `client.log` 里的异常条数。

## 排错

| 现象 | 原因 | 处理 |
| :--- | :--- | :--- |
| 开启后全网断流 | 回环：服务端端口没被放行 | 确认 `modes/*.json` 的 `cns_server` 端口写对（脚本会自动放行） |
| 网页图片时好时坏 | DNS 应答粘包/隧道游标错位（v0.1.x 的缺陷） | 升级到 v0.2.0 |
| IPv6-only 网络解析失败 | `block_ipv6: true` 拦截了 AAAA | 改成 `false` |
| `Raw DNS reply failed` | 无 `CAP_NET_RAW` 或内核不支持 `IP_TRANSPARENT` | 必须以 root 运行；模块脚本已用 root |
| 刷入后 `cns-client` 无法执行 | 非 arm64 设备 | 本模块仅支持 aarch64 |
