#!/system/bin/sh
# cns-rs 透明代理调度脚本
#
# 架构原则：
#   1. 唯一劫持路径 = eBPF（cgroup/connect4 + connect6）。iptables REDIRECT 与
#      TPROXY 两条老路径已从客户端代码中整体删除，原因见
#      crates/cns-client/src/inbound/tproxy.rs 的模块文档（IPv6 无 ip6table_nat、
#      与 netd 抢 fwmark 死锁、两套实现各写一半）。本脚本因此不再生成任何
#      nat/mangle 分流规则，只做三件事：探测环境、拉起进程、清理历史残留。
#   2. DNS 53 端口直连：由 BPF 程序里的判据直接放行（`dport == 53 → return 1`），
#      不需要也不应该再写 iptables 规则。
#   3. 服务端端口从 modes/<模式>.json 的 cns_server 提取后灌进 BPF 配置表，
#      内核侧据此放行自身隧道连接，防自连成环。
#   4. 所有清理动作幂等：stop 会尽力删除 CNS_NAT / CNS_TP_* / CNS_V6_OUT 等
#      历史 chain 与 fwmark 策略路由，兼容「从旧版 REDIRECT 升级上来」的设备。
#   5. 启动前一致性自检 preflight_check()。
#
# 注意：allowApps / allowWifi 两个开关目前只在旧 iptables 实现里存在，eBPF
# 模式下尚未生效（cgroup/cgroup_sock_addr 拿不到出口网卡，UID 过滤需要额外的
# BPF 白名单表）。在补齐之前，eBPF 模式会劫持全机 TCP 出站，逃逸口只有
# GID 3004 与 cns-client 自身 PID。

export PATH="/system/bin:/system/xbin:/sbin:/data/data/com.termux/files/usr/bin:$PATH"

DIR="${0%/*}"
cd "$DIR" || exit 1

# ---------- 配置载入 ----------
if [ -f "../config.ini" ]; then
    # shellcheck disable=SC1091
    . "../config.ini"
fi

modeName="${modeName:-联通}"
case "$modeName" in
    cx|CX|Cx) modeName="CX" ;;
    bd|BD|Bd) modeName="BD" ;;
esac
bd_ip="${bd_ip:-}"
bd_whitelist="${bd_whitelist:-}"
TPORT_OVERRIDE="${tproxy_port:-}"
allowWifi="${allowWifi:-1}"
allowApps="${allowApps:-}"
# 遗留键：劫持方式现在只有 eBPF 一种。这里继续读取只为了在旧 config.ini 上
# 给出准确提示（preflight_check 里拒绝 redirect/tproxy/auto），不参与任何规则生成。
tproxy_mode="${tproxy_mode:-ebpf}"
# 是否拦截 QUIC（UDP 443）：1=拦截（促使回退 TCP TLS），0=放行
blockQuic="${blockQuic:-1}"
# 是否放行本机 DNS（有些 ROM 的 netd 走 127.0.0.1:53，被劫持会解析全挂）
protectLocalDns="${protectLocalDns:-1}"

CONF="../modes/${modeName}.json"

# ---------- 极简 JSON 取值（无 jq 依赖）----------
# 用法: json_get <文件> <键>  -> 输出字符串值或空
json_get() {
    sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" 2>/dev/null | head -n 1
}

json_get_bool() {
    sed -E -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*(true|false).*/\1/p' "$1" 2>/dev/null | head -n 1
}

# 取数字型字段（JSON 里不带引号的值，如 "gid": 3004）
json_get_num() {
    sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$1" 2>/dev/null | head -n 1
}

# 从 "0.0.0.0:7750" / "[::]:7750" / "7750" 里取出端口号；非法或空 -> 空串
port_of() {
    _p="$1"
    case "$_p" in
        *:*) _p="${_p##*:}" ;;
    esac
    case "$_p" in
        ''|*[!0-9]*) _p="" ;;
    esac
    printf '%s' "$_p"
}

# ---------- 内核能力探测 ----------
# 只为「清理历史残留」服务：旧版 REDIRECT / TPROXY 在 nat/mangle/filter 三张表里
# 都留下过 chain，stop 时必须按各表实际可用性逐张清理，否则升级后旧规则会继续生效。
probe_v6() {
    HAS_V6_NAT=0; HAS_V6_MANGLE=0; HAS_V6_FILTER=0
    ip6tables -w -t nat -L    >/dev/null 2>&1 && HAS_V6_NAT=1
    ip6tables -w -t mangle -L >/dev/null 2>&1 && HAS_V6_MANGLE=1
    ip6tables -w -L           >/dev/null 2>&1 && HAS_V6_FILTER=1
}

# ---------- iptables 封装 ----------
setup_tools() {
    probe_v6
    # stop 路径清理工具集：必须包含 ip6tables 以彻底清理历史促退规则与残留 chain
    TOOLS_CLEAN="iptables"
    if [ "$HAS_V6_NAT" = "1" ] || [ "$HAS_V6_MANGLE" = "1" ] || [ "$HAS_V6_FILTER" = "1" ]; then
        TOOLS_CLEAN="iptables ip6tables"
    fi
}

HAS_V6_NAT=0; HAS_V6_MANGLE=0; HAS_V6_FILTER=0
setup_tools

# add <tool> <table> <chain> <rule...>：不存在才加，避免重复堆积
add() {
    tool="$1"; shift
    table="$1"; shift
    chain="$1"; shift
    if $tool -w -t "$table" -C "$chain" "$@" >/dev/null 2>&1; then
        return 0
    fi
    $tool -w -t "$table" -A "$chain" "$@" 2>/dev/null
}

del_all() {
    tool="$1"; shift
    table="$1"; shift
    chain="$1"; shift
    while $tool -w -t "$table" -D "$chain" "$@" >/dev/null 2>&1; do :; done
}

# ---------- 从模式配置推导服务端地址与端口 ----------
SERVER_ENDPOINT=""
SERVER_HOST=""
SERVER_PORT=""
SERVER_IPS=""
resolve_server() {
    if [ "$modeName" = "BD" ]; then
        if [ -n "$bd_ip" ]; then
            case "$bd_ip" in
                *:*) SERVER_ENDPOINT="$bd_ip" ;;
                *)   SERVER_ENDPOINT="${bd_ip}:443" ;;
            esac
        else
            SERVER_ENDPOINT=$(json_get "$CONF" cns_server)
            [ -z "$SERVER_ENDPOINT" ] && SERVER_ENDPOINT="163.177.17.189:443"
        fi
    elif [ "$modeName" = "CX" ]; then
        SERVER_ENDPOINT=$(json_get "$CONF" cns_server)
        [ -z "$SERVER_ENDPOINT" ] && SERVER_ENDPOINT="10.0.0.200:80"
    else
        SERVER_ENDPOINT=$(json_get "$CONF" cns_server)
    fi
    if [ -z "$SERVER_ENDPOINT" ]; then
        return 1
    fi
    # 去掉可能的方括号，再拆 host/port
    _ep=$(echo "$SERVER_ENDPOINT" | tr -d '[]')
    case "$_ep" in
        *:*)
            SERVER_HOST="${_ep%:*}"
            SERVER_PORT="${_ep##*:}"
            ;;
        *)
            SERVER_HOST="$_ep"
            SERVER_PORT="1254"
            ;;
    esac
    case "$SERVER_PORT" in
        ''|*[!0-9]*) return 1 ;;
    esac
    # ---- 服务端地址解析：仅用于启动日志核对，**不是规则来源** ----
    #
    # v0.3.2 起，「服务端直连放行」由 cns-client 自己在 BPF 里完成：
    # 启动时它把 cns_server 的**全部** A/AAAA 记录写进 allow_ip_map，
    # 内核对每个 connect 查表决定是否放行。脚本这边不再生成任何放行规则。
    #
    # v0.3.3 收紧：白名单键从「只有 IP」改为「IP + 服务端端口」。同一台 VPS 上的
    # 其他端口（SSH / 面板 / 别的代理口）不再绕过隧道，免流场景不再泄漏真实 IP。
    #
    # 历史遗留：旧 iptables 实现靠 SERVER_IPS 逐条生成 `-d <ip> -j RETURN`，
    # 换成 eBPF 后那套规则全删了，但这个变量还在算 —— 算完即弃，注释却仍写着
    # 「逐条放行」，读代码的人会误以为它有作用。现在保留解析，但只出现在
    # start_rules 的核对日志里，并明确标注权威方是客户端。
    #
    # 仍然保留的原因：现场排查「隧道连接为什么成环」时，第一件事就是对比
    # 「脚本看到的解析结果」与「客户端写进 BPF 表的结果」。两边不一致通常意味着
    # 设备 DNS 与客户端解析路径不同（例如 dnsmasq 劫持 / IPv6 优先），值得一眼看见。
    SERVER_IPS=""
    case "$SERVER_HOST" in
        *[0-9]*.*|*:*:*)
            SERVER_IPS="$SERVER_HOST"
            ;;
        *)
            if command -v getent >/dev/null 2>&1; then
                SERVER_IPS=$(getent hosts "$SERVER_HOST" 2>/dev/null | awk '{print $1}' | tr '\n' ' ')
            fi
            if [ -z "$SERVER_IPS" ] && command -v nslookup >/dev/null 2>&1; then
                SERVER_IPS=$(nslookup "$SERVER_HOST" 2>/dev/null | awk '/^Address: /{print $2}' | tr '\n' ' ')
            fi
            ;;
    esac
    return 0
}

# ---------- 端口一律以模式 JSON 为唯一真源 ----------
# config.ini 里的 tproxy_port 只在用户显式填写时才作为覆盖项，
# 避免出现「iptables 抓一个端口、cns-client 听另一个端口」的经典断流。
derive_ports() {
    _tp=$(port_of "$(json_get "$CONF" tproxy_listen)")
    [ -z "$_tp" ] && _tp="7750"

    _dp=$(port_of "$(json_get "$CONF" dns_listen)")
    [ -z "$_dp" ] && _dp="7753"

    _sp=$(json_get "$CONF" socks5_listen)
    case "$_sp" in
        *:*) _sp="${_sp##*:}" ;;
        *)   _sp="" ;;
    esac

    # config.ini 显式覆盖 tproxy 端口时，同步改写传给客户端的 -t，两边永远一致
    case "$TPORT_OVERRIDE" in
        ''|*[!0-9]*) : ;;
        *) _tp="$TPORT_OVERRIDE" ;;
    esac

    tproxy_port="$_tp"
    DNS_PORT="$_dp"
    SOCKS_PORT="$_sp"
}

GID_OWNER="${GID_OWNER:-3004}"

# ---------- QUIC 拦截策略（纯函数，不碰 iptables，便于自测）----------
# 输出：none（放行 UDP 443）| reject（硬失败）| drop（软失败）
# 规则：
#   blockQuic != 1                     -> none
#   blockQuic == 1 且 block_ipv6=true  -> drop
#     理由：block_ipv6=true 时客户端把 AAAA 打成 NODATA，双栈 App 已经拿不到 IPv6；
#     若再对 UDP/443 回 ICMP port-unreachable，部分 App 不判定为「QUIC 不可用」而是
#     判定为「网络错误」直接报错，不再回退。DROP 则是「没有响应」，App 会按超时
#     回退到 TCP 443 —— 而 TCP 443 正是被劫持进隧道的路径。
#   blockQuic == 1 且 block_ipv6 显式为 false -> reject（维持旧行为）
#     注意缺省语义：客户端 ClientConfig::block_ipv6 的 serde default = true，
#     所以 JSON 里没写该字段时按 true 处理（走 DROP），与客户端保持一致。
quic_policy() {
    if [ "$blockQuic" != "1" ]; then
        echo none
        return 0
    fi
    _bi=$(json_get_bool "$CONF" block_ipv6)
    case "$_bi" in
        true|false) : ;;
        *) _bi="true" ;;   # 缺省 = 客户端内置默认 true
    esac
    if [ "$_bi" = "true" ]; then echo drop; else echo reject; fi
}

# ---------- 启动期一致性自检（A 项）----------
# 背景：同一批运行参数有两个副本 —— config.ini 与 modes/<模式>.json。
#       只改一边不会有任何报错，但会让「iptables 按 A 抓包、客户端按 B 解析原始目的」，
#       表现为全断网且 client.log 里没有 error（最难排查的那类故障）。
# 本函数在生成任何规则之前把这些值对齐。返回 0 = 可以继续；1 = 必须中止启动。
preflight_check() {
    _bad=0

    # ---- 1) 劫持方式：只剩 ebpf。旧值必须显式报错，否则「以为在用 REDIRECT」的人查不出行为差异 ----
    case "$(echo "$tproxy_mode" | tr 'A-Z' 'a-z')" in
        ebpf|bpf) tproxy_mode="ebpf" ;;
        "")
            # config.ini 里没写这一项 = 新装机，直接用 eBPF
            tproxy_mode="ebpf"
            ;;
        *)
            echo "❌ config.ini 的 tproxy_mode='$tproxy_mode' 已不再支持。"
            echo "   iptables REDIRECT / TPROXY 两条劫持路径已从 cns-client 中整体删除，"
            echo "   现在只有 eBPF（cgroup/connect4 + connect6）一种。"
            echo "   → 修法：把 config.ini 里的 tproxy_mode 改成 'ebpf'，或整行删掉（默认即 eBPF）。"
            _bad=1
            tproxy_mode="ebpf"
            ;;
    esac

    # ---- 2) 透明代理端口：脚本/规则实际用的 $tproxy_port vs JSON tproxy_listen ----
    _jlp=$(port_of "$(json_get "$CONF" tproxy_listen)")
    if [ -z "$_jlp" ]; then
        echo "⚠️  $CONF 未声明合法端口：\"tproxy_listen\": \"$(json_get "$CONF" tproxy_listen)\""
        echo "    本次按脚本内置默认 $tproxy_port 监听并放行（客户端由 -t 覆盖，运行期一致）；"
        echo "   → 建议：补上 \"tproxy_listen\": \"[::]:$tproxy_port\" 明确唯一真源"
    elif [ "$tproxy_port" != "$_jlp" ]; then
        if [ -n "$TPORT_OVERRIDE" ]; then
            echo "⚠️  config.ini 的 tproxy_port='$TPORT_OVERRIDE' 正在覆盖 $CONF 的 tproxy_listen（$_jlp）"
            echo "    脚本已用 -t $tproxy_port 让客户端跟随，运行期两边一致；"
            echo "    但 JSON 里仍是 $_jlp —— 任何不带 -t 的启动方式（手敲命令 / 旧脚本）会听在 $_jlp，届时两边分叉。"
            echo "   → 建议：把 $CONF 的 tproxy_listen 端口同步改成 $tproxy_port"
        else
            echo "❌ 透明代理端口不一致：规则用 $tproxy_port，$CONF 写的是 $_jlp"
            echo "   → 修法：检查 $CONF 的 tproxy_listen 与脚本的 derive_ports()"
            _bad=1
        fi
    fi

    # ---- 3) DNS 端口：JSON dns_listen vs 实际传给 --dns-listen 的 $DNS_PORT ----
    _jdp=$(port_of "$(json_get "$CONF" dns_listen)")
    if [ -z "$_jdp" ]; then
        echo "⚠️  $CONF 未声明 dns_listen（客户端内置默认 127.0.0.1:6653）"
        echo "    本次由 --dns-listen 0.0.0.0:$DNS_PORT 覆盖并按 $DNS_PORT 放行，运行期一致"
        echo "   → 建议：补上 \"dns_listen\": \"0.0.0.0:$DNS_PORT\""
    elif [ "$DNS_PORT" != "$_jdp" ]; then
        echo "❌ DNS 端口不一致：规则/--dns-listen 用 $DNS_PORT，$CONF 写的是 $_jdp"
        _bad=1
    fi

    # ---- 4) 进程 GID：脚本 -g $GID_OWNER 与 iptables 的 --gid-owner 配套，JSON gid 不生效 ----
    _jgid=$(json_get_num "$CONF" gid)
    if [ -z "$_jgid" ]; then
        echo "⚠️  $CONF 未声明 gid（客户端靠脚本传入的 -g $GID_OWNER 防回环）"
    elif [ "$_jgid" != "$GID_OWNER" ]; then
        echo "⚠️  GID 不一致：脚本用 -g $GID_OWNER 启动并在 iptables 里按 $GID_OWNER 放行，"
        echo "    但 $CONF 写的是 \"gid\": $_jgid（被 -g 覆盖，不生效）"
        echo "   → 建议：把 $CONF 的 gid 改成 $GID_OWNER，或直接删掉该字段"
    fi

    # ---- 5) 服务端：cns_server 是唯一真源，其余（放行端口、探活目标）都由它推导 ----
    if [ -z "$SERVER_PORT" ] || [ -z "$SERVER_HOST" ]; then
        echo "❌ 无法从 $CONF 的 cns_server 解析出 主机:端口"
        echo "   → 修法：写成 \"cns_server\": \"你的服务端IP:1254\"（域名也支持）"
        _bad=1
    elif [ "$modeName" = "CX" ]; then
        echo "ℹ️  电信彩信直连模式 (免自建 VPS) → 放行 TCP $SERVER_PORT（$SERVER_HOST）"
    elif [ "$modeName" = "BD" ]; then
        echo "ℹ️  联通百度直连模式 (免自建 VPS) → 放行 TCP $SERVER_PORT（$SERVER_HOST）"
    else
        echo "ℹ️  服务端真源: $CONF cns_server=$SERVER_ENDPOINT → 放行 TCP $SERVER_PORT（$SERVER_HOST）"
    fi

    # ---- 6) 只读核对历史残留 ----
    # 这一段只读（iptables -S），不增删任何规则；发现旧版 REDIRECT / TPROXY 的
    # chain 还在就提示一句，start_rules 会调 stop_rules 把它们整表清掉。
    if command -v iptables >/dev/null 2>&1; then
        _live_nat=$(iptables -w -t nat -S CNS_NAT 2>/dev/null)
        if [ -n "$_live_nat" ]; then
            echo "ℹ️  检测到旧版 REDIRECT 的 nat CNS_NAT 残留（本次启动会整表清理）："
            echo "$_live_nat" | sed 's/^-A /     /' | head -n 6
        fi
        if iptables -w -t mangle -S CNS_TP_OUT >/dev/null 2>&1; then
            echo "ℹ️  检测到旧版 TPROXY 的 mangle CNS_TP_* 残留，本次启动会一并清理"
        fi
        if iptables -w -t filter -S CNS_V6_OUT >/dev/null 2>&1; then
            echo "ℹ️  检测到旧版 IPv6 促退链 CNS_V6_OUT 残留，本次启动会一并清理"
        fi
    fi

    if [ "$_bad" != "0" ]; then
        echo ""
        echo "❌ 一致性自检未通过，已中止启动：没有改动任何 iptables 规则，也没有启动 cns-client。"
        echo "   当前网络保持原状；按上面提示改完文件后再执行一次开启即可。"
        return 1
    fi
    return 0
}

start_rules() {
    if [ ! -f "$CONF" ]; then
        echo "❌ 找不到模式配置: $CONF"
        echo "   可用模式: $(ls ../modes 2>/dev/null | sed 's/\.json$//' | tr '\n' ' ')"
        return 1
    fi
    derive_ports
    if ! resolve_server; then
        echo "❌ 无法从 $CONF 解析 cns_server（请填成 IP:端口 或 域名:端口）"
        return 1
    fi
    case "$SERVER_HOST" in
        YOUR_SERVER_IP*)
            echo "❌ 请先在 $CONF 里把 YOUR_SERVER_IP 改成你的真实服务端地址"
            return 1
            ;;
    esac

    # A 项：自检必须在「拆旧会话 / 生成新规则」之前。配错时什么都不动，最省事也最安全。
    if ! preflight_check; then
        return 1
    fi

    # 确定模式后重新探测并刷新工具列表与 IPv6 支持位
    setup_tools

    stop_rules >/dev/null 2>&1

    echo "🚀 启动 cns-client（TCP:$tproxy_port  DNS:$DNS_PORT  GID:$GID_OWNER  mode:$tproxy_mode）"
    echo "   服务端: $SERVER_HOST:$SERVER_PORT"

    EXTRA_ARGS=""
    if [ "$modeName" = "BD" ]; then
        if [ -n "$bd_ip" ]; then
            case "$bd_ip" in
                *:*) _srv="$bd_ip" ;;
                *)   _srv="${bd_ip}:443" ;;
            esac
            EXTRA_ARGS="$EXTRA_ARGS --server $_srv"
        fi
        if [ -n "$bd_whitelist" ]; then
            EXTRA_ARGS="$EXTRA_ARGS --bd-whitelist $bd_whitelist"
            echo "   百度白名单: $bd_whitelist"
        fi
    fi

    # RUST_LOG=info 是刻意的：eBPF 的放行白名单、钩子挂载结果、隧道建立、
    # DNS 收包/上游/回包全都走 info 级且按标签限流。默认 warn 会让 client.log
    # 一片空白，出问题时无从下手（之前排查「钩子没挂上」时就吃过这个亏：
    # 日志空 ≠ 一切正常）。
    #
    # 排查更细的问题时用：CNS_LOG_LEVEL=debug ./开启.sh
    # debug 会额外打出每个 DNS 包、每次 map 查询、隧道帧收发。
    #
    # 日志先轮转：手机存储有限，反复开关很容易把 client.log 撑到几十 MB，
    # 而真正有用的是**最近一次**启动的记录。
    [ -f client.log ] && mv -f client.log client.log.prev 2>/dev/null
    RUST_LOG="${CNS_LOG_LEVEL:-info}" \
    ./cns-client -c "$CONF" -g "$GID_OWNER" -t "$tproxy_port" \
        --dns-listen "[::]:$DNS_PORT" \
        $EXTRA_ARGS \
        -p client.pid >client.log 2>&1 &

    # 等待就绪（最多 5 秒），不靠固定 sleep
    i=0
    while [ $i -lt 25 ]; do
        PID=$(cat client.pid 2>/dev/null)
        if [ -n "$PID" ] && [ -d "/proc/$PID" ] && netstat -lntu 2>/dev/null | grep -q ":$tproxy_port "; then
            break
        fi
        if [ -n "$PID" ] && [ ! -d "/proc/$PID" ]; then
            break
        fi
        i=$((i + 1))
        sleep 0.2
    done

    PID=$(cat client.pid 2>/dev/null)
    if [ -z "$PID" ] || [ ! -d "/proc/$PID" ]; then
        echo "❌ cns-client 启动失败，client.log 末尾："
        tail -n 15 client.log 2>/dev/null
        return 1
    fi
    echo "✓ cns-client 已就绪 (PID: $PID)"

    echo "⚙️ 劫持方式: eBPF（cgroup/connect4 + connect6，内核系统调用层双栈零 iptables）"
    echo "   放行判据全部在 BPF 程序内：仅服务端自身 IP、回环、链路本地、本进程 PID/GID"
    echo "   ⚠️  不再按端口放行（旧版按 53/7750 放行会把任意主机的同端口直连出去，已删除）"
    # 核对：脚本侧解析结果 vs 客户端写入 BPF 白名单的结果。
    # 权威方是客户端（它把全部 A/AAAA + 服务端端口灌进 allow_ip_map）；
    # 这里打印只为便于对比。
    if [ -n "$SERVER_IPS" ]; then
        echo "   ℹ️  本机解析到的服务端地址（客户端会全部写入 BPF 白名单）:"
        echo "      $SERVER_IPS"
        echo "      若 client.log 里的 eBPF direct-allow 列表与上面不一致，说明脚本与客户端的"
        echo "      解析路径不同（dnsmasq 劫持 / IPv6 优先），以 client.log 为准"
    fi
    if [ "$allowWifi" = "1" ]; then
        echo "   ⚠️  allowWifi=1 在 eBPF 模式下暂不生效（cgroup 层拿不到出口网卡）"
    fi
    if [ -n "$allowApps" ]; then
        echo "   ⚠️  allowApps='$allowApps' 在 eBPF 模式下暂不生效（UID 白名单尚未进 BPF 表）"
    fi

    # 8. QUIC：拦截 UDP 443（唯一保留的 iptables 动作 —— 内核 egress 层没有等价钩子，
    #    cgroup 钩子只在 socket connect/sendmsg 触发，拿不到「要不要发 UDP」这层决策）
    _quic=$(quic_policy)
    case "$_quic" in
        drop)
            echo "🚧 QUIC 拦截: DROP（静默丢弃，App 超时回退 TCP TLS）"
            add iptables filter OUTPUT -p udp --dport 443 -j DROP
            if [ "$HAS_V6_FILTER" = "1" ]; then
                add ip6tables filter OUTPUT -p udp --dport 443 -j DROP
            fi
            ;;
        reject)
            echo "🚧 QUIC 拦截: REJECT（快速促退，App 0.1ms 降级 TCP TLS）"
            add iptables filter OUTPUT -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
            if [ "$HAS_V6_FILTER" = "1" ]; then
                add ip6tables filter OUTPUT -p udp --dport 443 -j REJECT
            fi
            ;;
        *)
            echo "🚧 QUIC 拦截: 关闭（blockQuic=$blockQuic，UDP/443 直连放行）"
            ;;
    esac

    echo "🌐 IPv6 代理转发: 启用 (eBPF 双栈内核系统调用层原生透明代理，无需促退)"

    # 9. MSS 钳制，避免跨国链路大包分片丢包
    add iptables mangle POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

    echo "✓ 分流规则已就绪"
    status_check
    echo ""
    run_tests
}

# 针对 Android netd 破坏表（quota2/-m bpf 导致 -F/-X 失败）的自动修复
sanitize_table() {
    _proto="$1" # v4 | v6
    _tbl="$2"   # 表名
    case "$_proto" in
        v4) _s=iptables-save;  _r=iptables-restore  ;;
        v6) _s=ip6tables-save; _r=ip6tables-restore ;;
        *) return 0 ;;
    esac
    if command -v "$_s" >/dev/null 2>&1 && command -v "$_r" >/dev/null 2>&1; then
        _tmp="$DIR/.sanitize.$_proto.$_tbl"
        "$_s" -t "$_tbl" 2>/dev/null | grep -vE 'quota2|-m bpf' > "$_tmp" 2>/dev/null || true
        if [ -s "$_tmp" ]; then
            "$_r" < "$_tmp" 2>/dev/null || true
        fi
        rm -f "$_tmp"
    fi
}

# 彻底清理残留的 CNS eBPF 程序（防异常退出时内核残留导致断网）
clean_ebpf() {
    _py=""
    if command -v python3 >/dev/null 2>&1; then
        _py="python3"
    elif [ -x "/data/data/com.termux/files/usr/bin/python3" ]; then
        _py="/data/data/com.termux/files/usr/bin/python3"
    fi

    if [ -n "$_py" ]; then
        "$_py" -c '
import ctypes, os
SYS_bpf = 280
BPF_PROG_QUERY = 16
BPF_PROG_DETACH = 9
BPF_PROG_GET_FD_BY_ID = 13
BPF_OBJ_GET_INFO_BY_FD = 15

libc = ctypes.CDLL(None)

# 严格按内核 uapi 的 bpf_attr.prog_query 布局：
#   __u32 target_fd; __u32 attach_type; __u32 query_flags; __u32 attach_flags;
#   __aligned_u64 prog_ids; __u32 prog_cnt; __u32 :32;
#
# 注意 prog_cnt 是标量 __u32（不是指针）：入参为缓冲区容量，内核将实际数量回填到同字段。
class BpfQueryAttr(ctypes.Structure):
    _fields_ = [
        ("target_fd", ctypes.c_uint32),
        ("attach_type", ctypes.c_uint32),
        ("query_flags", ctypes.c_uint32),
        ("attach_flags", ctypes.c_uint32),
        ("prog_ids", ctypes.c_uint64),
        ("prog_cnt", ctypes.c_uint32),
        ("_pad", ctypes.c_uint32),
    ]

class BpfDetachAttr(ctypes.Structure):
    _fields_ = [
        ("target_fd", ctypes.c_uint32),
        ("attach_bpf_fd", ctypes.c_uint32),
        ("attach_type", ctypes.c_uint32),
    ]

class BpfGetFdAttr(ctypes.Structure):
    _fields_ = [("prog_id", ctypes.c_uint32), ("next_id", ctypes.c_uint32), ("open_flags", ctypes.c_uint32)]

class BpfProgInfo(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint32), ("id", ctypes.c_uint32), ("tag", ctypes.c_uint8 * 8),
        ("jited_prog_len", ctypes.c_uint32), ("xlated_prog_len", ctypes.c_uint32),
        ("jited_prog_insns", ctypes.c_uint64), ("xlated_prog_insns", ctypes.c_uint64),
        ("load_time", ctypes.c_uint64), ("created_by_uid", ctypes.c_uint32),
        ("nr_map_ids", ctypes.c_uint32), ("map_ids", ctypes.c_uint64),
        ("name", ctypes.c_char * 16),
    ]

class BpfInfoAttr(ctypes.Structure):
    _fields_ = [("bpf_fd", ctypes.c_uint32), ("info_len", ctypes.c_uint32), ("info", ctypes.c_uint64)]

cgroups = []
if os.path.exists("/proc/mounts"):
    try:
        with open("/proc/mounts") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3 and parts[2] == "cgroup2":
                    if os.path.isdir(parts[1]):
                        cgroups.append(parts[1])
    except Exception:
        pass

for p in ["/sys/fs/cgroup", "/sys/fs/cgroup/unified", "/dev/cgroup2"]:
    if os.path.isdir(p) and p not in cgroups:
        cgroups.append(p)

for cgroup_path in cgroups:
    try:
        cg_fd = os.open(cgroup_path, os.O_RDONLY)
    except Exception:
        continue

    prog_ids = (ctypes.c_uint32 * 32)()
    for atype in [3, 8, 9, 10, 11, 14, 15]:
        qattr = BpfQueryAttr()
        qattr.target_fd = cg_fd
        qattr.attach_type = atype
        qattr.prog_cnt = 32
        qattr.prog_ids = ctypes.addressof(prog_ids)
        if libc.syscall(SYS_bpf, BPF_PROG_QUERY, ctypes.byref(qattr), ctypes.sizeof(qattr)) == 0:
            for i in range(min(qattr.prog_cnt, 32)):
                pid = prog_ids[i]
                if pid == 0:
                    continue
                gattr = BpfGetFdAttr()
                gattr.prog_id = pid
                pfd = libc.syscall(SYS_bpf, BPF_PROG_GET_FD_BY_ID, ctypes.byref(gattr), ctypes.sizeof(gattr))
                if pfd >= 0:
                    info = BpfProgInfo()
                    iat = BpfInfoAttr()
                    iat.bpf_fd = pfd
                    iat.info_len = ctypes.sizeof(info)
                    iat.info = ctypes.addressof(info)
                    if libc.syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, ctypes.byref(iat), ctypes.sizeof(iat)) == 0:
                        name = info.name.decode("latin1", errors="ignore").strip("\x00")
                        if "cgroup_connect" in name or "sockops" in name or "cns_" in name:
                            dattr = BpfDetachAttr()
                            dattr.target_fd = cg_fd
                            dattr.attach_bpf_fd = pfd
                            dattr.attach_type = atype
                            libc.syscall(SYS_bpf, BPF_PROG_DETACH, ctypes.byref(dattr), ctypes.sizeof(dattr))
                            print(f"   ✓ 已解除残留 eBPF 挂载: {name} (ID: {pid})")
                        elif "amy_" in name:
                            print(f"   ⚠️  发现共存的 AMY eBPF 挂载: {name} (ID: {pid})")
                    os.close(pfd)
    os.close(cg_fd)
' 2>/dev/null || true
    fi
}

stop_rules() {
    echo "🛑 关闭免流模式并还原网络..."

    # 1. 修复 Android netd 特殊规则干扰
    sanitize_table v4 nat
    sanitize_table v4 filter
    sanitize_table v4 mangle
    sanitize_table v6 filter

    # 2. 用 $TOOLS_CLEAN 深度清理所有分流规则
    for tool in $TOOLS_CLEAN; do
        del_all "$tool" nat OUTPUT -j CNS_NAT
        $tool -w -t nat -F CNS_NAT 2>/dev/null
        $tool -w -t nat -X CNS_NAT 2>/dev/null

        del_all "$tool" mangle PREROUTING -j CNS_TP_PRE
        $tool -w -t mangle -F CNS_TP_PRE 2>/dev/null
        $tool -w -t mangle -X CNS_TP_PRE 2>/dev/null

        del_all "$tool" mangle OUTPUT -j CNS_TP_OUT
        $tool -w -t mangle -F CNS_TP_OUT 2>/dev/null
        $tool -w -t mangle -X CNS_TP_OUT 2>/dev/null

        del_all "$tool" mangle PREROUTING -j CNS_TP
        $tool -w -t mangle -F CNS_TP 2>/dev/null
        $tool -w -t mangle -X CNS_TP 2>/dev/null

        # QUIC 拦截形态全量清理
        del_all "$tool" filter OUTPUT -p udp --dport 443 -j DROP
        del_all "$tool" filter OUTPUT -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
        del_all "$tool" filter OUTPUT -p udp --dport 443 -j REJECT

        # IPv6 促退链全量清理
        del_all "$tool" filter OUTPUT -j CNS_V6_OUT
        $tool -w -t filter -F CNS_V6_OUT 2>/dev/null || true
        $tool -w -t filter -X CNS_V6_OUT 2>/dev/null || true
    done

    # 3. MSS 钳制与路由表清理
    del_all iptables mangle POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    if command -v ip >/dev/null 2>&1; then
        while ip rule del fwmark 0x1/0x1 lookup 100 pref 100 2>/dev/null; do :; done
        while ip rule del fwmark 0x1/0x1 lookup 100 2>/dev/null; do :; done
        while ip -6 rule del fwmark 0x1/0x1 lookup 100 pref 100 2>/dev/null; do :; done
        while ip -6 rule del fwmark 0x1/0x1 lookup 100 2>/dev/null; do :; done
        ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null
        ip -6 route del local ::/0 dev lo table 100 2>/dev/null
    fi

    # 4. 彻底终止客户端进程（pid + 精确进程名双保险）
    PID=$(cat client.pid 2>/dev/null)
    if [ -n "$PID" ] && [ -d "/proc/$PID" ]; then
        kill "$PID" 2>/dev/null
        i=0
        while [ -d "/proc/$PID" ] && [ $i -lt 15 ]; do
            i=$((i + 1)); sleep 0.1
        done
        [ -d "/proc/$PID" ] && kill -9 "$PID" 2>/dev/null
    fi
    pkill -9 -x cns-client 2>/dev/null || true
    killall -9 cns-client 2>/dev/null || true
    rm -f client.pid

    # 5. 清理残留 eBPF 挂载（防强杀导致内核孤儿挂载拦截断网）
    clean_ebpf

    echo "✓ 分流规则与后台进程已彻底还原，网络恢复系统直连。"
    if [ "$modeName" = "CX" ]; then
        echo "💡 提示：若使用了彩信模式 (CX)，请记得将手机 APN 切换回通用模式 (如 ctnet) 以恢复正常上网。"
    fi
}

# ---------- eBPF 挂载状态查询 ----------
# 进程活着 ≠ 劫持生效。cns-client 可能起来但 attach 失败（cgroup 路径不对、
# CONFIG_CGROUP_BPF 关闭、被别的程序独占），此时进程健康而全站断网。
# 这个函数直接问内核「cgroup 上到底挂了什么」，是唯一可信的判据。
#
# 输出两行：`count=<n>` 与每行 `  <attach_type>: <prog_name>`
# 没有 python3 时输出 `unknown`，不猜测。
ebpf_mount_status() {
    _py=""
    if command -v python3 >/dev/null 2>&1; then
        _py="python3"
    elif [ -x "/data/data/com.termux/files/usr/bin/python3" ]; then
        _py="/data/data/com.termux/files/usr/bin/python3"
    fi
    if [ -z "$_py" ]; then
        echo "unknown"
        return 0
    fi

    # CNS_CGROUP_HINT：优先查这个路径（来自状态文件），见 python 段注释
    _hint=$(ebpf_state_get cgroup)
    CNS_CGROUP_HINT="$_hint" "$_py" -c '
import ctypes, os, sys
SYS_bpf = 280
BPF_PROG_QUERY = 16
BPF_PROG_GET_FD_BY_ID = 13
BPF_OBJ_GET_INFO_BY_FD = 15

libc = ctypes.CDLL(None)

# 严格按内核 uapi 的 bpf_attr.prog_query 布局：
#   __u32 target_fd; __u32 attach_type; __u32 query_flags; __u32 attach_flags;
#   __aligned_u64 prog_ids; __u32 prog_cnt; __u32 :32;
#
# 注意 prog_cnt 是标量 __u32（不是指针）：入参为缓冲区容量，内核将实际数量回填到同字段。
class BpfQueryAttr(ctypes.Structure):
    _fields_ = [
        ("target_fd", ctypes.c_uint32),
        ("attach_type", ctypes.c_uint32),
        ("query_flags", ctypes.c_uint32),
        ("attach_flags", ctypes.c_uint32),
        ("prog_ids", ctypes.c_uint64),
        ("prog_cnt", ctypes.c_uint32),
        ("_pad", ctypes.c_uint32),
    ]

class BpfGetFdAttr(ctypes.Structure):
    _fields_ = [
        ("prog_id", ctypes.c_uint32),
        ("next_id", ctypes.c_uint32),
        ("open_flags", ctypes.c_uint32),
    ]

class BpfProgInfo(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint32),
        ("id", ctypes.c_uint32),
        ("tag", ctypes.c_uint8 * 8),
        ("jited_prog_len", ctypes.c_uint32),
        ("xlated_prog_len", ctypes.c_uint32),
        ("jited_prog_insns", ctypes.c_uint64),
        ("xlated_prog_insns", ctypes.c_uint64),
        ("load_time", ctypes.c_uint64),
        ("created_by_uid", ctypes.c_uint32),
        ("nr_map_ids", ctypes.c_uint32),
        ("map_ids", ctypes.c_uint64),
        ("name", ctypes.c_char * 16),
    ]

class BpfInfoAttr(ctypes.Structure):
    _fields_ = [
        ("bpf_fd", ctypes.c_uint32),
        ("info_len", ctypes.c_uint32),
        ("info", ctypes.c_uint64),
    ]

# attach_type 取值见内核 enum bpf_attach_type：
#   3  = cgroup/sock_ops
#   10 = cgroup/inet4_connect      11 = cgroup/inet6_connect
#   14 = cgroup/udp4_sendmsg       15 = cgroup/udp6_sendmsg
# UDP/53 只用到这两个 sendmsg 钩子（把 App 的 DNS 改写到本机中继）。
# recvmsg(19/20) 刻意不用：这台内核不允许在 recvmsg 里读源地址（只读即 EACCES），
# 回包由客户端用 raw socket 伪造源地址完成，与内核钩子无关。
TYPES = [
    (3, "sock_ops"),
    (10, "connect4"), (11, "connect6"),
    (14, "udp4_send"), (15, "udp6_send"),
]

cgroups = []

# 优先查「客户端实际 attach 的那个 cgroup」：状态文件里的 cgroup= 字段。
# 这很重要 —— attach 目标可以是 /sys/fs/cgroup 的任意子目录（--cgroup-path），
# 只扫 /proc/mounts 拿到的挂载点会漏掉子目录里的程序，误报「没有钩子」。
extra = os.environ.get("CNS_CGROUP_HINT", "").strip()
if extra and os.path.isdir(extra):
    cgroups.append(extra)

if os.path.exists("/proc/mounts"):
    try:
        with open("/proc/mounts") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3 and parts[2] == "cgroup2" and os.path.isdir(parts[1]):
                    if parts[1] not in cgroups:
                        cgroups.append(parts[1])
    except Exception:
        pass
if not cgroups:
    print("unknown")
    sys.exit(0)

found = []
for cg in cgroups:
    try:
        cg_fd = os.open(cg, os.O_RDONLY)
    except Exception:
        continue
    for atype, label in TYPES:
        ids = (ctypes.c_uint32 * 32)()
        q = BpfQueryAttr()
        q.target_fd = cg_fd
        q.attach_type = atype
        q.prog_cnt = 32
        q.prog_ids = ctypes.addressof(ids)
        if libc.syscall(SYS_bpf, BPF_PROG_QUERY, ctypes.byref(q), ctypes.sizeof(q)) != 0:
            continue
        for i in range(min(q.prog_cnt, 32)):
            if ids[i] == 0:
                continue
            g = BpfGetFdAttr()
            g.prog_id = ids[i]
            pfd = libc.syscall(SYS_bpf, BPF_PROG_GET_FD_BY_ID, ctypes.byref(g), ctypes.sizeof(g))
            if pfd < 0:
                continue
            info = BpfProgInfo()
            ia = BpfInfoAttr()
            ia.bpf_fd = pfd
            ia.info_len = ctypes.sizeof(info)
            ia.info = ctypes.addressof(info)
            if libc.syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, ctypes.byref(ia), ctypes.sizeof(ia)) == 0:
                name = info.name.decode("latin1", errors="ignore").strip("\x00")
                # prog id 是唯一身份：脚本按它精确判断「哪几个是我们挂的」。
                # 只靠 name 不行 —— netd 挂的程序叫同样的 cgroup_connect4 / sockops。
                found.append((label, name, info.id))
            os.close(pfd)
    os.close(cg_fd)

print("count=%d" % len(found))
for label, name, progid in found:
    print("  %s: %s id=%d" % (label, name, progid))
' 2>/dev/null || echo "unknown"
}

# 取状态文件里某个键的值（无文件/无键 -> 空）
ebpf_state_get() {
    _f="/data/local/tmp/cns-ebpf.state"
    [ -f "$_f" ] || return 0
    sed -n "s/^$1=//p" "$_f" 2>/dev/null | head -n 1
}

# 判断「我们的」三类钩子是否都真的挂在内核上。
#
# ⚠️ 这里踩过一个坑，记下来免得重犯：
#   `prog_name` 是 `section_name.replace('/', '_')` 的产物，也就是
#   `cgroup_connect4` / `cgroup_connect6` / `sockops` —— **不含任何 cns 前缀**。
#   而 netd 开机时在同一个 cgroup 上挂的程序生成的也是这几个名字。
#   所以「按名字 grep cns」永远匹配不到（旧版就是错的），
#   「按名字匹配 connect4」又会把 netd 的算成我们的（同样错）。
#
# 正确做法：客户端把内核分配的 prog id 写进 /data/local/tmp/cns-ebpf.state，
# 这里按 id 精确比对。没状态文件时降级为「无法核对」，绝不猜。
ebpf_hijack_ready() {
    _raw=$(ebpf_mount_status)
    case "$_raw" in
        unknown) echo "unknown"; return 0 ;;
    esac

    _pid_file=$(cat client.pid 2>/dev/null)
    _state_pid=$(ebpf_state_get pid)
    _state_cg=$(ebpf_state_get cgroup)

    # 状态文件与当前进程必须对得上，否则是上一次运行的残留
    if [ -z "$_state_pid" ] || [ "$_state_pid" != "$_pid_file" ]; then
        # 进程没跑或状态过期：只要内核里没有 id 匹配的钩子就算干净
        echo "missing"
        return 0
    fi

    _hits=0
    _want=0
    for _k in connect4 connect6 sock_ops udp4_send udp6_send; do
        _id=$(ebpf_state_get "$_k")
        [ -z "$_id" ] && continue
        [ "$_id" = "?" ] && continue
        # `missing` 是客户端**回查内核后**写的真实结论：attach 系统调用返回 0，
        # 但 cgroup 上查不到该程序。这种「假成功」必须与「不知道」区分开 ——
        # 之前正是它让检测脚本报告「UDP/53 已挂载」，而实际一个包都进不来。
        if [ "$_id" = "missing" ]; then
            # 计入 _want 但永不计入 _hits → 最终必然落到 partial/missing，
            # 不会被误判成 ready
            _want=$((_want + 1))
            continue
        fi
        _want=$((_want + 1))
        # 不能用 `\b`：Android 的 toybox grep 不支持词边界，会报
        # 「trailing backslash」并且 grep 失败 → 判据恒为 missing。
        # 用「id=<数字> 后跟行尾或空白」的显式写法，两边都能跑。
        if echo "$_raw" | grep -qE "id=$_id([[:space:]]|$)"; then
            _hits=$((_hits + 1))
        fi
    done

    if [ "$_want" = "0" ]; then
        echo "unknown"
        return 0
    fi
    if [ "$_hits" = "$_want" ]; then
        echo "ready"
    elif [ "$_hits" -gt 0 ]; then
        echo "partial"
    else
        echo "missing"
    fi
    # 把 cgroup 路径一并交给调用方打日志用
    [ -n "$_state_cg" ] && echo "cgroup=$_state_cg" >/dev/null
}

status_check() {
    echo "═════════════════════════════════════"
    PID=$(cat client.pid 2>/dev/null)
    if [ -n "$PID" ] && [ -d "/proc/$PID" ]; then
        RSS=$(grep -i VmRSS "/proc/$PID/status" 2>/dev/null | awk '{print $2, $3}')
        [ -z "$RSS" ] && RSS="未知"
        echo "● 状态  : ✓ cns-client 运行中"
        echo "● PID   : $PID"
        echo "● 模式  : $modeName (eBPF 双栈)"
        echo "● 内存  : $RSS"
        echo "● 服务端: ${SERVER_HOST:-未解析}:${SERVER_PORT:-未解析}"
        echo "● 端口  : TCP $tproxy_port / DNS $DNS_PORT"

        # 关键：进程活着 ≠ 劫持生效。
        # attach 失败时进程完全健康，但流量一条都进不了隧道（全站断网且无日志）。
        _hijack=$(ebpf_hijack_ready)
        _c4id=$(ebpf_state_get connect4)
        _c6id=$(ebpf_state_get connect6)
        _soid=$(ebpf_state_get sock_ops)
        _u4s=$(ebpf_state_get udp4_send)
        _u6s=$(ebpf_state_get udp6_send)
        # UDP 钩子可能单独失效（attach 返回 0 但内核里没有）—— 单独判，
        # 不要因为 TCP 好了就说「都已挂载」。
        _udp_state="ok"
        for _k in udp4_send udp6_send; do
            _v=$(ebpf_state_get "$_k")
            if [ "$_v" = "missing" ] || [ -z "$_v" ] || [ "$_v" = "?" ]; then
                _udp_state="bad"
            fi
        done

        case "$_hijack" in
            ready)
                if [ "$_udp_state" = "ok" ]; then
                    echo "● 劫持  : ✓ TCP 3 个 + UDP/53 sendmsg 2 个钩子均已挂载"
                else
                    echo "● 劫持  : ⚠ TCP 3 个已挂载，但 UDP/53 sendmsg 未生效"
                    echo "           → DNS 不会被劫持（系统 DNS 直连，免流与分流失效）"
                fi
                echo "            prog id: ${_c4id:-?} / ${_c6id:-?} / ${_soid:-?}"
                _cg=$(ebpf_state_get cgroup)
                [ -n "$_cg" ] && echo "            cgroup : $_cg"
                ;;
            partial)
                echo "● 劫持  : ⚠️  仅有部分钩子挂上（应为 3 个），流量会漏："
                ebpf_mount_status | sed 's/^/           /'
                echo "           → 执行「关闭」再「开启」重建；若反复出现请查 client.log"
                ;;
            missing)
                echo "● 劫持  : ✗ 内核里找不到本模块的钩子！"
                echo "           进程虽在跑，但流量不会进隧道（= 完全没代理）。"
                echo "           → 先看 Core/client.log 有无 attach 报错；"
                echo "             再确认 /sys/fs/cgroup 可写、内核有 CONFIG_CGROUP_BPF。"
                echo "           （注意：内核里同名的 connect4/connect6/sockops 可能是 netd 的，"
                echo "             属开机即有，与本品无关 —— 本品按 prog id 区分。）"
                ;;
            *)
                echo "● 劫持  : ? 无法查询（缺少 python3），跳过核验"
                ;;
        esac
        # 内核侧 UDP/53 计数器：判断「sendmsg 钩子到底有没有被调用过」。
        #
        # 这是 DNS 不工作的唯一分诊依据，而用户态平常根本看不出来：
        #   钩子挂了 ≠ 钩子被调用。attach 成功但程序不在调用路径上时，
        #   日志里只会「一个 DNS 包都没有」，看不出是没调用还是被放行弹回。
        # 客户端每 30 s 打一行 `ebpf udp4: calls=N hijacked=N ...`，这里取最新一行。
        if [ -f client.log ]; then
            _el=$(grep -a "ebpf udp4:" client.log 2>/dev/null | tail -n 1)
            if [ -n "$_el" ]; then
                _calls=$(printf '%s' "$_el" | sed -n 's/.*udp4: calls=\([0-9]*\).*/\1/p')
                _hij=$(printf '%s' "$_el" | sed -n 's/.*udp4:.*hijacked=\([0-9]*\).*/\1/p')
                _conn4=$(printf '%s' "$_el" | sed -n 's/.*udp4:.*conn=\([0-9]*\).*/\1/p')
                _conn6=$(printf '%s' "$_el" | sed -n 's/.*udp6:.*conn=\([0-9]*\).*/\1/p')
                _tot_dns=$(( ${_hij:-0} + ${_conn4:-0} + ${_conn6:-0} ))
                if [ -n "$_calls" ]; then
                    if [ "$_tot_dns" -gt 0 ]; then
                        echo "● UDP53 : ✓ 已劫持 $_tot_dns 次 (sendmsg=${_hij:-0}, connect4=${_conn4:-0}, connect6=${_conn6:-0})"
                    elif [ "$_calls" = "0" ]; then
                        echo "● UDP53 : ⚠ 暂无 DNS 劫持记录 (sendmsg calls=0, connect=0)"
                    else
                        echo "● UDP53 : ⚠ sendmsg 调用 $_calls 次但 0 次劫持（看 not53/loopback/self_gid）"
                    fi
                    echo "           明细: $(printf '%s' "$_el" | sed -n 's/.*ebpf //p')"
                fi
            fi
        fi

        # 同一 cgroup 上的其它 eBPF 挂载会与本模块并存（链式生效，行为可能互相影响）。
        # 判据必须是「id 不在我们的状态文件里」，而不是「名字不含 cns」——
        # 我们自己的程序名本来就是 cgroup_connect4 这类，不含 cns。
        if [ "$_hijack" != "unknown" ]; then
            _mine=""
            for _k in connect4 connect6 sock_ops udp4_send udp6_send; do
                _id=$(ebpf_state_get "$_k")
                [ -n "$_id" ] && [ "$_id" != "?" ] && _mine="$_mine $_id"
            done
            _others=""
            for _line in $(ebpf_mount_status | grep "^  "); do
                case "$_line" in
                    *id=*)
                        _lid="${_line##*id=}"
                        case " $_mine " in
                            *" $_lid "*) : ;;      # 是我们自己的，跳过
                            *) _others="$_others $_line" ;;
                        esac
                        ;;
                esac
            done
            if [ -n "$_others" ]; then
                echo "● 共存  : 检测到其它 eBPF 挂载（链式生效，可能影响行为）"
                for _o in $_others; do
                    echo "           $_o"
                done
            fi
        fi
    else
        echo "● 状态  : × 未运行"
        # 未运行时残留挂载是更危险的状态：进程没了但内核还在劫持 → 全站断网。
        _resid=$(ebpf_hijack_ready)
        case "$_resid" in
            ready|partial)
                echo "● 残留  : ⚠️  进程已退出，但内核仍有 cns 钩子挂在 cgroup 上！"
                echo "           这会导致「没开代理却上不了网」。执行一次「关闭」清理。"
                ebpf_mount_status | sed 's/^/           /'
                ;;
        esac
    fi
    echo "═════════════════════════════════════"
}

# probe <url> [超时秒] -> HTTP 码 / 000 / skip
probe() {
    [ -z "$CURL_BIN" ] && { echo skip; return 0; }
    code=$("$CURL_BIN" -k -s -m "${2:-8}" -o /dev/null -w "%{http_code}" "$1" 2>/dev/null)
    echo "${code:-000}"
}

# 取第二个候选：第一个失败(000/skip)时才试
probe2() {
    a=$(probe "$1" "${3:-8}")
    case "$a" in
        000|skip) probe "$2" "${3:-8}" ;;
        *) echo "$a" ;;
    esac
}

run_tests() {
    echo "🔍 全栈连通性检测..."
    echo "-------------------------------------"

    CURL_BIN=""
    if command -v curl >/dev/null 2>&1; then
        CURL_BIN="curl"
    elif [ -x "/data/data/com.termux/files/usr/bin/curl" ]; then
        CURL_BIN="/data/data/com.termux/files/usr/bin/curl"
    fi

    # 1. DNS
    printf "● [1/4] DNS 解析 .......... "
    RESOLVED=""
    if [ -n "$CURL_BIN" ]; then
        RESOLVED=$("$CURL_BIN" -s -m 6 -o /dev/null -w "%{remote_ip}" http://www.baidu.com 2>/dev/null)
    fi
    if [ -z "$RESOLVED" ] && command -v ping >/dev/null 2>&1; then
        RESOLVED=$(ping -c 1 -W 2 www.baidu.com 2>/dev/null | grep -E -o '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1)
    fi
    if [ -n "$RESOLVED" ]; then echo "✓ $RESOLVED"; else echo "× 解析失败"; fi

    # 2. HTTP
    # 2. HTTP（明文 TCP 走隧道）
    printf "● [2/4] HTTP (TCP 80) ..... "
    C=$(probe2 "http://connect.rom.miui.com/generate_204" "http://www.google.com/generate_204" 5)
    case "$C" in 204|200|302|304) echo "✓ $C";; skip) echo "skip (无 curl)";; *) echo "× ($C)";; esac

    # 3. HTTPS（TLS 隧道）
    printf "● [3/4] HTTPS (TLS 443) ... "
    C=$(probe2 "https://www.baidu.com" "https://www.google.com" 8)
    case "$C" in 200|301|302|403) echo "✓ $C";; skip) echo "skip (无 curl)";; *) echo "× ($C)";; esac

    # 4. 服务端可达性：直连 CNS 端口（免 VPS 模式跳过）
    printf "● [4/4] 服务端可达 ........ "
    if [ "$modeName" = "CX" ] || [ "$modeName" = "BD" ]; then
        echo "✓ (免 VPS 模式，直连运营商中继)"
    elif [ -z "$CURL_BIN" ]; then
        echo "skip (无 curl)"
    elif [ -z "$SERVER_HOST" ] || [ -z "$SERVER_PORT" ]; then
        echo "× 未解析到服务端地址"
    else
        # 任意 HTTP 响应（含 4xx/5xx）都代表端口可达；000 才是连不上（IPv6 地址须加方括号）
        _target_host="$SERVER_HOST"
        case "$_target_host" in
            *:*) _target_host="[$_target_host]" ;;
        esac
        C=$(probe "http://$_target_host:$SERVER_PORT/" 5)
        case "$C" in
            000|skip) echo "× $SERVER_HOST:$SERVER_PORT 不可达（检查防火墙与 cns_server 配置）" ;;
            *) echo "✓ $SERVER_HOST:$SERVER_PORT 可达" ;;
        esac
    fi

    echo "-------------------------------------"
    [ -f client.log ] && {
        LASTERR=$(grep -icE "error|refused|timed out" client.log 2>/dev/null)
        [ "${LASTERR:-0}" != "0" ] && echo "⚠️  client.log 中有 ${LASTERR} 条异常记录，建议查看"
    }
    echo "🎉 检测完毕。"
}

# status / test 用：解析模式
# 劫持方式已固定为 eBPF，这里不再需要从 config.ini 读值；保留函数只为让
# status/test 两个入口的调用形式保持一致（未来若加回别的实现，改这里即可）。
resolve_mode_soft() {
    tproxy_mode="ebpf"
    return 0
}

# ---------- ebpf 子命令：内核挂载与白名单详情 ----------
# 专治两类玄学故障：
#   a) 进程活着但 attach 失败 → 全站断网、无日志
#   b) 强杀后内核残留钩子 → 「关了代理还是上不了网」
# 输出全部来自内核查询，不读本地文件，因此不受「pid 文件过期」误导。
ebpf_report() {
    _c4id=$(ebpf_state_get connect4)
    _c6id=$(ebpf_state_get connect6)
    _soid=$(ebpf_state_get sock_ops)
    _u4s=$(ebpf_state_get udp4_send)
    _u6s=$(ebpf_state_get udp6_send)
    echo "──── 内核 eBPF 挂载 ────"
    _raw=$(ebpf_mount_status)
    case "$_raw" in
        unknown)
            echo "  无法查询（缺少 python3）"
            echo "  → Termux 里 pkg install python 后重试；或用 root shell 执行："
            echo "    ls /sys/fs/bpf  # 仅 bpf fs 挂载时可见"
            ;;
        *)
            echo "$_raw"
            echo ""
            _ready=$(ebpf_hijack_ready)
            # 判定依据是 prog id（客户端落盘在 /data/local/tmp/cns-ebpf.state），
            # 不是程序名 —— 我们的程序名与本机 netd 完全同名，按名字永远分不清。
            case "$_ready" in
                ready)
                    echo "  判定: ✓ 本模块的钩子全部挂载（TCP 劫持 + UDP/53 sendmsg）"
                    echo "        TCP: connect4=${_c4id:-?} connect6=${_c6id:-?} sock_ops=${_soid:-?}"
                    echo "        UDP/53: send4=${_u4s:-?} send6=${_u6s:-?}"
                    ;;
                partial)
                    echo "  判定: ⚠️  本模块只有部分钩子挂上，部分流量不会被代理"
                    echo "        期望 TCP: connect4=${_c4id:-?} connect6=${_c6id:-?} sock_ops=${_soid:-?}"
                    echo "        期望 UDP: send4=${_u4s:-?} send6=${_u6s:-?}"
                    ;;
                missing)
                    echo "  判定: ✗ 内核里找不到本模块的钩子"
                    echo "        上面列出的同类程序若是 netd 的，属正常（开机即有）。"
                    echo "        本模块的钩子只有在 cns-client 运行且 attach 成功时才会出现。"
                    ;;
                *)
                    echo "  判定: ? 无法核对（缺少状态文件或 prog id）"
                    echo "        状态文件: /data/local/tmp/cns-ebpf.state"
                    echo "        → 需要 cns-client 以本次版本启动过才会生成"
                    ;;
            esac
            ;;
    esac

    echo ""
    echo "──── 服务端直连白名单（权威方：client.log）────"
    if [ -n "$SERVER_IPS" ]; then
        echo "  本机解析结果: $SERVER_IPS"
    else
        echo "  本机解析结果: （未解析，可能 cns_server 缺失）"
    fi
    PID=$(cat client.pid 2>/dev/null)
    if [ -n "$PID" ] && [ -d "/proc/$PID" ]; then
        _allow=$(grep -a "eBPF direct-allow" client.log 2>/dev/null | sed 's/.*eBPF direct-allow: //' | head -10)
        if [ -n "$_allow" ]; then
            echo "  客户端实际写入的白名单:"
            echo "$_allow" | sed 's/^/    /'
            echo "  （以这一份为准。若某条隧道连接反复超时且 CPU 飙高，就是它不在上面）"
        else
            echo "  客户端白名单: 未在日志中找到（启动时日志级别可能是 warn）"
            echo "  → 想看白名单，启动前设 RUST_LOG=info 再开启一次"
        fi
    else
        echo "  客户端白名单: 进程未运行，无法核对（下次启动会打 info 日志）"
    fi
}

case "$1" in
    start)  start_rules ;;
    stop)   stop_rules ;;
    status) derive_ports 2>/dev/null; resolve_server 2>/dev/null; resolve_mode_soft; status_check ;;
    ebpf)   derive_ports 2>/dev/null; resolve_server 2>/dev/null; resolve_mode_soft; ebpf_report ;;
    test)   derive_ports 2>/dev/null; resolve_server 2>/dev/null; resolve_mode_soft; run_tests ;;
    restart) stop_rules >/dev/null 2>&1; start_rules ;;
    *)
        echo "用法: $0 {start|stop|restart|status|ebpf|test}"
        echo "  start    开启代理（含一致性自检 + 连通性检测）"
        echo "  stop     关闭代理并清理内核残留"
        echo "  status   进程状态 + 内核劫持状态"
        echo "  ebpf     内核 eBPF 挂载与白名单详情"
        echo "  test     仅跑连通性检测"
        exit 1
        ;;
esac
