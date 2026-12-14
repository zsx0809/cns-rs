#!/system/bin/sh
# cns-rs 一键开启脚本 (启动透明代理并执行全协议连通性健康检测)
#
# 启动成功与否不看退出码，看内核：cns_rules.sh 的 start 会在「绑定失败 / eBPF
# attach 失败」时主动失败，但**钩子挂载是否真的生效**只有查内核才知道。
# 因此启动后追加一次核验，把「假装启动成功」的路径堵死。
DIR="${0%/*}"
cd "$DIR" || exit 1

do_start() {
    "$DIR/Core/cns_rules.sh" start
    _rc=$?

    if [ "$_rc" != "0" ]; then
        return $_rc
    fi

    # 核验：TCP 三个钩子 + UDP 的 TC 是否都挂上了
    #
    # 【TCP 与 UDP 分开判定】
    #
    # TCP 是硬要求：connect4/connect6/sock_ops 缺一个就有流量漏出去。
    # UDP 是可选能力（配置里 enable_udp_tunnel 决定），没接管只是 UDP 直连，
    # 不能因此把整体判成失败 —— 否则用户会以为整个代理坏了。
    _rep=$("$DIR/Core/cns_rules.sh" ebpf 2>/dev/null)
    _tcp=$(_ready_tcp "$_rep")
    _udp_line=$(echo "$_rep" | grep "UDP:" | head -1)

    echo ""
    echo "──────── 启动后核验 ────────"
    echo "  TCP 判定: ${_tcp:-? 无法查询}"
    [ -n "$_udp_line" ] && echo "$_udp_line"

    # UDP 中继的实际流量自检。
    #
    # 【为什么要等一会儿】stats 每 30 秒打一行，刚启动时是空表。等一轮
    # 周期才能看出「有没有包真的进来了」。这比读钩子状态更有价值 ——
    # 钩子挂上但 key/端口对不上时，to_tunnel 会一直是 0。
    _wait_udp_stats

    case "$_tcp" in
        *"✓"*) return 0 ;;
        *)
            echo "  ⚠️  TCP 劫持未生效，请执行「检测」查看详情，或看 Core/client.log"
            return 1
            ;;
    esac
}

# 等一轮 stats 周期，把 UDP 中继的收件数打出来。
#
# 判读方法（直接指向卡在哪一段）：
#   to_tunnel>0                    → cgroup 钩子在改写，relay 收到了
#   to_tunnel=0 且 unknown_token=0 → 钩子没改写任何包（或 relay 没起）
#   unknown_token>0                → 包到了但查不到 token（key/端口对不上）
#   reply_sock_failed>0            → IP_TRANSPARENT 没生效，回包发不出去
_wait_udp_stats() {
    _log="$DIR/Core/client.log"
    [ -f "$_log" ] || return 0

    echo ""
    echo "  UDP 中继自检（最多等 35 秒收一轮统计…）"
    _i=0
    while [ "$_i" -lt 35 ]; do
        grep -q "stats udp_bridge" "$_log" 2>/dev/null && break
        sleep 5
        _i=$((_i + 5))
        printf "."
    done
    echo ""

    _line=$(grep "stats udp_bridge" "$_log" 2>/dev/null | tail -1)
    if [ -z "$_line" ]; then
        echo "    ? 还没有统计行（刚启动不到一个周期，稍后看 Core/client.log）"
        return 0
    fi
    # 日志行带 ANSI 转义与时间戳，用 sed 剥掉前缀，只留可读正文。
    #
    # 【不能用 `\x1b`】模块脚本跑在 `su` 下，用的是 Android 自带的
    # toybox sed（0.8.12），它不认 `\x` 十六进制转义，会直接报
    #   sed: bad regex '\x1b\[[0-9;]*m': trailing backslash (\)
    # 所以先用 printf 生成一个真实的 ESC 字节，再拼进正则。
    _esc=$(printf '\033')
    echo "    $(printf '%s' "$_line" | sed -e "s/${_esc}\[[0-9;]*m//g" -e 's/^.*stats udp_bridge/stats udp_bridge/')"

    case "$_line" in
        *"to_tunnel=0 to_app=0"*)
            echo "    ⚠️  一个 UDP 包都没进来 —— 确认有 app 在发 UDP（DNS/QUIC）"
            ;;
        *reply_sock_failed=0*)
            case "$_line" in
                *"to_app=0"*)
                    echo "    ⚠️  上行通了但回包全无 —— 查隧道侧或 reply socket"
                    ;;
                *)
                    echo "    ✓ 上行下行都有流量"
                    ;;
            esac
            ;;
        *)
            echo "    ⚠️  有回包 socket 创建失败 —— IP_TRANSPARENT 可能没生效"
            ;;
    esac
}

# 从 ebpf_report 输出里摘出 TCP 那一行判定。
#
# 不能用 `grep "判定:"` 简单匹配 —— ebpf_report 现在还会输出 UDP 行，
# 直接取第一条虽然目前顺序正确，但一旦输出顺序调整就会静默取错。
_ready_tcp() {
    echo "$1" | grep "TCP 判定:" | head -1 || echo "$1" | grep "判定:" | head -1
}

# 非 root 时经 su 重入，用 __root 标记避免无限递归
if [ "$(id -u)" = "0" ]; then
    do_start
elif [ "$1" = "__root" ]; then
    echo "✗ 已以 root 调用但仍无权限，请检查 su 配置" >&2
    exit 1
else
    su -c "\"$DIR/开启.sh\" __root"
fi
