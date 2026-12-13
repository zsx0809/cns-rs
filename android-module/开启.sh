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

    case "$_tcp" in
        *"✓"*) return 0 ;;
        *)
            echo "  ⚠️  TCP 劫持未生效，请执行「检测」查看详情，或看 Core/client.log"
            return 1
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
