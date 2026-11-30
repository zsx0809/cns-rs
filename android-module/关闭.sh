#!/system/bin/sh
# cns-rs 一键关闭脚本
#
# 关键语义：**关掉 ≠ 进程退出**。
# eBPF 钩子挂在 cgroup 上，进程被 kill -9 时钩子不一定随之解除（取决于内核回收时机），
# 残留钩子会把流量导到一个没人监听的端口 —— 用户看到的是「关了代理反而上不了网」。
# 所以关闭后必须回头问内核一次，确认没有 cns 钩子残留。
DIR="${0%/*}"
cd "$DIR" || exit 1

do_stop() {
    "$DIR/Core/cns_rules.sh" stop
    _rc=$?

    # 复核：清理是否真的生效
    _left=$("$DIR/Core/cns_rules.sh" ebpf 2>/dev/null | grep -c "connect4:.*cns\|connect6:.*cns\|sock_ops:.*cns")
    if [ "${_left:-0}" != "0" ]; then
        echo ""
        echo "⚠️  仍有 ${_left} 个 cns eBPF 钩子挂在 cgroup 上。"
        echo "    这会导致「已关闭却上不了网」。尝试再次执行本脚本；"
        echo "    若仍残留，重启设备是唯一可靠解法（钩子在进程 fd 全部关闭后由内核回收）。"
        return 1
    fi
    return $_rc
}

# 非 root 时经 su 重入，用 __root 标记避免无限递归
if [ "$(id -u)" = "0" ]; then
    do_stop
elif [ "$1" = "__root" ]; then
    echo "✗ 已以 root 调用但仍无权限，请检查 su 配置" >&2
    exit 1
else
    su -c "\"$DIR/关闭.sh\" __root"
fi
