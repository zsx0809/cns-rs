#!/system/bin/sh
# cns-rs 一键关闭脚本
#
# 关键语义：**关掉 ≠ 进程退出**。
#
# 两类内核挂载的回收机制不同，都要管：
#
#   · cgroup 程序（connect4/connect6/sock_ops）：用 bpf_link 挂载，进程退出时
#     内核自动解绑。但 attach 后 fd 若被异常继承，回收可能延后。
#   · **TC 过滤器**（cns_tc_egress）：挂在 qdisc 上，**进程死了也依然生效**。
#     这是更危险的一类 —— 它会继续把 UDP 改写到没人监听的中继端口，
#     全机 UDP（含 DNS）静默丢弃，而且完全没有日志。
#
# 所以关闭后必须回头问内核一次，确认两类都没有残留。
#
# ⚠️ 复核判据不能按程序名 grep "cns"：
#   内核里的 prog_name 是 section 名推导出来的 `cgroup_connect4` / `cgroup_connect6` /
#   `sockops`，**不含 cns 前缀**（旧版判据写的就是 `grep "connect4:.*cns"`，
#   恒不匹配 → 永远报「无残留」，等于没检查）。正确做法是按客户端落盘的 prog id 比对，
#   这一步由 `cns_rules.sh residue` 完成。
DIR="${0%/*}"
cd "$DIR" || exit 1

do_stop() {
    "$DIR/Core/cns_rules.sh" stop
    _rc=$?

    # 复核：内核里是否还有本模块的钩子（按 prog id，不看进程名也不看 pid）
    _res=$("$DIR/Core/cns_rules.sh" residue 2>/dev/null | head -1)
    case "$_res" in
        clean)
            return $_rc
            ;;
        unknown)
            # 没有 python3 或没有 state 文件，无法核对 —— 如实说明，不假装成功
            echo ""
            echo "ℹ️  未能核对内核残留（缺 python3 或状态文件）："
            echo "    若关掉后仍上不了网，重启设备可确保钩子被回收。"
            return $_rc
            ;;
        residue:*)
            _n="${_res#residue:}"
            echo ""
            echo "⚠️  仍有 ${_n} 个本模块的 eBPF 钩子未回收（cgroup 程序或 TC 过滤器）。"
            echo "    这会导致「已关闭却上不了网」—— TC 残留尤其严重，UDP 会被静默丢弃。"
            echo "    尝试再次执行本脚本；若仍残留，重启设备是唯一可靠解法。"
            echo "    手动摘 TC：tc filter del dev <网卡> egress"
            echo "    排查：$DIR/Core/cns_rules.sh ebpf"
            return 1
            ;;
        *)
            return $_rc
            ;;
    esac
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
