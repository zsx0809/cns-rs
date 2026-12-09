#!/system/bin/sh
# cns-rs 一键关闭脚本
#
# 关键语义：**关掉 ≠ 进程退出**。
# eBPF 钩子挂在 cgroup 上，进程被 kill -9 时钩子不一定随之解除（取决于内核回收时机），
# 残留钩子会把流量导到一个没人监听的端口 —— 用户看到的是「关了代理反而上不了网」。
# 所以关闭后必须回头问内核一次，确认没有 cns 钩子残留。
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
            echo "⚠️  仍有 ${_n} 个本模块的 eBPF 钩子挂在 cgroup 上。"
            echo "    这会导致「已关闭却上不了网」。尝试再次执行本脚本；"
            echo "    若仍残留，重启设备是唯一可靠解法（钩子在进程 fd 全部关闭后由内核回收）。"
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
