#!/system/bin/sh
# cns-rs 一键检测脚本
#
# 输出顺序是有意排的：
#   1. status  —— 进程 + **内核 eBPF 挂载**双判据（只看进程会把「进程活着但没劫持」
#      误报成正常，那是最难查的一类故障）
#   2. ebpf    —— 服务端白名单与实际挂载详情（排查成环时第一眼要看的东西）
#   3. test    —— 真实连通性（DNS / HTTP / HTTPS / 服务端可达）
#
# 支持 `-q` / `--quick`：只跑 status + ebpf，跳过联网探测（省流量、秒回）。
DIR="${0%/*}"
cd "$DIR" || exit 1
DIR=$(pwd)

QUICK=0
case "$1" in
    -q|--quick) QUICK=1 ;;
esac

run_all() {
    "$DIR/Core/cns_rules.sh" status
    echo ""
    "$DIR/Core/cns_rules.sh" ebpf

    # 关掉之后如果内核里还挂着钩子，流量会被导到没人监听的端口 = 「关了反而没网」。
    # 进程没在跑时才查，否则必然查到「正在用的那些」，没意义。
    _pid=$(cat "$DIR/Core/client.pid" 2>/dev/null)
    if [ -z "$_pid" ] || [ ! -d "/proc/$_pid" ]; then
        echo ""
        echo "──── 关闭后残留核对 ────"
        _res=$("$DIR/Core/cns_rules.sh" residue 2>/dev/null | head -1)
        case "$_res" in
            clean)   echo "● 残留  : ✓ 内核里没有本模块的钩子（cgroup 与 TC 均干净）" ;;
            residue:*) echo "● 残留  : ⚠️ 仍有 ${_res#residue:} 个钩子未回收（cgroup 或 TC），重启设备可确保回收" ;;
            *)       echo "● 残留  : ? 无法核对（缺 python3 或状态文件）" ;;
        esac
    fi

    if [ "$QUICK" = "0" ]; then
        echo ""
        "$DIR/Core/cns_rules.sh" test
    fi
}

if [ "$(id -u)" = "0" ]; then
    run_all
else
    # 经 su 时环境与引号都要完整带过去，否则 -q 会在提权后丢掉
    su -c "\"$DIR/Core/cns_rules.sh\" status; echo ''; \"$DIR/Core/cns_rules.sh\" ebpf"
    if [ "$QUICK" = "0" ]; then
        echo ""
        su -c "\"$DIR/Core/cns_rules.sh\" test"
    fi
fi
