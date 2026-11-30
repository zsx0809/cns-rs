#!/system/bin/sh
# cns-rs 一键检测脚本
#
# 三块输出，顺序是有意排的：
#   1. status —— 进程 + **内核 eBPF 挂载**双判据（只看进程会把「进程活着但没劫持」
#      误报成正常，那是最难查的一类故障）
#   2. ebpf   —— 服务端白名单与实际挂载详情（排查成环时第一眼要看的东西）
#   3. test   —— 真实连通性（DNS / HTTP / HTTPS / 服务端可达）
#
# 支持 `-q` / `--quick`：只跑 status + ebpf，跳过联网探测（省流量、秒回）。
DIR="${0%/*}"
cd "$DIR" || exit 1

QUICK=0
case "$1" in
    -q|--quick) QUICK=1 ;;
esac

run_all() {
    "$DIR/Core/cns_rules.sh" status
    echo ""
    "$DIR/Core/cns_rules.sh" ebpf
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
