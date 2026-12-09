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

    # 核验：三个钩子是否都挂上了
    _ready=$("$DIR/Core/cns_rules.sh" ebpf 2>/dev/null | grep "判定:" | head -1)
    echo ""
    echo "──────── 启动后核验 ────────"
    echo "${_ready:-  判定: ? 无法查询}"
    case "$_ready" in
        *"✓"*) return 0 ;;
        *)
            echo "  ⚠️  劫持未完全生效，请执行「检测」查看详情，或看 Core/client.log"
            return 1
            ;;
    esac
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
