#!/usr/bin/env bash
# 从 cns_sockops.c 编译出 cns_sockops.o（eBPF 字节码）。
#
# 为什么必须单独一步：`crates/cns-client/src/ebpf/mod.rs` 里是
#     pub static CNS_BPF_ELF: &[u8] = include_bytes!("../../bpf/cns_sockops.o");
# —— 字节码在 Rust 编译期就被嵌进二进制。所以 `.o` 必须在 `cargo build -p cns-client`
# 之前生成好，否则 cargo 直接报 "couldn't read .../cns_sockops.o"。
#
# 这个脚本的存在就是为了消灭「改了 .c 却忘了重编 .o」这个坑：
# `.o` 不再提交进仓库（见 .gitignore），唯一真源是 `.c`，CI 每次都重编。
#
# 用法：bash scripts/build_bpf.sh
# 依赖：clang（任意支持 -target bpf 的版本，Ubuntu 官方包即可）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/crates/cns-client/bpf/cns_sockops.c"
OUT="$ROOT/crates/cns-client/bpf/cns_sockops.o"

if [ ! -f "$SRC" ]; then
    echo "error: 找不到源文件 $SRC" >&2
    exit 1
fi

if ! command -v clang >/dev/null 2>&1; then
    echo "error: 需要 clang。Ubuntu: apt-get install -y clang llvm" >&2
    exit 1
fi

# `-I/usr/include/<multiarch>` 是为了让 `linux/types.h` 里的 `#include <asm/types.h>`
# 能被找到 —— clang 的 bpf target 默认 search path 不含 Debian/Ubuntu/Termux 的 multiarch
# 目录，不加这一句会报 "asm/types.h file not found"。
MULTIARCH_INC=""
for d in \
    "${PREFIX:-}/include/$(uname -m)-linux-android" \
    "/data/data/com.termux/files/usr/include/$(uname -m)-linux-android" \
    "/usr/include/$(uname -m)-linux-gnu" \
    "/usr/include/$(uname -m)-linux-musl"; do
    if [ -n "$d" ] && [ -d "$d" ]; then
        MULTIARCH_INC="-I$d"
        break
    fi
done

# -O2        必须开：不开优化 BPF verifier 会因为指令数爆掉而拒绝加载
# -g         保留调试信息，verifier 日志能带行号，排查加载失败时极其有用
# -target bpf 产出 BPF ELF（Machine: Linux BPF）
# -Wall -Werror 让语法笔误在 CI 里立刻红，而不是等设备上 attach 失败
set -x
# shellcheck disable=SC2086
clang \
    -O2 -g \
    -target bpf \
    -Wall -Werror \
    $MULTIARCH_INC \
    -c "$SRC" \
    -o "$OUT"
set +x

echo "---"
ls -l "$OUT"
# 顺手校验产物确实是 BPF 目标文件，防止 clang 静默 fallback 到宿主架构。
# 匹配串必须同时接受 "Linux BPF"（老版 libmagic）和 "eBPF"（新版 libmagic）——
# Ubuntu 24.04 上的 file 报的是 `ELF 64-bit LSB relocatable, eBPF, version 1`，
# 只 grep "Linux BPF" 会在 CI 里无端报错。
if command -v file >/dev/null 2>&1; then
    file "$OUT" | tee /dev/stderr | grep -Eq "eBPF|Linux BPF" || {
        echo "error: $OUT 不是 BPF 目标文件，检查 clang 是否支持 -target bpf" >&2
        exit 1
    }
fi
