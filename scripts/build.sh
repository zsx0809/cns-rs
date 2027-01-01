#!/usr/bin/env bash
# ============================================================================
# cns-rs 产物构建
#
#   cns-x86_64   x86_64-unknown-linux-musl   真静态  -> VPS 服务端专用（--features server）
#   cns-aarch64  aarch64-unknown-linux-musl  真静态  -> ARM 服务器 / 双角色通用
#   （两个产物只写在 dist/ 一份，与 README / install.sh / Releases 的指向一致）
#
# 同一个二进制既是客户端也是服务端，角色由**调用名**决定（见
# crates/cns/src/main.rs）。所以每个架构只编一个产物：部署时把它改名成
# `cns-server` 或 `cns-client` 即可，模块脚本、systemd unit、OpenRC 服务
# 里那些认进程名的地方全都不用改。
#
# 为什么统一用 musl 静态：拷过去就能跑，没有 glibc 版本墙，也没有 Android
# NDK 交叉编译链的依赖 —— musl 静态产物在 Android 上用 root 直接可跑。
#
# 用法:
#   bash scripts/build.sh                  # 构建全部两个产物到 dist/
#   bash scripts/build.sh --host           # 只构建当前架构（调试用）
#   bash scripts/build.sh --arch aarch64   # 只构建指定架构
#   bash scripts/build.sh --clean          # 构建后清理 target/ 释放空间
# ============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# 发布产物目录：二进制与校验清单只落在这里一份（README / install.sh / raw 下载路径
# 的 dist/ 前缀都指向它）。sha256sums.txt 就在 dist/ 内，与产物同名同目录便于离线校验。
DIST="$ROOT/dist"
mkdir -p "$DIST"

SERVER_ARCHES=()
CLEAN_AFTER=0
HOST_ONLY=0

while [ $# -gt 0 ]; do
    case "$1" in
        --host)         HOST_ONLY=1 ;;
        --arch)         shift; SERVER_ARCHES+=("$1") ;;
        --clean)        CLEAN_AFTER=1 ;;
        -h|--help)      sed -n '2,21p' "$0"; exit 0 ;;
        *)              echo "未知参数: $1"; exit 1 ;;
    esac
    shift
done

log()  { printf '\033[36m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m ✓\033[0m %s\n' "$*"; }
die()  { printf '\033[31m ✗\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- 工具链探测
# 允许用独立 sysroot（不污染系统 rustup），也允许直接用系统 cargo
if [ -x /opt/rust199/bin/cargo ]; then
    export PATH="/opt/rust199/bin:$PATH"
    log "使用独立工具链: $(rustc -V)"
elif command -v cargo >/dev/null 2>&1; then
    log "使用系统 cargo: $(rustc -V)"
else
    die "找不到 cargo"
fi

command -v zig >/dev/null 2>&1 || python3 -c 'import ziglang' 2>/dev/null \
    || die "需要 zig（apt install zig 或 pip install ziglang）用于 musl 静态交叉链接"

HOST_TRIPLE="$(rustc -Vv | sed -n 's/^host: //p')"
# 本机能否直接执行目标产物（用于 --version 自检）
case "$HOST_TRIPLE" in
    aarch64-*) HOST_TRIPLE_ARCH_RE="aarch64|arm64" ;;
    x86_64-*)  HOST_TRIPLE_ARCH_RE="x86-64|x86_64" ;;
    *)         HOST_TRIPLE_ARCH_RE="$HOST_TRIPLE" ;;
esac
CARGO="${CARGO:-cargo}"
NEED_TOOLCHAIN_PKG=0
for t in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    [ -d "$(rustc --print sysroot)/lib/rustlib/$t" ] || NEED_TOOLCHAIN_PKG=1
done

if [ "$NEED_TOOLCHAIN_PKG" = "1" ] && [ "${RUSTUP_TOOLCHAIN:-}" != "" ]; then
    log "缺少 musl std，尝试 rustup target add"
    rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl >/dev/null 2>&1 || true
fi
for t in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    [ -d "$(rustc --print sysroot)/lib/rustlib/$t" ] \
        || die "目标 $t 的 std 不存在。请先安装：
   方式 A（有 rustup）: rustup target add $t
   方式 B（无 rustup，本项目脚本做法）:
     从镜像下载 rust-std-<ver>-$t.tar.xz，解压后把
     <sysroot>/lib/rustlib/$t 合并进当前 sysroot，
     并保证 host 的 rustc 版本与 std 版本一致"
done

# 产物只落在 dist/ 一份。
# 曾经这里还镜像到根目录与 bin/，但 README 与 install.sh 的下载链接都以 dist/ 为准，
# 同一二进制存两份就会出现「装了过期那份」的故障面；v0.2.1 起彻底取消镜像，
# v0.3.1 起把唯一那份从仓库根移进 dist/（根目录只剩源码与脚本，一眼能看出哪个是产物）。
publish() {
    local src="$1" name="$2"
    install -m 755 "$src" "$DIST/$name"
}

# ---------------------------------------------------------------- 构建函数
# $1=rust target  $2=zig 目标三元组  $3=产物名  $4=package  $5=期望 file 特征
build_static() {
    local target="$1" zig="$2" out="$3" pkg="$4" want="$5" features="${6:-}"
    log "构建 $pkg -> $target"
    # musl 交叉链接必须显式指定 zig 包装器。Rust 对 *-musl 目标默认调用系统 `cc`，
    # 在 glibc 主机上直接失败（实测 `cc: error: unrecognized command-line option '-m64'`）。
    # 旧实现靠仓库外的 `.cargo/config.toml` 提供 LINKER —— 而 `.cargo/` 在 .gitignore 里，
    # 于是「干净 clone + bash scripts/build.sh」必然构建失败，且失败信息与真正原因无关。
    local linker_env
    linker_env="CARGO_TARGET_$(printf '%s' "$target" | tr 'a-z-' 'A-Z_')_LINKER"
    local feat_args=()
    if [ -n "$features" ]; then
        feat_args=(--no-default-features --features "$features")
    fi
    ZIG_MUSL_TARGET="$zig" CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}" \
        env "$linker_env=$ROOT/scripts/zig-musl-cc.py" \
        "$CARGO" build --release --target "$target" -p "$pkg" "${feat_args[@]}"

    local src="target/$target/release/$pkg"
    [ -f "$src" ] || die "编译完成但找不到 $src"
    local desc; desc="$(file -b "$src")"
    echo "    $desc"
    # 断言静态：README 宣称「纯静态免依赖」，必须可验证
    if ! echo "$desc" | grep -qi "$want"; then
        die "$src 不是期望的「$want」产物，装到别的发行版上会跑不起来"
    fi
    # 真跑一次 --version，静态产物在任何环境都该立刻可执行
    if echo "$desc" | grep -qiE "$HOST_TRIPLE_ARCH_RE"; then
        "$src" --version >/dev/null 2>&1 || die "$src --version 执行失败"
        ok "  $out --version 自检通过"
    fi
    publish "$src" "$out"
    ok "dist/$out ($(du -h "$DIST/$out" | cut -f1))"
}

# ---------------------------------------------------------------- 执行
if [ "$HOST_ONLY" = "1" ]; then
    build_static "$HOST_TRIPLE" "" "cns-host" cns "static\|dynamically linked" || true
    exit 0
fi

if [ ${#SERVER_ARCHES[@]} -eq 0 ]; then
    SERVER_ARCHES=(x86_64 aarch64)
fi
for a in "${SERVER_ARCHES[@]}"; do
    case "$a" in
        x86_64)  build_static x86_64-unknown-linux-musl  x86_64-linux-musl  cns-x86_64  cns "static" server ;;
        aarch64) build_static aarch64-unknown-linux-musl aarch64-linux-musl cns-aarch64 cns "static" ;;
        *) die "不支持的架构: $a（可选 x86_64 / aarch64）" ;;
    esac
done

# ---------------------------------------------------------------- 校验清单
# install.sh 会按 dist/sha256sums.txt 校验下载，缺失就等于没有防篡改能力。
# 清单内容用相对文件名（`<sum>  cns-aarch64`），与 install.sh 的 awk '$2 == n' 匹配；
# 所以在 dist/ 里就地生成（cd 进子 shell，避免把 dist/ 前缀写进清单）。
log "生成 SHA-256 清单"
MAN="$DIST/sha256sums.txt"
: > "$MAN"
for f in cns-x86_64 cns-aarch64; do
    [ -f "$DIST/$f" ] && (cd "$DIST" && sha256sum "$f") >> "$MAN"
done
# 每个产物旁边放同名 .sha256（install.sh 首选形态）
while read -r sum name; do
    [ -n "${name:-}" ] && printf '%s  %s\n' "$sum" "$name" > "$DIST/$name.sha256"
done < "$MAN"
ok "dist/sha256sums.txt ($(wc -l < "$MAN") 条)"
cat "$MAN"

echo
log "dist/ 产物:"
ls -l "$DIST/cns-x86_64" "$DIST/cns-aarch64" 2>/dev/null | awk '{printf "  %10s  %s\n", $5, $9}'
echo
log "版本一致性:"
V="$(sed -n 's/^version = "\([^"]*\)".*/\1/p' Cargo.toml | head -1)"
for f in cns-x86_64 cns-aarch64; do
    [ -f "$DIST/$f" ] || continue
    # 跨架构产物无法在本机执行，用 --version 的可执行性判断，否则只报文件大小
    if out=$("$DIST/$f" --version 2>/dev/null); then
        case "$out" in
            *"$V"*) echo "  ✓ dist/$f -> $out" ;;
            *) die "dist/$f 版本 '$out' 与 Cargo.toml 的 $V 不一致" ;;
        esac
    else
        echo "  · dist/$f 本机不可执行（跨架构），跳过运行时版本校验"
    fi
done

if [ "$CLEAN_AFTER" = "1" ]; then
    log "清理构建残留"
    rm -rf target
    ok "已删除 target/（dist/ 里的发布产物保留）"
fi
