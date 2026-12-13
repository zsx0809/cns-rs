//! 构建期内核程序（`crates/cns-ebpf-kern`）并把产物嵌进本 crate。
//!
//! # 为什么在构建期调 `cargo` 命令，而不是引入 `aya-build`
//!
//! `aya-build` 只做两件事：定位 `.bpf.o` 路径、告诉 cargo「这个文件变了就重编」。
//! 真正把 Rust 源码编到 `bpfel-unknown-none` 的那条命令还是得自己拼 —— 它需要
//! `RUSTC_BOOTSTRAP=1`（`-Z build-std=core`）与 `bpf-linker`（runner）。
//!
//! # 失败策略：直接 panic
//!
//! 内核程序编不出来时**必须**让构建失败。曾经试过「编不出来就跳过，运行时降级」，
//! 后果是：CI 绿灯、二进制正常产出，直到用户在手机上打开才发现「对象解析失败」。
//! 构建期失败一次，比线上失败一百次便宜。
//!
//! # 预置对象优先
//!
//! `cargo zigbuild` 走 Docker 容器，容器内没有 bpf-linker，也没有 rust-src 的
//! bpf 目标 —— 在里面调 cargo 编内核程序会卡死二十多分钟无输出（实测）。
//! 所以 CI 先用宿主编出 `.o` 放到 `crates/cns-ebpf/prebuilt/cns_ebpf_kern.o`，
//! 本脚本检测到就直接用，跳过编译。

use std::path::{Path, PathBuf};
use std::process::Command;

/// 本 crate 与内核 crate 的相对位置（都在 `crates/` 下，是兄弟目录）。
const KERN_DIR: &str = "cns-ebpf-kern";
/// 内核程序 crate 的产物名（bin crate，所以就是包名）。
const KERN_BIN: &str = "cns-ebpf-kern";
/// 放进 `OUT_DIR` 的文件名。`src/lib.rs` 的 `include_bytes!` 必须与之一致。
const OUT_NAME: &str = "cns_ebpf_kern.o";

/// 产物里必须出现的 section。
///
/// 【注意 aya 的段名与 C 版本不同】
/// - map 段是 `maps`（**没有点**）。C 版本用 BTF 风格 `.maps`，而 aya-obj
///   解析 `.maps` 时会要求对象带 BTF，clang 产出的 BTF 它又读不懂。
/// - `sockops` 段名就是 `sockops`，不是 `cgroup/sockops`。
///
/// 【TC 段已移除】UDP 改走 cgroup，不再有 `classifier` 段 —— 见内核程序
/// `UDP —— cgroup 双向` 那一节。
const REQUIRED_SECTIONS: [&str; 11] = [
    "cgroup/connect4",
    "cgroup/connect6",
    "sockops",
    "cgroup/udp4_sendmsg",
    "cgroup/udp6_sendmsg",
    "cgroup/udp4_recvmsg",
    "cgroup/udp6_recvmsg",
    "cgroup/getpeername4",
    "cgroup/getpeername6",
    "maps",
    "license",
];

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let kern = manifest.parent().expect("crates/ 目录").join(KERN_DIR);
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let dst = out_dir.join(OUT_NAME);

    // 内核源码变了要重编
    println!("cargo:rerun-if-changed={}", kern.join("src").display());
    println!("cargo:rerun-if-changed={}", kern.join("Cargo.toml").display());
    println!(
        "cargo:rerun-if-changed={}",
        manifest
            .parent()
            .expect("crates/")
            .join("cns-ebpf-common/src")
            .display()
    );

    // ------------------------------------------------------------------
    // 【预置对象优先】
    // ------------------------------------------------------------------
    let prebuilt = manifest.join("prebuilt").join(OUT_NAME);
    println!("cargo:rerun-if-changed={}", prebuilt.display());
    if prebuilt.is_file() {
        std::fs::copy(&prebuilt, &dst).expect("复制预置 BPF 对象失败");
        verify_sections(&dst);
        println!(
            "cargo:warning=使用预置 BPF 对象（未重新编译）：{}",
            prebuilt.display()
        );
        return;
    }

    // ------------------------------------------------------------------
    // 现场编译
    // ------------------------------------------------------------------
    build_kernel(&kern, &dst);
    verify_sections(&dst);
}

/// 调 cargo 把内核 crate 编到 `bpfel-unknown-none`。
fn build_kernel(kern: &Path, dst: &Path) {
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(kern).args([
        "build",
        "--release",
        "--target",
        "bpfel-unknown-none",
        // 【必须显式带 -Z build-std=core】
        //
        // `bpfel-unknown-none` 是裸目标，rustup 不提供预编译的 core，必须从
        // 源码编。`RUSTC_BOOTSTRAP=1` 只解锁 `-Z` 选项，**不会**自动启用
        // build-std —— 少了这一项就报 `can't find crate for 'core'`，
        // 而错误信息只会说「the target may not be installed」，完全指不到
        // 真正原因。
        "-Z",
        "build-std=core",
    ]);

    // `-Z build-std=core` 需要 nightly 通道；用 RUSTC_BOOTSTRAP 在 stable 上解锁。
    cmd.env("RUSTC_BOOTSTRAP", "1");
    cmd.env("CARGO_TARGET_BPFEL_UNKNOWN_NONE_RUNNER", "bpf-linker");

    // 【必须去掉宿主环境里的 RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS】
    //
    // 外层 cargo（编本 crate 的那次）会把 `--cfg feature=...`、`-C target-feature`
    // 之类塞进环境变量，内核 crate 继承后会编出「带宿主 target 特性」的对象，
    // aya 解析时报 `unknown target`。
    cmd.env_remove("RUSTFLAGS");
    cmd.env_remove("CARGO_ENCODED_RUSTFLAGS");

    let output = cmd.output().unwrap_or_else(|e| {
        panic!(
            "无法启动 cargo 编内核程序（{}）：{e}\n\
             请确认已安装 bpf-linker，并在仓库根放置 .cargo/config.toml",
            kern.display()
        )
    });

    if !output.status.success() {
        panic!(
            "编内核程序失败（{}）：\n--- stdout ---\n{}\n--- stderr ---\n{}",
            kern.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    // 产物在 kern/target/bpfel-unknown-none/release/<KERN_BIN>
    let built = kern
        .join("target")
        .join("bpfel-unknown-none")
        .join("release")
        .join(KERN_BIN);

    if !built.is_file() {
        panic!("内核程序编译成功但找不到产物：{}", built.display());
    }

    std::fs::copy(&built, dst).expect("复制 BPF 对象失败");
}

/// 校验产物确实是可加载的 BPF 对象，且必需 section 齐全。
///
/// 只查文件存在不够 —— 编错 target 时会产出一个宿主架构的 ELF，
/// 直到运行时 `Ebpf::load` 才报错。
fn verify_sections(obj: &Path) {
    let bytes = std::fs::read(obj).expect("读 BPF 对象失败");

    // ELF magic
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        panic!("{} 不是 ELF 文件", obj.display());
    }
    // e_machine == EM_BPF (247)，小端 2 字节 @ offset 18
    let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if machine != 247 {
        panic!(
            "{} 不是 BPF 目标文件（e_machine={machine}，期望 247）",
            obj.display()
        );
    }

    let text = String::from_utf8_lossy(&bytes);
    let mut missing = Vec::new();
    for sec in REQUIRED_SECTIONS {
        if !text.contains(sec) {
            missing.push(sec);
        }
    }
    if !missing.is_empty() {
        panic!(
            "{} 缺少必需的 section：{missing:?}\n\
             这说明内核程序没编全，或 aya 宏没有生成预期段名。",
            obj.display()
        );
    }
}
