//! cns-rs 统一入口：同一个二进制既是客户端也是服务端。
//!
//! # 角色由**调用名**（`argv[0]` 的文件名）决定
//!
//! | 调用名 | 角色 |
//! |---|---|
//! | `cns-client`（或含 `client`） | 客户端：透明代理 + SOCKS5 + eBPF |
//! | `cns-server`（或含 `server`） | 服务端：隧道中继 |
//! | 其它（如 `cns`） | 看第一个参数：`run`/`client` = 客户端，`serve`/`server` = 服务端 |
//!
//! # 单角色构建（减小部署包体积）
//!
//! 默认 `default = ["client", "server"]` 保持双角色兼容（`bench.sh` 与本地测试用）。
//! 部署产物可按角色裁剪编译，让 fat LTO 彻底去掉另一端代码：
//! * 服务端专用（VPS `cns-server` / `dist/cns-x86_64`）：
//!   `cargo build --release -p cns --no-default-features --features server`（不编 aya/eBPF/客户端）
//! * 客户端专用（手机模块 `Core/cns-client`）：
//!   `cargo build --release -p cns --no-default-features --features client`（不编服务端/Resolver）

use std::ffi::OsString;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

/// 从调用名推断角色。`role_from_name` 只返回**本二进制编译时包含**的角色；
/// 若用户强行用不含的角色调用名启动单角色产物，返回明确错误而不是静默失败。
fn role_from_name(stem: &str) -> Option<Role> {
    let s = stem.to_ascii_lowercase();
    if s.contains("server") {
        Some(Role::Server)
    } else if s.contains("client") || s == "clnc" {
        Some(Role::Client)
    } else {
        None
    }
}

fn usage() -> ! {
    eprintln!(
        "cns-rs {}\n\n\
         用法（按调用名分派角色）：\n  \
           cns-client [OPTIONS]   客户端：透明代理 + SOCKS5 + eBPF\n  \
           cns-server [OPTIONS]   服务端：隧道中继\n\n\
         或显式指定角色：\n  \
           cns run [OPTIONS]      等价于 cns-client\n  \
           cns serve [OPTIONS]    等价于 cns-server\n\n\
         同一个二进制，改个名字就是另一个角色。",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}

fn top_level_flag(arg: Option<&str>) -> Option<i32> {
    match arg {
        Some("--version") | Some("-V") => {
            #[cfg(all(feature = "client", feature = "server"))]
            let mode = "cns-client / cns-server 同体";
            #[cfg(all(feature = "client", not(feature = "server")))]
            let mode = "client-only";
            #[cfg(all(feature = "server", not(feature = "client")))]
            let mode = "server-only";
            #[cfg(not(any(feature = "client", feature = "server")))]
            let mode = "no-role";
            println!("cns-rs {} ({mode})", env!("CARGO_PKG_VERSION"));
            Some(0)
        }
        Some("--help") | Some("-h") => {
            usage();
        }
        _ => None,
    }
}

fn main() -> anyhow::Result<()> {
    let mut argv: Vec<OsString> = std::env::args_os().collect();
    if argv.is_empty() {
        argv.push(OsString::from("cns"));
    }

    let stem =
        Path::new(&argv[0]).file_stem().and_then(|s| s.to_str()).unwrap_or("cns").to_string();

    if role_from_name(&stem).is_none() {
        if let Some(code) = top_level_flag(argv.get(1).and_then(|s| s.to_str())) {
            std::process::exit(code);
        }
    }

    let role = match role_from_name(&stem) {
        Some(r) => r,
        None => match argv.get(1).and_then(|s| s.to_str()) {
            Some("run") | Some("client") => {
                argv.remove(1);
                Role::Client
            }
            Some("serve") | Some("server") => {
                argv.remove(1);
                Role::Server
            }
            _ => usage(),
        },
    };

    // 单角色产物即使被用户以另一个角色名调用，也优先服务本产物编译的角色（兼容单角色部署）；
    // 若显式用子命令指定了未编译的角色则明确报错。
    match role {
        Role::Client => {
            #[cfg(feature = "client")]
            {
                argv[0] = OsString::from("cns-client");
                return cns_client::run::run(argv);
            }
            #[cfg(not(feature = "client"))]
            {
                anyhow::bail!("this binary was built with --features server only (no client role)");
            }
        }
        Role::Server => {
            #[cfg(feature = "server")]
            {
                argv[0] = OsString::from("cns-server");
                return cns_server::run::run(argv);
            }
            #[cfg(not(feature = "server"))]
            {
                anyhow::bail!("this binary was built with --features client only (no server role)");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_from_argv0() {
        assert!(matches!(role_from_name("cns-client"), Some(Role::Client)));
        assert!(matches!(role_from_name("cns-server"), Some(Role::Server)));
        assert!(matches!(role_from_name("clnc"), Some(Role::Client)));
        assert!(matches!(role_from_name("cns-server-1.1.1"), Some(Role::Server)));
        assert!(matches!(role_from_name("cns-client-1.1.1"), Some(Role::Client)));
        assert!(role_from_name("cns").is_none());
    }
}
