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
//! # 为什么按调用名而不是子命令
//!
//! 部署时本来就要改名：模块里叫 `Core/cns-client`，VPS 上叫
//! `/usr/local/bin/cns-server`。而这两个名字已经被写死在现成的东西里 ——
//! 模块脚本的 `pkill -9 -x cns-client`、systemd unit 的 `ExecStart=`、
//! OpenRC 的 `command=`、`ps` 里认进程名的地方。按调用名分派意味着
//! 这些全都一行不用改。
//!
//! 角色分派只是换一个入口函数：两个角色各自的代码路径独立，
//! 客户端不会因为链进了服务端代码而多监听一个端口，反之亦然。

use std::ffi::OsString;
use std::path::Path;

enum Role {
    Client,
    Server,
}

/// 从调用名推断角色。
///
/// 认的是「名字里有没有 client / server」而不是精确匹配 ——
/// 带版本后缀（`cns-server-1.1.1`）或带前缀的部署名同样要能分派对。
/// `clnc` 是旧版客户端的名字，一并兼容。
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

/// 顶层 `--version` / `--help`：还没决定角色时也能应答。
///
/// 必须有：`scripts/build.sh` 的自检就是直接跑裸产物 `cns --version`
/// （它还没被改成角色名），`install.sh` 的 `detect_installed` 也可能
/// 碰到一个恰好叫 `cns` 的部署。
fn top_level_flag(arg: Option<&str>) -> Option<i32> {
    match arg {
        Some("--version") | Some("-V") => {
            println!("cns-rs {} (cns-client / cns-server 同体)", env!("CARGO_PKG_VERSION"));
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

    // 裸 `cns --version` / `cns --help`：没有角色可分派，先就地应答。
    if role_from_name(&stem).is_none() {
        if let Some(code) = top_level_flag(argv.get(1).and_then(|s| s.to_str())) {
            std::process::exit(code);
        }
    }

    let role = match role_from_name(&stem) {
        Some(r) => r,
        None => {
            // 没按角色改名（比如直接跑刚编出来的 `cns`）：吃第一个位置参数当角色。
            match argv.get(1).and_then(|s| s.to_str()) {
                Some("run") | Some("client") => {
                    argv.remove(1);
                    Role::Client
                }
                Some("serve") | Some("server") => {
                    argv.remove(1);
                    Role::Server
                }
                _ => usage(),
            }
        }
    };

    // argv[0] 统一成角色名：clap 的 usage / `--version` 输出才会显示
    // cns-client / cns-server，而不是裸 `cns`。模块的 customize.sh 与
    // install.sh 都靠 `--version` 的输出做版本自检。
    argv[0] = OsString::from(match role {
        Role::Client => "cns-client",
        Role::Server => "cns-server",
    });

    match role {
        Role::Client => cns_client::run::run(argv),
        Role::Server => cns_server::run::run(argv),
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
        // 带版本后缀的部署名也要认
        assert!(matches!(role_from_name("cns-server-1.1.1"), Some(Role::Server)));
        assert!(matches!(role_from_name("cns-client-1.1.1"), Some(Role::Client)));
        // 裸 cns 走子命令路径
        assert!(role_from_name("cns").is_none());
    }
}
