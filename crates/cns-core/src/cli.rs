//! 极简零依赖命令行解析（替代 `clap`）。
//!
//! 两个角色加起来只有十几个参数，而 `clap`（default-features = false + derive）
//! 仍会拉入 `clap_builder` / `clap_derive` / `clap_lex` / `anstyle` / `syn` 全套
//! 宏与帮助模板，在静态二进制里占掉数百 KB。
//!
//! 支持语义与 clap 对齐：
//! * `-c value`、`-cvalue`、`--config value`、`--config=value`；
//! * 布尔开关 `--flag`（不支持 `--flag=true`，避免误传）；
//! * 重复出现的选项取**最后一次**（与 clap 默认覆盖语义一致）；
//! * `--` 之后全部视为多余位置参数并报错（本程序不接受位置参数）；
//! * `-h` / `--help`、`-V` / `--version` 返回 `CliExit::Help` / `CliExit::Version`，
//!   由调用方打印并 `std::process::exit(0)`；参数非法返回 `CliExit::Error(msg)`（exit 2）。

use std::ffi::OsString;

#[derive(Debug, PartialEq, Eq)]
pub enum CliExit {
    Help,
    Version,
    Error(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptKind {
    Flag,
    Value,
}

#[derive(Clone, Copy)]
pub struct OptSpec {
    pub short: Option<char>,
    pub long: &'static str,
    pub aliases: &'static [&'static str],
    pub kind: OptKind,
}

impl OptSpec {
    pub const fn flag(short: Option<char>, long: &'static str) -> Self {
        Self { short, long, aliases: &[], kind: OptKind::Flag }
    }

    pub const fn value(short: Option<char>, long: &'static str) -> Self {
        Self { short, long, aliases: &[], kind: OptKind::Value }
    }

    pub const fn with_aliases(mut self, aliases: &'static [&'static str]) -> Self {
        self.aliases = aliases;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedOpt {
    Flag(&'static str),
    Value(&'static str, String),
}

/// 解析 argv（不含 argv[0]）。遇到 `--help`/`--version` 立即返回对应分支。
pub fn parse_args(args: &[OsString], specs: &[OptSpec]) -> Result<Vec<ParsedOpt>, CliExit> {
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < args.len() {
        let raw = args[i]
            .to_str()
            .ok_or_else(|| CliExit::Error("non-UTF8 argument is not supported".to_string()))?;

        if raw == "--help" || raw == "-h" {
            return Err(CliExit::Help);
        }
        if raw == "--version" || raw == "-V" {
            return Err(CliExit::Version);
        }
        if raw == "--" {
            if i + 1 < args.len() {
                return Err(CliExit::Error(format!(
                    "unexpected positional argument: {}",
                    args[i + 1].to_string_lossy()
                )));
            }
            break;
        }

        if let Some(body) = raw.strip_prefix("--") {
            let (name, inline_val) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (body, None),
            };
            let spec = specs
                .iter()
                .find(|s| s.long == name || s.aliases.iter().any(|a| *a == name))
                .ok_or_else(|| CliExit::Error(format!("unexpected argument '--{name}'")))?;
            match spec.kind {
                OptKind::Flag => {
                    if inline_val.is_some() {
                        return Err(CliExit::Error(format!(
                            "option '--{}' does not take a value",
                            spec.long
                        )));
                    }
                    out.push(ParsedOpt::Flag(spec.long));
                }
                OptKind::Value => {
                    let val = match inline_val {
                        Some(v) => v.to_string(),
                        None => {
                            i += 1;
                            let next = args.get(i).ok_or_else(|| {
                                CliExit::Error(format!("missing value for '--{}'", spec.long))
                            })?;
                            next.to_str()
                                .ok_or_else(|| CliExit::Error("non-UTF8 option value".to_string()))?
                                .to_string()
                        }
                    };
                    out.push(ParsedOpt::Value(spec.long, val));
                }
            }
        } else if let Some(body) = raw.strip_prefix('-') {
            if body.is_empty() {
                return Err(CliExit::Error("unexpected positional argument '-'".to_string()));
            }
            let mut chars = body.chars();
            let ch = chars.next().unwrap();
            let rest = chars.as_str();
            let spec = specs
                .iter()
                .find(|s| s.short == Some(ch))
                .ok_or_else(|| CliExit::Error(format!("unexpected short flag '-{ch}'")))?;
            match spec.kind {
                OptKind::Flag => {
                    if !rest.is_empty() {
                        return Err(CliExit::Error(format!(
                            "unexpected characters after '-{ch}': '{rest}'"
                        )));
                    }
                    out.push(ParsedOpt::Flag(spec.long));
                }
                OptKind::Value => {
                    let val = if !rest.is_empty() {
                        rest.strip_prefix('=').unwrap_or(rest).to_string()
                    } else {
                        i += 1;
                        let next = args
                            .get(i)
                            .ok_or_else(|| CliExit::Error(format!("missing value for '-{ch}'")))?;
                        next.to_str()
                            .ok_or_else(|| CliExit::Error("non-UTF8 option value".to_string()))?
                            .to_string()
                    };
                    out.push(ParsedOpt::Value(spec.long, val));
                }
            }
        } else {
            return Err(CliExit::Error(format!("unexpected positional argument: '{raw}'")));
        }

        i += 1;
    }

    Ok(out)
}

pub fn handle_exit(e: CliExit, name: &str, help_text: &str) -> ! {
    match e {
        CliExit::Help => {
            println!("{help_text}");
            std::process::exit(0);
        }
        CliExit::Version => {
            println!("{name} {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        CliExit::Error(msg) => {
            eprintln!("error: {msg}\n\n{help_text}");
            std::process::exit(2);
        }
    }
}

pub fn parse_u32_opt(v: &str, long: &str) -> Result<u32, CliExit> {
    v.parse::<u32>()
        .map_err(|_| CliExit::Error(format!("invalid value '{v}' for '--{long}' (expected u32)")))
}

pub fn parse_u16_opt(v: &str, long: &str) -> Result<u16, CliExit> {
    v.parse::<u16>()
        .map_err(|_| CliExit::Error(format!("invalid value '{v}' for '--{long}' (expected u16)")))
}

pub fn parse_u64_opt(v: &str, long: &str) -> Result<u64, CliExit> {
    v.parse::<u64>()
        .map_err(|_| CliExit::Error(format!("invalid value '{v}' for '--{long}' (expected u64)")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPECS: &[OptSpec] = &[
        OptSpec::value(Some('c'), "config").with_aliases(&["json"]),
        OptSpec::value(Some('g'), "gid"),
        OptSpec::flag(None, "no-socks5"),
        OptSpec::value(Some('l'), "listen"),
    ];

    fn args(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_long_short_inline_and_equals() {
        let got = parse_args(
            &args(&[
                "-cfoo.json",
                "-g",
                "3004",
                "--config=bar.json",
                "--no-socks5",
                "-l",
                "127.0.0.1:1",
            ]),
            SPECS,
        )
        .unwrap();
        assert_eq!(
            got,
            vec![
                ParsedOpt::Value("config", "foo.json".into()),
                ParsedOpt::Value("gid", "3004".into()),
                ParsedOpt::Value("config", "bar.json".into()),
                ParsedOpt::Flag("no-socks5"),
                ParsedOpt::Value("listen", "127.0.0.1:1".into()),
            ]
        );
    }

    #[test]
    fn supports_aliases_and_version_help() {
        assert_eq!(
            parse_args(&args(&["--json", "a.json"]), SPECS).unwrap(),
            vec![ParsedOpt::Value("config", "a.json".into())]
        );
        assert_eq!(parse_args(&args(&["--version"]), SPECS), Err(CliExit::Version));
        assert_eq!(parse_args(&args(&["-h"]), SPECS), Err(CliExit::Help));
    }

    #[test]
    fn rejects_unknown_and_missing_value() {
        assert!(parse_args(&args(&["--bogus"]), SPECS).is_err());
        assert!(parse_args(&args(&["-c"]), SPECS).is_err());
        assert!(parse_args(&args(&["serve"]), SPECS).is_err());
    }
}
