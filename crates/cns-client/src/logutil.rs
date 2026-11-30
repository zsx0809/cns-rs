//! 限流日志工具。
//!
//! 背景：这个项目的故障几乎都是「某个环节静默失败」型 —— 钩子没挂上、
//! 包没到中继、隧道建不起来、回包源地址错了。每一处缺失的日志都会让排查
//! 退回「靠猜 + 反复试」。但 DNS / TCP 都是每设备每秒几十上百次的高频路径，
//! 全量 info 会把日志刷成噪声，真正有用的那一行被淹掉。
//!
//! 折中方案：**按标签限流**。同一个 tag 在窗口内只打第一行，后续被抑制的次数
//! 在下一个窗口的第一行里以 `(+N suppressed)` 报出来。既保住信息量，
//! 又不刷屏，而且是持续可见的（不是一次性 warn_once，故障复发仍能看到）。

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 同一个 `tag` 每 `window_ms` 最多打一行 info。
///
/// `make_msg` 只在真正要打日志时调用 —— 被抑制时不会构造字符串，
/// 高并发下省掉大量格式化开销。
pub fn info_throttled<F>(tag: &str, window_ms: u64, make_msg: F)
where
    F: FnOnce() -> String,
{
    static STATE: OnceLock<Mutex<HashMap<String, (Instant, u64)>>> = OnceLock::new();
    let state = STATE.get_or_init(|| Mutex::new(HashMap::new()));

    let now = Instant::now();
    let window = Duration::from_millis(window_ms);

    let mut g = match state.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    match g.get_mut(tag) {
        Some((last, suppressed)) => {
            if now.duration_since(*last) < window {
                *suppressed += 1;
                return;
            }
            let n = *suppressed;
            *last = now;
            *suppressed = 0;
            drop(g);
            if n > 0 {
                tracing::info!("{} (+{n} suppressed)", make_msg());
            } else {
                tracing::info!("{}", make_msg());
            }
        }
        None => {
            g.insert(tag.to_string(), (now, 0));
            drop(g);
            tracing::info!("{}", make_msg());
        }
    }
}

/// 同 `info_throttled`，但输出 warn 级别。用于「能跑但不对劲」的降级路径。
pub fn warn_throttled<F>(tag: &str, window_ms: u64, make_msg: F)
where
    F: FnOnce() -> String,
{
    static STATE: OnceLock<Mutex<HashMap<String, (Instant, u64)>>> = OnceLock::new();
    let state = STATE.get_or_init(|| Mutex::new(HashMap::new()));

    let now = Instant::now();
    let window = Duration::from_millis(window_ms);

    let mut g = match state.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    match g.get_mut(tag) {
        Some((last, suppressed)) => {
            if now.duration_since(*last) < window {
                *suppressed += 1;
                return;
            }
            let n = *suppressed;
            *last = now;
            *suppressed = 0;
            drop(g);
            if n > 0 {
                tracing::warn!("{} (+{n} suppressed)", make_msg());
            } else {
                tracing::warn!("{}", make_msg());
            }
        }
        None => {
            g.insert(tag.to_string(), (now, 0));
            drop(g);
            tracing::warn!("{}", make_msg());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 同一标签连续调用只应输出一次（窗口内其余被抑制）
    #[test]
    fn throttles_repeated_calls() {
        let mut count = 0;
        for _ in 0..50 {
            info_throttled("test-throttle-a", 10_000, || {
                count += 1;
                "x".to_string()
            });
        }
        assert_eq!(count, 1, "窗口内应只构造一次消息");
    }

    /// 不同标签互不影响
    #[test]
    fn independent_tags() {
        let mut a = 0;
        let mut b = 0;
        info_throttled("test-throttle-b1", 10_000, || {
            a += 1;
            "a".to_string()
        });
        info_throttled("test-throttle-b2", 10_000, || {
            b += 1;
            "b".to_string()
        });
        assert_eq!((a, b), (1, 1));
    }

    /// 窗口过期后应重新输出
    #[test]
    fn emits_again_after_window() {
        let mut count = 0;
        info_throttled("test-throttle-c", 1, || {
            count += 1;
            "x".to_string()
        });
        std::thread::sleep(Duration::from_millis(5));
        info_throttled("test-throttle-c", 1, || {
            count += 1;
            "x".to_string()
        });
        assert_eq!(count, 2, "窗口过期后应再次输出");
    }
}
