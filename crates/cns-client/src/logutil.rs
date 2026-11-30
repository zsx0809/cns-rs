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
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Once};

    /// 装一个最小 subscriber。
    ///
    /// **这一步不能省**：`tracing` 在没有 subscriber 时会让 `info!` 直接返回，
    /// 连字段和参数都不求值 —— 于是 `make_msg` 闭包永远不执行。
    /// 第一版测试三连红就是因为这个：断言看到计数恒 0，看起来像限流器坏了，
    /// 实际是「没有接收端，日志宏整体空转」。
    ///
    /// 用 `Once` 保证只装一次（全局只能有一个 subscriber，重复 set 会 panic）。
    fn init_tracing() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_test_writer()
                .try_init();
        });
    }

    /// 同一标签连续调用只应输出一次（窗口内其余被抑制）
    #[test]
    fn throttles_repeated_calls() {
        init_tracing();
        let hits = Arc::new(AtomicU64::new(0));
        let h = Arc::clone(&hits);
        for _ in 0..50 {
            info_throttled("unit-throttle-repeat", 10_000, || {
                h.fetch_add(1, Ordering::Relaxed);
                "x".to_string()
            });
        }
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "窗口内应只构造一次消息，其余全部被抑制"
        );
    }

    /// 不同标签互不影响
    #[test]
    fn independent_tags() {
        init_tracing();
        let a = Arc::new(AtomicU64::new(0));
        let b = Arc::new(AtomicU64::new(0));
        let (ai, bi) = (Arc::clone(&a), Arc::clone(&b));
        info_throttled("unit-throttle-tag-a", 10_000, || {
            ai.fetch_add(1, Ordering::Relaxed);
            "a".to_string()
        });
        info_throttled("unit-throttle-tag-b", 10_000, || {
            bi.fetch_add(1, Ordering::Relaxed);
            "b".to_string()
        });
        assert_eq!(a.load(Ordering::Relaxed), 1, "标签 a 应输出一次");
        assert_eq!(b.load(Ordering::Relaxed), 1, "标签 b 应输出一次");
    }

    /// 窗口过期后应重新输出
    #[test]
    fn emits_again_after_window() {
        init_tracing();
        let hits = Arc::new(AtomicU64::new(0));
        let h = Arc::clone(&hits);
        info_throttled("unit-throttle-window", 1, || {
            h.fetch_add(1, Ordering::Relaxed);
            "x".to_string()
        });
        std::thread::sleep(Duration::from_millis(20));
        info_throttled("unit-throttle-window", 1, || {
            h.fetch_add(1, Ordering::Relaxed);
            "x".to_string()
        });
        assert_eq!(hits.load(Ordering::Relaxed), 2, "窗口过期后应再次输出");
    }

    /// warn 与 info 用**各自独立**的限流状态，同 tag 不互相压制。
    ///
    /// 这条很关键：生产代码里同一个语义点可能先 info 后 warn
    /// （例如先从 raw 成功、后来降级到 fallback），若共用状态，
    /// 升到 warn 的那条会被前面的 info 压掉，正好错过最该看到的那行。
    #[test]
    fn warn_and_info_have_separate_state() {
        init_tracing();
        let i = Arc::new(AtomicU64::new(0));
        let w = Arc::new(AtomicU64::new(0));
        let (ii, ww) = (Arc::clone(&i), Arc::clone(&w));
        info_throttled("unit-throttle-shared", 10_000, || {
            ii.fetch_add(1, Ordering::Relaxed);
            "i".to_string()
        });
        warn_throttled("unit-throttle-shared", 10_000, || {
            ww.fetch_add(1, Ordering::Relaxed);
            "w".to_string()
        });
        assert_eq!(i.load(Ordering::Relaxed), 1, "info 应独立输出");
        assert_eq!(w.load(Ordering::Relaxed), 1, "warn 不应被 info 压制");
    }
}
