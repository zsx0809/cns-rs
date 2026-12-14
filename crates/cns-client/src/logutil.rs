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
//!
//! # 详细 / 简略两档
//!
//! 限流之后日志仍然可观（每设备每天几十 MB），而绝大多数时间是「没问题」的
//! 状态。所以再加一层总开关 [set_detailed]：
//!
//! * **简略（默认，`config.ini` 的 `log='0'`）** —— 本模块的 `*_throttled`
//!   全部静默。只留裸 `info!`（启动信息、每 30s 统计行）与所有 WARN/ERROR。
//! * **详细（`log='1'`）** —— 加上每次连接、隧道建立/关闭、tproxy 明细。
//!
//! 为什么开关放在这里而不是 `RUST_LOG`：启动信息与高频明细都是 `info!`，
//! 级别层面分不开。而**所有**高频明细都经过本模块，启动信息是裸 `info!` ——
//! 这里是唯一能精确切分两类日志的位置。
//!
//! 排查流程因此变成：出问题 → 改 `log='1'` → 重启一次 → 复现 → 看日志。
//! 问题能稳定复现，所以不需要日常开着详细日志等它发生。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 是否输出高频明细日志。默认关（简略）。
///
/// 用 `AtomicBool` 而不是 `OnceLock<bool>`：测试要能来回切换，
/// 而 `OnceLock` 一旦写入就无法复位，会让「先设 true 的测试」污染
/// 「期望默认 false 的测试」。读路径是 relaxed load，开销可忽略。
static DETAILED: AtomicBool = AtomicBool::new(false);

/// 设置日志详细程度。进程启动时调一次；测试里可反复调。
pub fn set_detailed(on: bool) {
    DETAILED.store(on, Ordering::Relaxed);
}

/// 当前是否处于详细模式。
pub fn detailed() -> bool {
    DETAILED.load(Ordering::Relaxed)
}

/// 同一个 `tag` 每 `window_ms` 最多打一行 info。
///
/// `make_msg` 只在真正要打日志时调用 —— 被抑制时不会构造字符串，
/// 高并发下省掉大量格式化开销。
///
/// 简略模式下直接返回，`make_msg` 也不会执行。
pub fn info_throttled<F>(tag: &str, window_ms: u64, make_msg: F)
where
    F: FnOnce() -> String,
{
    if !detailed() {
        return;
    }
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
///
/// **不受 [set_detailed] 影响**：简略模式要压的是高频噪音，不是告警。
/// 一个「能跑但不对劲」的降级路径在简略模式下消失，等于把故障藏起来。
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

    /// 限流类测试的前置：装 subscriber + 打开详细模式。
    ///
    /// 详细模式是**全局** `AtomicBool`，而 cargo 默认并行跑测试。若不显式
    /// 打开，`info_throttled` 会因简略模式直接返回，所有计数断言恒 0。
    /// 反过来，专门验证简略模式的测试必须自己 `set_detailed(false)`，
    /// 并且不能与这些测试并行 —— 见 `silent_in_brief_mode` 的单线程约束。
    fn init_detailed() {
        init_tracing();
        set_detailed(true);
    }

    /// 同一标签连续调用只应输出一次（窗口内其余被抑制）
    #[test]
    fn throttles_repeated_calls() {
        init_detailed();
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
        init_detailed();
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
        init_detailed();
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
        init_detailed();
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

    /// 简略模式下 `info_throttled` 必须完全静默 —— 连消息都不构造。
    ///
    /// 这是 `config.ini` 里 `log='0'` 的全部效果：日志体积从每天几十 MB
    /// 降到几十 KB，代价是看不到每次连接的明细。问题能稳定复现，
    /// 所以排查时改成 `log='1'` 重启一次即可，不需要日常开着。
    ///
    /// `set_detailed` 操作的是**全局**状态，与并行跑的其他测试冲突，
    /// 所以这里用互斥锁把「关掉 → 断言 → 恢复」串起来。
    #[test]
    fn silent_in_brief_mode() {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());

        init_tracing();
        set_detailed(false);
        let hits = Arc::new(AtomicU64::new(0));
        let h = Arc::clone(&hits);
        info_throttled("unit-brief-silent", 0, || {
            h.fetch_add(1, Ordering::Relaxed);
            "should not be built".to_string()
        });
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "简略模式下连 make_msg 都不该执行（省掉格式化开销）"
        );

        // warn 不受影响：告警必须永远可见
        let w = Arc::new(AtomicU64::new(0));
        let ww = Arc::clone(&w);
        warn_throttled("unit-brief-warn", 10_000, || {
            ww.fetch_add(1, Ordering::Relaxed);
            "w".to_string()
        });
        assert_eq!(w.load(Ordering::Relaxed), 1, "简略模式下 warn 必须照常输出");

        // 恢复详细模式，避免影响后续测试
        set_detailed(true);
    }
}
