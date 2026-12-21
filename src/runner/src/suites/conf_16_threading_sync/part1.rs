use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub(super) const NS: &str = "System.Threading";

pub(super) fn register_thread_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS,
        "System.Threading.Thread.SpawnAndJoin",
        "spawn_single_thread",
        CompareMode::Exact,
        "thread_count=1, work_iters=10",
        |w| {
            w.write_u32(1);
            w.write_u32(10);
        },
    );
    reg.add(
        NS,
        "System.Threading.Thread.SpawnAndJoin",
        "spawn_multiple_parallel_threads",
        CompareMode::Exact,
        "thread_count=8, work_iters=100",
        |w| {
            w.write_u32(8);
            w.write_u32(100);
        },
    );
    reg.add(
        NS,
        "System.Threading.Thread.SpawnAndJoin",
        "spawn_zero_threads",
        CompareMode::Exact,
        "thread_count=0, work_iters=0（境界）",
        |w| {
            w.write_u32(0);
            w.write_u32(0);
        },
    );

    reg.add(
        NS,
        "System.Threading.Thread.HandleDropDetaches",
        "drop_handle_continues_execution",
        CompareMode::Exact,
        "expected_magic=4242（join せず ThreadHandle 破棄）",
        |w| w.write_i32(4242),
    );

    reg.add(
        NS,
        "System.Threading.Thread.CurrentThreadIdUnique",
        "thread_ids_nonzero_and_distinct_1",
        CompareMode::Exact,
        "worker_count=1（非ゼロかつ一意）",
        |w| w.write_u32(1),
    );
    reg.add(
        NS,
        "System.Threading.Thread.CurrentThreadIdUnique",
        "thread_ids_nonzero_and_distinct_6",
        CompareMode::Exact,
        "worker_count=6（全7スレッドが一意かつ非ゼロ）",
        |w| w.write_u32(6),
    );

    reg.add(
        NS,
        "System.Threading.Thread.Sleep",
        "sleep_zero_timespan",
        CompareMode::Exact,
        "nanos=0（TimeSpan::ZERO 即時復帰）",
        |w| w.write_i64(0),
    );
    reg.add(
        NS,
        "System.Threading.Thread.Sleep",
        "sleep_sub_millis_rounds_up",
        CompareMode::Exact,
        "nanos=500_000（0.5ms 切り上げ待機）",
        |w| w.write_i64(500_000),
    );
    reg.add(
        NS,
        "System.Threading.Thread.Sleep",
        "sleep_positive_15ms",
        CompareMode::Exact,
        "nanos=15_000_000（15ms 待機）",
        |w| w.write_i64(15_000_000),
    );
    reg.add_with_verifier(
        NS,
        "System.Threading.Thread.Sleep",
        "sleep_negative_10ms_changed",
        CompareMode::Changed,
        "nanos=-10_000_000（.NET は ArgumentOutOfRangeException、dotrs は即時復帰）",
        |w| w.write_i64(-10_000_000),
        verify_sleep_negative_changed,
    );
    reg.add_with_verifier(
        NS,
        "System.Threading.Thread.SleepNegativeOneMsDotrs",
        "sleep_negative_1ms_and_zero_dotrs_only",
        CompareMode::DotrsOnly,
        "TimeSpan::from_millis(-1) および ZERO（dotrs は無限待機せず即時復帰）",
        |_| {},
        verify_single_true_dotrs_only,
    );

    reg.add(
        NS,
        "System.Threading.Thread.SleepMs",
        "sleep_ms_zero",
        CompareMode::Exact,
        "millis=0",
        |w| w.write_u32(0),
    );
    reg.add(
        NS,
        "System.Threading.Thread.SleepMs",
        "sleep_ms_10",
        CompareMode::Exact,
        "millis=10",
        |w| w.write_u32(10),
    );
}

pub(super) fn register_mutex_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS,
        "System.Threading.Mutex.StaticAndBasic",
        "basic_positive_delta",
        CompareMode::Exact,
        "static Mutex + delta=23",
        |w| w.write_i32(23),
    );
    reg.add(
        NS,
        "System.Threading.Mutex.StaticAndBasic",
        "basic_negative_delta",
        CompareMode::Exact,
        "static Mutex + delta=-150",
        |w| w.write_i32(-150),
    );

    reg.add(
        NS,
        "System.Threading.Mutex.ConcurrentIncrement",
        "concurrent_increment_4x500",
        CompareMode::Exact,
        "thread_count=4, iters_per_thread=500（排他保護）",
        |w| {
            w.write_u32(4);
            w.write_u32(500);
        },
    );
    reg.add(
        NS,
        "System.Threading.Mutex.ConcurrentIncrement",
        "concurrent_increment_8x1000",
        CompareMode::Exact,
        "thread_count=8, iters_per_thread=1000（高競合排他保護）",
        |w| {
            w.write_u32(8);
            w.write_u32(1000);
        },
    );

    reg.add(
        NS,
        "System.Threading.Mutex.CrossThreadTryLock",
        "cross_thread_try_lock_contention_and_reacquire",
        CompareMode::Exact,
        "別スレッド保持中は try_lock 失敗、解放後は成功",
        |_| {},
    );

    reg.add_with_verifier(
        NS,
        "System.Threading.Mutex.SameThreadTryLock",
        "same_thread_try_lock_non_reentrant_changed",
        CompareMode::Changed,
        "同一スレッド保持中 try_lock（.NET Lock は再帰成功、dotrs Mutex は非再帰 None）",
        |_| {},
        verify_same_thread_try_lock_changed,
    );
}

pub(super) fn register_condvar_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS,
        "System.Threading.Condvar.WaitNotifyOne",
        "wait_notify_one_immediate",
        CompareMode::Exact,
        "payload=12345, delay_ms=0",
        |w| {
            w.write_i32(12345);
            w.write_u32(0);
        },
    );
    reg.add(
        NS,
        "System.Threading.Condvar.WaitNotifyOne",
        "wait_notify_one_delayed_10ms",
        CompareMode::Exact,
        "payload=-999, delay_ms=10",
        |w| {
            w.write_i32(-999);
            w.write_u32(10);
        },
    );

    reg.add(
        NS,
        "System.Threading.Condvar.NotifyAll",
        "notify_all_5_waiters",
        CompareMode::Exact,
        "waiter_count=5（一斉起床）",
        |w| w.write_u32(5),
    );
    reg.add(
        NS,
        "System.Threading.Condvar.NotifyAll",
        "notify_all_0_waiters",
        CompareMode::Exact,
        "waiter_count=0（待機なし notify_all 境界）",
        |w| w.write_u32(0),
    );

    reg.add(
        NS,
        "System.Threading.Condvar.WaitTimeout",
        "wait_timeout_zero_expires",
        CompareMode::Exact,
        "timeout_ms=0, will_notify=false",
        |w| {
            w.write_u32(0);
            w.write_bool(false);
            w.write_u32(0);
        },
    );
    reg.add(
        NS,
        "System.Threading.Condvar.WaitTimeout",
        "wait_timeout_10ms_expires",
        CompareMode::Exact,
        "timeout_ms=10, will_notify=false",
        |w| {
            w.write_u32(10);
            w.write_bool(false);
            w.write_u32(0);
        },
    );
    reg.add(
        NS,
        "System.Threading.Condvar.WaitTimeout",
        "wait_timeout_500ms_notified_at_5ms",
        CompareMode::Exact,
        "timeout_ms=500, will_notify=true, notify_delay_ms=5",
        |w| {
            w.write_u32(500);
            w.write_bool(true);
            w.write_u32(5);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Threading.Condvar.WaitTimeoutRawSemantics",
        "raw_polarity_timeout_changed",
        CompareMode::Changed,
        "タイムアウト時（.NET Monitor.Wait=false、dotrs timed_out()=true）",
        |w| w.write_bool(false),
        verify_condvar_raw_timeout_changed,
    );
    reg.add_with_verifier(
        NS,
        "System.Threading.Condvar.WaitTimeoutRawSemantics",
        "raw_polarity_notified_changed",
        CompareMode::Changed,
        "通知起床時（.NET Monitor.Wait=true、dotrs timed_out()=false）",
        |w| w.write_bool(true),
        verify_condvar_raw_notified_changed,
    );

    reg.add_with_verifier(
        NS,
        "System.Threading.Condvar.DotrsExtras",
        "condvar_default_static_and_wait_timeout_result_traits",
        CompareMode::DotrsOnly,
        "static Condvar, Default, WaitTimeoutResult Clone/Copy/Eq/Debug",
        |_| {},
        verify_condvar_dotrs_extras,
    );
}

pub(super) fn expect_ok<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(out) if out.status == RpcStatus::Ok => Ok(out),
        Ok(out) => Err(format!(
            "[{env}] Ok を期待しましたが {:?} でした",
            out.status
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn expect_expected_error_name(
    env: &str,
    res: &Result<RpcOutcome, String>,
    expected_name: &str,
) -> Result<(), String> {
    match res {
        Ok(out) if out.status == RpcStatus::ExpectedError => {
            let text = String::from_utf8_lossy(&out.payload);
            if text.as_ref() != expected_name {
                return Err(format!(
                    "[{env}] ExpectedError 内容不一致: actual={text}, expected={expected_name}"
                ));
            }
            Ok(())
        }
        Ok(out) => Err(format!(
            "[{env}] ExpectedError を期待しましたが {:?} でした",
            out.status
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn assert_dotrs_3env_equal_ok<'a>(
    resp: &'a FourEnvResponses,
) -> Result<&'a [u8], String> {
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    if g.payload != w.payload {
        return Err(String::from(
            "[dotrs-glibc] dotrs-win とペイロードが一致しません",
        ));
    }
    if m.payload != w.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-win とペイロードが一致しません",
        ));
    }
    Ok(&w.payload)
}

fn read_single_bool(env: &str, payload: &[u8]) -> Result<bool, String> {
    let mut r = PayloadReader::new(payload);
    let b = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    Ok(b)
}

fn read_two_bools(env: &str, payload: &[u8]) -> Result<(bool, bool), String> {
    let mut r = PayloadReader::new(payload);
    let b1 = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let b2 = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    Ok((b1, b2))
}

fn verify_sleep_negative_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    expect_expected_error_name("csharp", orig, "ArgumentOutOfRangeException")?;

    let payload = assert_dotrs_3env_equal_ok(resp)?;
    if !read_single_bool("dotrs", payload)? {
        return Err(String::from(
            "dotrs の負値 sleep が true を返しませんでした",
        ));
    }
    Ok(())
}

fn verify_single_true_dotrs_only(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = assert_dotrs_3env_equal_ok(resp)?;
    if !read_single_bool("dotrs", payload)? {
        return Err(String::from("dotrs 期待値が false でした"));
    }
    Ok(())
}

fn verify_same_thread_try_lock_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    let (o_held, o_after) = read_two_bools("csharp", &o.payload)?;
    if !o_held || !o_after {
        return Err(format!(
            "[csharp] .NET 11 Lock 再帰 try_lock 期待値 (true, true) 不一致: ({o_held}, {o_after})"
        ));
    }

    let payload = assert_dotrs_3env_equal_ok(resp)?;
    let (d_held, d_after) = read_two_bools("dotrs", payload)?;
    if d_held || !d_after {
        return Err(format!(
            "[dotrs] 非再帰 Mutex try_lock 期待値 (false, true) 不一致: ({d_held}, {d_after})"
        ));
    }
    Ok(())
}

fn verify_condvar_raw_timeout_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    if read_single_bool("csharp", &o.payload)? {
        return Err(String::from(
            "[csharp] Monitor.Wait タイムアウト時は false を期待しましたが true でした",
        ));
    }

    let payload = assert_dotrs_3env_equal_ok(resp)?;
    if !read_single_bool("dotrs", payload)? {
        return Err(String::from(
            "[dotrs] WaitTimeoutResult::timed_out() は true を期待しましたが false でした",
        ));
    }
    Ok(())
}

fn verify_condvar_raw_notified_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    if !read_single_bool("csharp", &o.payload)? {
        return Err(String::from(
            "[csharp] Monitor.Wait 通知時は true を期待しましたが false でした",
        ));
    }

    let payload = assert_dotrs_3env_equal_ok(resp)?;
    if read_single_bool("dotrs", payload)? {
        return Err(String::from(
            "[dotrs] WaitTimeoutResult::timed_out() 通知時は false を期待しましたが true でした",
        ));
    }
    Ok(())
}

fn verify_condvar_dotrs_extras(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = assert_dotrs_3env_equal_ok(resp)?;
    let (traits_ok, debug_ok) = read_two_bools("dotrs", payload)?;
    if !traits_ok || !debug_ok {
        return Err(format!(
            "[dotrs] Condvar/WaitTimeoutResult 検証失敗: traits={traits_ok}, debug={debug_ok}"
        ));
    }
    Ok(())
}
