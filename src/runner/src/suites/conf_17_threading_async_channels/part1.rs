use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    ensure_outcomes_equal, expect_expected_error_outcome, expect_ok_outcome, verify_dotrs_only_true,
};

const NS_THREADING: &str = "System.Threading";

/// `System.Threading` 非同期タスク・トークン・タイマー・同期プリミティブのテストケースを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    register_task_cases(reg);
    register_cts_cases(reg);
    register_periodic_timer_cases(reg);
    register_async_mutex_and_semaphore_cases(reg);
}

fn register_task_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS_THREADING,
        "System.Threading.Task.BlockOnAndRun",
        "run_positive_nested_block_on",
        CompareMode::Exact,
        "a=19, b=23, use_try_run=false",
        |w| {
            w.write_i32(19);
            w.write_i32(23);
            w.write_bool(false);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.BlockOnAndRun",
        "try_run_negative",
        CompareMode::Exact,
        "a=-100, b=42, use_try_run=true",
        |w| {
            w.write_i32(-100);
            w.write_i32(42);
            w.write_bool(true);
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.Task.Delay",
        "zero_ms",
        CompareMode::Exact,
        "millis=0",
        |w| w.write_u32(0),
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.Delay",
        "short_10ms",
        CompareMode::Exact,
        "millis=10",
        |w| w.write_u32(10),
    );

    reg.add(
        NS_THREADING,
        "System.Threading.Task.DelayWithToken",
        "uncanceled_5ms",
        CompareMode::Exact,
        "delay_ms=5, cancel_mode=0",
        |w| {
            w.write_u32(5);
            w.write_u8(0);
            w.write_u32(0);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.DelayWithToken",
        "pre_canceled",
        CompareMode::Error,
        "delay_ms=500, cancel_mode=1 (事前キャンセル)",
        |w| {
            w.write_u32(500);
            w.write_u8(1);
            w.write_u32(0);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.DelayWithToken",
        "delayed_cancel_10ms",
        CompareMode::Error,
        "delay_ms=500, cancel_mode=2, cancel_after_ms=10",
        |w| {
            w.write_u32(500);
            w.write_u8(2);
            w.write_u32(10);
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.Task.WithTimeout",
        "duration_within_timeout",
        CompareMode::Exact,
        "use_duration=true, timeout=200ms, work=5ms, val=100",
        |w| {
            w.write_bool(true);
            w.write_u32(200);
            w.write_u32(5);
            w.write_bool(false);
            w.write_i32(100);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.WithTimeout",
        "ms_zero_immediate_ready",
        CompareMode::Exact,
        "use_duration=false, timeout=0ms, immediate=true, val=77",
        |w| {
            w.write_bool(false);
            w.write_u32(0);
            w.write_u32(0);
            w.write_bool(true);
            w.write_i32(77);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.WithTimeout",
        "duration_exceeded",
        CompareMode::Error,
        "use_duration=true, timeout=10ms, work=400ms",
        |w| {
            w.write_bool(true);
            w.write_u32(10);
            w.write_u32(400);
            w.write_bool(false);
            w.write_i32(200);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.WithTimeout",
        "ms_exceeded",
        CompareMode::Error,
        "use_duration=false, timeout=10ms, work=400ms",
        |w| {
            w.write_bool(false);
            w.write_u32(10);
            w.write_u32(400);
            w.write_bool(false);
            w.write_i32(300);
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.Task.WhenAll",
        "heterogeneous_utf8",
        CompareMode::Exact,
        "d1=15ms(42), d2=5ms(\"日本語非同期テスト🚀\")",
        |w| {
            w.write_u32(15);
            w.write_i32(42);
            w.write_u32(5);
            w.write_str("日本語非同期テスト🚀");
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.WhenAll",
        "zero_delay_empty_str",
        CompareMode::Exact,
        "d1=0ms(-7), d2=0ms(\"\")",
        |w| {
            w.write_u32(0);
            w.write_i32(-7);
            w.write_u32(0);
            w.write_str("");
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.Task.WhenAllVec",
        "empty_vec",
        CompareMode::Exact,
        "delays=[], values=[]",
        |w| {
            w.write_i32_array(&[]);
            w.write_i32_array(&[]);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.WhenAllVec",
        "staggered_preserves_order",
        CompareMode::Exact,
        "delays=[20,5,12,0], values=[10,20,30,40]",
        |w| {
            w.write_i32_array(&[20, 5, 12, 0]);
            w.write_i32_array(&[10, 20, 30, 40]);
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.Task.WhenAny",
        "first_wins",
        CompareMode::Exact,
        "d1=5ms(111) vs d2=400ms(\"slow\")",
        |w| {
            w.write_u32(5);
            w.write_i32(111);
            w.write_u32(400);
            w.write_str("slow");
            w.write_bool(false);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.WhenAny",
        "second_wins_utf8",
        CompareMode::Exact,
        "d1=400ms(222) vs d2=5ms(\"fast-勝者\")",
        |w| {
            w.write_u32(400);
            w.write_i32(222);
            w.write_u32(5);
            w.write_str("fast-勝者");
            w.write_bool(false);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.WhenAny",
        "tie_break_first_wins",
        CompareMode::Exact,
        "immediate_both=true, 99 vs \"second\"",
        |w| {
            w.write_u32(0);
            w.write_i32(99);
            w.write_u32(0);
            w.write_str("second");
            w.write_bool(true);
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.Task.WhenAnyVec",
        "middle_index_wins",
        CompareMode::Exact,
        "delays=[400,5,400], values=[1,2,3]",
        |w| {
            w.write_i32_array(&[400, 5, 400]);
            w.write_i32_array(&[1, 2, 3]);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.Task.WhenAnyVec",
        "tie_break_lowest_index",
        CompareMode::Exact,
        "delays=[0,0,0], values=[10,20,30]",
        |w| {
            w.write_i32_array(&[0, 0, 0]);
            w.write_i32_array(&[10, 20, 30]);
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.Task.YieldNow",
        "cooperative_yield",
        CompareMode::Exact,
        "引数なし",
        |_| {},
    );

    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.Task.DotrsCombinatorDetails",
        "empty_when_any_vec_and_loser_drop",
        CompareMode::DotrsOnly,
        "mode=0 (空WhenAnyVec=None・敗者即時ドロップ検証)",
        |w| w.write_u8(0),
        verify_dotrs_only_true,
    );
    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.Task.DotrsCombinatorDetails",
        "yield_now_manual_poll_and_timeout_error",
        CompareMode::DotrsOnly,
        "mode=1 (YieldNow手動ポーリング・TimeoutError表示とIoError変換)",
        |w| w.write_u8(1),
        verify_dotrs_only_true,
    );
}

fn register_cts_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.BasicAndCheck",
        "token_properties_and_idempotent_cancel",
        CompareMode::Exact,
        "op=0 (CancellationToken::none・キャンセル状態遷移・冪等性)",
        |w| w.write_u8(0),
    );
    reg.add(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.BasicAndCheck",
        "check_before_cancel_ok",
        CompareMode::Exact,
        "op=1 (未キャンセル時 check 成功)",
        |w| w.write_u8(1),
    );
    reg.add(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.BasicAndCheck",
        "check_after_cancel_error",
        CompareMode::Error,
        "op=2 (キャンセル後 check 失敗)",
        |w| w.write_u8(2),
    );

    reg.add(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.Linked",
        "parent_propagates_and_sibling_isolated",
        CompareMode::Exact,
        "scenario=0 (create_linked 親→子伝播・他親独立・none混在)",
        |w| w.write_u8(0),
    );
    reg.add(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.Linked",
        "child_cancel_does_not_propagate_up",
        CompareMode::Exact,
        "scenario=1 (create_linked2 子キャンセル非逆伝播)",
        |w| w.write_u8(1),
    );
    reg.add(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.Linked",
        "already_canceled_parent_propagates_immediately",
        CompareMode::Exact,
        "scenario=2 (既存キャンセル済み親からの即時伝播)",
        |w| w.write_u8(2),
    );
    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.Linked",
        "empty_linked_tokens",
        CompareMode::Changed,
        "scenario=3 (空スライス create_linked: .NET ArgumentException vs dotrs 非連動ソース)",
        |w| w.write_u8(3),
        verify_cts_empty_linked,
    );

    reg.add(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.CancelAfterAndCancelled",
        "cancel_after_0ms",
        CompareMode::Exact,
        "delay_ms=0",
        |w| w.write_u32(0),
    );
    reg.add(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.CancelAfterAndCancelled",
        "cancel_after_10ms",
        CompareMode::Exact,
        "delay_ms=10",
        |w| w.write_u32(10),
    );

    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.CancellationTokenSource.DotrsErrorDetails",
        "operation_canceled_error_and_cancelled_future",
        CompareMode::DotrsOnly,
        "OperationCanceledError Display/IoError変換・CancelledFuture境界",
        |_| {},
        verify_dotrs_only_true,
    );
}

fn register_periodic_timer_cases(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.PeriodicTimer.CreateZero",
        "create_duration_zero",
        CompareMode::Changed,
        "kind=0 (Duration::ZERO vs TimeSpan.Zero)",
        |w| w.write_u8(0),
        verify_periodic_timer_create_zero,
    );
    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.PeriodicTimer.CreateZero",
        "from_millis_zero",
        CompareMode::Changed,
        "kind=1 (from_millis(0) vs TimeSpan.FromMilliseconds(0))",
        |w| w.write_u8(1),
        verify_periodic_timer_create_zero,
    );

    reg.add(
        NS_THREADING,
        "System.Threading.PeriodicTimer.TicksAndClose",
        "three_ticks_10ms_and_close",
        CompareMode::Exact,
        "period_ms=10, tick_count=3",
        |w| {
            w.write_u32(10);
            w.write_u32(3);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.PeriodicTimer.TicksAndClose",
        "zero_ticks_immediate_close",
        CompareMode::Exact,
        "period_ms=10, tick_count=0",
        |w| {
            w.write_u32(10);
            w.write_u32(0);
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.PeriodicTimer.WithToken",
        "uncanceled_tick",
        CompareMode::Exact,
        "period_ms=10, cancel_mode=0",
        |w| {
            w.write_u32(10);
            w.write_u8(0);
            w.write_u32(0);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.PeriodicTimer.WithToken",
        "pre_canceled",
        CompareMode::Error,
        "period_ms=200, cancel_mode=1",
        |w| {
            w.write_u32(200);
            w.write_u8(1);
            w.write_u32(0);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.PeriodicTimer.WithToken",
        "delayed_cancel_10ms",
        CompareMode::Error,
        "period_ms=200, cancel_mode=2, cancel_after_ms=10",
        |w| {
            w.write_u32(200);
            w.write_u8(2);
            w.write_u32(10);
        },
    );

    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.PeriodicTimer.DotrsExtensions",
        "sub_micro_reset_is_closed_and_drop",
        CompareMode::DotrsOnly,
        "500ns=None・reset・is_closed・Future破棄クリーンアップ",
        |_| {},
        verify_dotrs_only_true,
    );
}

fn register_async_mutex_and_semaphore_cases(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.AsyncMutex.BasicAndLifecycle",
        "const_new_try_lock_debug_into_inner",
        CompareMode::DotrsOnly,
        "const new・Default・From・try_lock競合・Debug・get_mut・into_inner",
        |_| {},
        verify_dotrs_only_true,
    );
    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.AsyncMutex.ConcurrentAndCancel",
        "await_crossing_and_lock_with_token",
        CompareMode::DotrsOnly,
        "6並行タスク.await跨ぎ排他更新・lock_with_token_async中断・敗者ドロップ安全性",
        |_| {},
        verify_dotrs_only_true,
    );

    reg.add(
        NS_THREADING,
        "System.Threading.AsyncSemaphore.BasicAndTry",
        "try_acquire_and_drop_restore",
        CompareMode::Exact,
        "initial=3, op=0",
        |w| {
            w.write_u32(3);
            w.write_u8(0);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.AsyncSemaphore.BasicAndTry",
        "add_permits_from_zero",
        CompareMode::Exact,
        "initial=0, op=1 (3追加→1取得→返却)",
        |w| {
            w.write_u32(0);
            w.write_u8(1);
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.AsyncSemaphore.ConcurrentCap",
        "cap_2_across_6_tasks",
        CompareMode::Exact,
        "permits=2, tasks=6, hold_ms=10",
        |w| {
            w.write_u32(2);
            w.write_u32(6);
            w.write_u32(10);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.AsyncSemaphore.ConcurrentCap",
        "cap_1_across_4_tasks",
        CompareMode::Exact,
        "permits=1, tasks=4, hold_ms=8",
        |w| {
            w.write_u32(1);
            w.write_u32(4);
            w.write_u32(8);
        },
    );

    reg.add(
        NS_THREADING,
        "System.Threading.AsyncSemaphore.AcquireWithToken",
        "uncanceled_succeeds",
        CompareMode::Exact,
        "initial=1, cancel_mode=0",
        |w| {
            w.write_u32(1);
            w.write_u8(0);
            w.write_u32(0);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.AsyncSemaphore.AcquireWithToken",
        "pre_canceled_when_empty",
        CompareMode::Error,
        "initial=0, cancel_mode=1",
        |w| {
            w.write_u32(0);
            w.write_u8(1);
            w.write_u32(0);
        },
    );
    reg.add(
        NS_THREADING,
        "System.Threading.AsyncSemaphore.AcquireWithToken",
        "delayed_cancel_when_held",
        CompareMode::Error,
        "initial=1, cancel_mode=2, cancel_after_ms=10",
        |w| {
            w.write_u32(1);
            w.write_u8(2);
            w.write_u32(10);
        },
    );

    reg.add_with_verifier(
        NS_THREADING,
        "System.Threading.AsyncSemaphore.DotrsOwnedAndForget",
        "owned_forget_saturation_and_drop_safety",
        CompareMode::DotrsOnly,
        "acquire_owned・forget・usize::MAX飽和加算・待機中止時パーミット保全",
        |_| {},
        verify_dotrs_only_true,
    );
}

fn verify_periodic_timer_create_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let orig_err = expect_expected_error_outcome("csharp", orig)?;
    if orig_err != "ArgumentOutOfRangeException" {
        return Err(format!(
            "[csharp] ArgumentOutOfRangeException を期待しましたが {orig_err} でした"
        ));
    }

    let w = expect_ok_outcome("dotrs-win", &resp.win)?;
    let g = expect_ok_outcome("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_outcome("dotrs-musl", &resp.musl)?;
    ensure_outcomes_equal("dotrs-glibc", g, w)?;
    ensure_outcomes_equal("dotrs-musl", m, w)?;

    let mut reader = PayloadReader::new(&w.payload);
    let is_some = reader
        .read_bool()
        .map_err(|e| format!("[dotrs-win] デコード失敗: {e}"))?;
    reader
        .ensure_exhausted()
        .map_err(|e| format!("[dotrs-win] 余剰バイト検出: {e}"))?;
    if is_some {
        return Err(String::from(
            "[dotrs] PeriodicTimer の 0 指定が None ではなく Some になりました",
        ));
    }
    Ok(())
}

fn verify_cts_empty_linked(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let orig_err = expect_expected_error_outcome("csharp", orig)?;
    if orig_err != "ArgumentException" {
        return Err(format!(
            "[csharp] ArgumentException を期待しましたが {orig_err} でした"
        ));
    }

    let w = expect_ok_outcome("dotrs-win", &resp.win)?;
    let g = expect_ok_outcome("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_outcome("dotrs-musl", &resp.musl)?;
    ensure_outcomes_equal("dotrs-glibc", g, w)?;
    ensure_outcomes_equal("dotrs-musl", m, w)?;

    let mut reader = PayloadReader::new(&w.payload);
    let b0 = reader
        .read_bool()
        .map_err(|e| format!("[dotrs-win] b0 デコード失敗: {e}"))?;
    let b1 = reader
        .read_bool()
        .map_err(|e| format!("[dotrs-win] b1 デコード失敗: {e}"))?;
    let b2 = reader
        .read_bool()
        .map_err(|e| format!("[dotrs-win] b2 デコード失敗: {e}"))?;
    let b3 = reader
        .read_bool()
        .map_err(|e| format!("[dotrs-win] b3 デコード失敗: {e}"))?;
    reader
        .ensure_exhausted()
        .map_err(|e| format!("[dotrs-win] 余剰バイト検出: {e}"))?;

    if !b0 || !b1 || !b2 || !b3 {
        return Err(format!(
            "[dotrs] 空スライス create_linked 期待値不一致: ({b0}, {b1}, {b2}, {b3})"
        ));
    }
    Ok(())
}
