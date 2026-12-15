use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::part1::{NS, assert_dotrs_3env_equal_ok, expect_expected_error_name};

pub(super) fn register_rwlock_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS,
        "System.Threading.RwLock.ConcurrentReaders",
        "concurrent_readers_4",
        CompareMode::Exact,
        "reader_count=4, initial_val=31415（同時読み取り共有）",
        |w| {
            w.write_u32(4);
            w.write_i32(31415);
        },
    );
    reg.add(
        NS,
        "System.Threading.RwLock.ExclusiveWrite",
        "exclusive_write_4x300",
        CompareMode::Exact,
        "writer_count=4, iters=300（排他書き込み整合性）",
        |w| {
            w.write_u32(4);
            w.write_u32(300);
        },
    );
    reg.add(
        NS,
        "System.Threading.RwLock.CrossThreadTryLocks",
        "cross_thread_try_locks_while_writer_active",
        CompareMode::Exact,
        "hold_write=true（ライター中は try_read/try_write ともに失敗）",
        |w| w.write_bool(true),
    );
    reg.add(
        NS,
        "System.Threading.RwLock.CrossThreadTryLocks",
        "cross_thread_try_locks_while_reader_active",
        CompareMode::Exact,
        "hold_write=false（リーダー中は try_read 成功・try_write 失敗）",
        |w| w.write_bool(false),
    );

    reg.add_with_verifier(
        NS,
        "System.Threading.RwLock.SameThreadTryLocks",
        "same_thread_try_read_under_write_changed",
        CompareMode::Changed,
        "hold_write=true（.NET は LockRecursionException、dotrs は None）",
        |w| w.write_bool(true),
        verify_rwlock_same_thread_write_changed,
    );
    reg.add_with_verifier(
        NS,
        "System.Threading.RwLock.SameThreadTryLocks",
        "same_thread_try_write_under_read_changed",
        CompareMode::Changed,
        "hold_write=false（.NET は LockRecursionException、dotrs は None）",
        |w| w.write_bool(false),
        verify_rwlock_same_thread_read_changed,
    );

    reg.add_with_verifier(
        NS,
        "System.Threading.RwLock.DotrsExtras",
        "rwlock_static_default_from_get_mut_into_inner_debug",
        CompareMode::DotrsOnly,
        "static/Default/From/get_mut/into_inner/Debug(<locked>含む)",
        |_| {},
        verify_rwlock_dotrs_extras,
    );
}

pub(super) fn register_oncelock_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS,
        "System.Threading.OnceLock.ConcurrentGetOrInit",
        "concurrent_get_or_init_8_threads",
        CompareMode::Exact,
        "thread_count=8, base_val=1000（初期化は1回のみ）",
        |w| {
            w.write_u32(8);
            w.write_i32(1000);
        },
    );
    reg.add(
        NS,
        "System.Threading.OnceLock.ConcurrentGetOrInit",
        "concurrent_get_or_init_1_thread",
        CompareMode::Exact,
        "thread_count=1, base_val=-50",
        |w| {
            w.write_u32(1);
            w.write_i32(-50);
        },
    );

    reg.add(
        NS,
        "System.Threading.OnceLock.GetOrTryInitRetry",
        "try_init_fail_twice_then_succeed",
        CompareMode::Exact,
        "fail_attempts=2, success_val=777（失敗後リトライ成功）",
        |w| {
            w.write_u32(2);
            w.write_i32(777);
        },
    );
    reg.add(
        NS,
        "System.Threading.OnceLock.GetOrTryInitRetry",
        "try_init_immediate_success",
        CompareMode::Exact,
        "fail_attempts=0, success_val=-42",
        |w| {
            w.write_u32(0);
            w.write_i32(-42);
        },
    );

    reg.add(
        NS,
        "System.Threading.OnceLock.ConcurrentGetOrTryInit",
        "concurrent_try_init_first_fails_rest_succeed",
        CompareMode::Exact,
        "thread_count=6, success_val=555（初回失敗後に待機スレッドが初期化成功）",
        |w| {
            w.write_u32(6);
            w.write_i32(555);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Threading.OnceLock.DotrsExtras",
        "oncelock_set_get_mut_take_into_inner_clone_eq_debug",
        CompareMode::DotrsOnly,
        "static/set(1st Ok, 2nd Err, 並列競合)/get/get_mut/take/into_inner/Clone/Eq/Debug",
        |_| {},
        verify_oncelock_dotrs_extras,
    );
}

pub(super) fn register_lazylock_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS,
        "System.Threading.LazyLock.DeferredAndSingleInit",
        "deferred_single_init_positive",
        CompareMode::Exact,
        "base_val=21（生成時未評価・初回参照時のみ評価）",
        |w| w.write_i32(21),
    );
    reg.add(
        NS,
        "System.Threading.LazyLock.DeferredAndSingleInit",
        "deferred_single_init_negative",
        CompareMode::Exact,
        "base_val=-100",
        |w| w.write_i32(-100),
    );

    reg.add(
        NS,
        "System.Threading.LazyLock.ConcurrentDerefAndForce",
        "concurrent_deref_force_8_threads",
        CompareMode::Exact,
        "thread_count=8, prefix=\"適合テスト🚀\", num=2026",
        |w| {
            w.write_u32(8);
            w.write_str("適合テスト🚀");
            w.write_i32(2026);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Threading.LazyLock.DotrsExtras",
        "lazylock_static_default_get_debug",
        CompareMode::DotrsOnly,
        "static LazyLock / Default / get / Debug(<uninit>→値)",
        |_| {},
        verify_lazylock_dotrs_extras,
    );
}

fn read_bool_and_i32(env: &str, payload: &[u8]) -> Result<(bool, i32), String> {
    let mut r = PayloadReader::new(payload);
    let b = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let v = r.read_i32().map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    Ok((b, v))
}

fn verify_rwlock_same_thread_write_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    expect_expected_error_name("csharp", orig, "LockRecursionException")?;

    let payload = assert_dotrs_3env_equal_ok(resp)?;
    let (blocked, val) = read_bool_and_i32("dotrs", payload)?;
    if !blocked || val != 10 {
        return Err(format!(
            "[dotrs] RwLock write 中 try_read 期待値 (true, 10) 不一致: ({blocked}, {val})"
        ));
    }
    Ok(())
}

fn verify_rwlock_same_thread_read_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    expect_expected_error_name("csharp", orig, "LockRecursionException")?;

    let payload = assert_dotrs_3env_equal_ok(resp)?;
    let (blocked, val) = read_bool_and_i32("dotrs", payload)?;
    if !blocked || val != 99 {
        return Err(format!(
            "[dotrs] RwLock read 中 try_write 期待値 (true, 99) 不一致: ({blocked}, {val})"
        ));
    }
    Ok(())
}

fn verify_rwlock_dotrs_extras(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = assert_dotrs_3env_equal_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let static_val = r.read_u32().map_err(|e| format!("[dotrs] {e}"))?;
    let def_val = r.read_i32().map_err(|e| format!("[dotrs] {e}"))?;
    let after_get_mut = r.read_str().map_err(|e| format!("[dotrs] {e}"))?;
    let dbg_unlocked_ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    let dbg_locked_ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    let guards_dbg_ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;

    if static_val != 2026
        || def_val != 0
        || after_get_mut != "dotrs-rw"
        || !dbg_unlocked_ok
        || !dbg_locked_ok
        || !guards_dbg_ok
    {
        return Err(format!(
            "[dotrs] RwLock DotrsExtras 期待値不一致: static={static_val}, def={def_val}, get_mut={after_get_mut}, dbg=({dbg_unlocked_ok},{dbg_locked_ok},{guards_dbg_ok})"
        ));
    }
    Ok(())
}

fn verify_oncelock_dotrs_extras(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = assert_dotrs_3env_equal_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let static_val = r.read_u64().map_err(|e| format!("[dotrs] {e}"))?;
    let flags_ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    let rejected = r.read_str().map_err(|e| format!("[dotrs] {e}"))?;
    let taken = r.read_str().map_err(|e| format!("[dotrs] {e}"))?;
    let into_val = r.read_str().map_err(|e| format!("[dotrs] {e}"))?;
    let dbg_ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    let conc_set_ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;

    if static_val != 987_654
        || !flags_ok
        || rejected != "second"
        || taken != "first-mut"
        || into_val != "reinit"
        || !dbg_ok
        || !conc_set_ok
    {
        return Err(format!(
            "[dotrs] OnceLock DotrsExtras 期待値不一致: static={static_val}, flags={flags_ok}, rejected={rejected}, taken={taken}, into={into_val}, dbg={dbg_ok}, conc={conc_set_ok}"
        ));
    }
    Ok(())
}

fn verify_lazylock_dotrs_extras(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = assert_dotrs_3env_equal_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let static_val = r.read_i32().map_err(|e| format!("[dotrs] {e}"))?;
    let flags_ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    let dbg_ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    let val = r.read_i32().map_err(|e| format!("[dotrs] {e}"))?;
    let get_after = r.read_i32().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;

    if static_val != 42 || !flags_ok || !dbg_ok || val != 42 || get_after != 42 {
        return Err(format!(
            "[dotrs] LazyLock DotrsExtras 期待値不一致: static={static_val}, flags={flags_ok}, dbg={dbg_ok}, val={val}, get_after={get_after}"
        ));
    }
    Ok(())
}
