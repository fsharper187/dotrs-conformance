use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

fn get_orig<'a>(resp: &'a FourEnvResponses) -> Result<&'a Result<RpcOutcome, String>, String> {
    resp.original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))
}

fn expect_ok<'a>(env: &str, res: &'a Result<RpcOutcome, String>) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok => Ok(o),
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.payload);
            Err(format!(
                "[{env}] Ok を期待しましたが {:?} でした: {detail}",
                o.status
            ))
        }
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn ensure_dotrs_3env_same(resp: &FourEnvResponses) -> Result<&RpcOutcome, String> {
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    if w.payload != g.payload {
        return Err(String::from(
            "[dotrs-glibc] dotrs-win とペイロードが不一致です",
        ));
    }
    if w.payload != m.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-win とペイロードが不一致です",
        ));
    }
    Ok(w)
}

fn verify_n_true_flags(
    resp: &FourEnvResponses,
    expected_count: usize,
    label: &str,
) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..expected_count {
        let flag = r
            .read_bool()
            .map_err(|e| format!("[{label}] idx={idx}: {e}"))?;
        if !flag {
            return Err(format!("[{label}] idx={idx} の検証フラグが false でした"));
        }
    }
    r.ensure_exhausted().map_err(|e| format!("[{label}] {e}"))?;
    Ok(())
}

pub(super) fn verify_bools_1(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_true_flags(resp, 1, "bools_1")
}

pub(super) fn verify_bools_2(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_true_flags(resp, 2, "bools_2")
}

pub(super) fn verify_bools_3(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_true_flags(resp, 3, "bools_3")
}

pub(super) fn verify_bools_4(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_true_flags(resp, 4, "bools_4")
}

pub(super) fn verify_bools_6(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_true_flags(resp, 6, "bools_6")
}

pub(super) fn verify_bools_7(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_true_flags(resp, 7, "bools_7")
}

pub(super) fn verify_bools_8(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_true_flags(resp, 8, "bools_8")
}

pub(super) fn verify_bools_11(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_true_flags(resp, 11, "bools_11")
}

// --- Stopwatch 検証関数群 ---

pub(super) fn verify_stopwatch_constants_and_init(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    let mut ro = PayloadReader::new(&orig.payload);
    let freq_orig = ro.read_i64()?;
    let run_orig = ro.read_bool()?;
    let t_orig = ro.read_i64()?;
    let ms_orig = ro.read_i64()?;
    let ns_orig = ro.read_i128()?;
    ro.ensure_exhausted()?;
    if freq_orig <= 0 || run_orig || t_orig != 0 || ms_orig != 0 || ns_orig != 0 {
        return Err(format!(
            "[csharp] Stopwatch 初期値不正: freq={freq_orig}, run={run_orig}, t={t_orig}, ms={ms_orig}, ns={ns_orig}"
        ));
    }

    let dotrs = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&dotrs.payload);
    let freq_dotrs = rd.read_i64()?;
    let run_dotrs = rd.read_bool()?;
    let t_dotrs = rd.read_i64()?;
    let ms_dotrs = rd.read_i64()?;
    let ns_dotrs = rd.read_i128()?;
    rd.ensure_exhausted()?;
    if freq_dotrs != 1_000_000_000 || run_dotrs || t_dotrs != 0 || ms_dotrs != 0 || ns_dotrs != 0 {
        return Err(format!(
            "[dotrs] Stopwatch 初期値不正: freq={freq_dotrs}, run={run_dotrs}, t={t_dotrs}, ms={ms_dotrs}, ns={ns_dotrs}"
        ));
    }
    Ok(())
}

pub(super) fn verify_stopwatch_start_new_and_measure(
    resp: &FourEnvResponses,
) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    check_measure_payload("csharp", &orig.payload)?;
    check_measure_payload("dotrs-win", &expect_ok("dotrs-win", &resp.win)?.payload)?;
    check_measure_payload(
        "dotrs-glibc",
        &expect_ok("dotrs-glibc", &resp.glibc)?.payload,
    )?;
    check_measure_payload("dotrs-musl", &expect_ok("dotrs-musl", &resp.musl)?.payload)?;
    Ok(())
}

fn check_measure_payload(env: &str, bytes: &[u8]) -> Result<(), String> {
    let mut r = PayloadReader::new(bytes);
    let running_start = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let running_after_stop = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let ticks_pos = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let frozen_ticks_eq = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let frozen_ms_eq = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let resumed_ge = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let running_restart = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let running_reset = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let reset_ticks = r.read_i64().map_err(|e| format!("[{env}] {e}"))?;
    let reset_ms = r.read_i64().map_err(|e| format!("[{env}] {e}"))?;
    let frozen_ms = r.read_i64().map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

    if !running_start
        || running_after_stop
        || !ticks_pos
        || !frozen_ticks_eq
        || !frozen_ms_eq
        || !resumed_ge
        || !running_restart
        || running_reset
        || reset_ticks != 0
        || reset_ms != 0
        || frozen_ms < 0
    {
        return Err(format!(
            "[{env}] Stopwatch 計測遷移不正: start={running_start}, stop={running_after_stop}, ticks_pos={ticks_pos}, eq=({frozen_ticks_eq},{frozen_ms_eq}), resumed={resumed_ge}, restart={running_restart}, reset={running_reset}, reset_val=({reset_ticks},{reset_ms}), frozen_ms={frozen_ms}"
        ));
    }
    Ok(())
}

pub(super) fn verify_stopwatch_timestamp_and_elapsed(
    resp: &FourEnvResponses,
) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    {
        let mut r = PayloadReader::new(&orig.payload);
        let t1 = r.read_i64()?;
        let t2 = r.read_i64()?;
        let elapsed_ns = r.read_i128()?;
        r.ensure_exhausted()?;
        if t2 < t1 || elapsed_ns < 0 {
            return Err(format!(
                "[csharp] タイムスタンプ単調性/経過時間不正: t1={t1}, t2={t2}, elapsed_ns={elapsed_ns}"
            ));
        }
    }

    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let t1 = r.read_u64().map_err(|e| format!("[{env}] {e}"))?;
        let t2 = r.read_u64().map_err(|e| format!("[{env}] {e}"))?;
        let elapsed_ns = r.read_i128().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if t2 < t1 || elapsed_ns < 0 {
            return Err(format!(
                "[{env}] タイムスタンプ単調性/経過時間不正: t1={t1}, t2={t2}, elapsed_ns={elapsed_ns}"
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_stopwatch_between_forward(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    {
        let mut r = PayloadReader::new(&orig.payload);
        let ms = r.read_i64()?;
        let ns = r.read_i128()?;
        let is_neg = r.read_bool()?;
        r.ensure_exhausted()?;
        if ms != 2_500 || ns <= 0 || is_neg {
            return Err(format!(
                "[csharp] get_elapsed_time_between 順方向不正: ms={ms}, ns={ns}, is_neg={is_neg}"
            ));
        }
    }
    let dotrs = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&dotrs.payload);
    let ms = rd.read_i64()?;
    let ns = rd.read_i128()?;
    let is_neg = rd.read_bool()?;
    rd.ensure_exhausted()?;
    if ms != 2_500 || ns != 2_500_000_000 || is_neg {
        return Err(format!(
            "[dotrs] get_elapsed_time_between 順方向不正: ms={ms}, ns={ns}, is_neg={is_neg}"
        ));
    }
    Ok(())
}

pub(super) fn verify_stopwatch_between_reverse(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    {
        let mut r = PayloadReader::new(&orig.payload);
        let ms = r.read_i64()?;
        let ns = r.read_i128()?;
        let is_neg = r.read_bool()?;
        r.ensure_exhausted()?;
        if ms != -2_500 || ns >= 0 || !is_neg {
            return Err(format!(
                "[csharp] get_elapsed_time_between 逆順不正: ms={ms}, ns={ns}, is_neg={is_neg}"
            ));
        }
    }
    let dotrs = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&dotrs.payload);
    let ms = rd.read_i64()?;
    let ns = rd.read_i128()?;
    let is_neg = rd.read_bool()?;
    rd.ensure_exhausted()?;
    if ms != -2_500 || ns != -2_500_000_000 || !is_neg {
        return Err(format!(
            "[dotrs] get_elapsed_time_between 逆順不正: ms={ms}, ns={ns}, is_neg={is_neg}"
        ));
    }
    Ok(())
}

// --- Process 検証関数群 ---

pub(super) fn verify_process_output_os_newline(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    let win = expect_ok("dotrs-win", &resp.win)?;
    let glibc = expect_ok("dotrs-glibc", &resp.glibc)?;
    let musl = expect_ok("dotrs-musl", &resp.musl)?;

    if orig.payload != win.payload {
        return Err(String::from("[dotrs-win] csharp と生改行出力が不一致です"));
    }
    if glibc.payload != musl.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-glibc と生改行出力が不一致です",
        ));
    }

    check_output_tuple("dotrs-win", &win.payload, "raw_out\r\n", "raw_err\r\n")?;
    check_output_tuple("dotrs-glibc", &glibc.payload, "raw_out\n", "raw_err\n")?;
    Ok(())
}

fn check_output_tuple(
    env: &str,
    bytes: &[u8],
    expected_out: &str,
    expected_err: &str,
) -> Result<(), String> {
    let mut r = PayloadReader::new(bytes);
    let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let code = r.read_i32().map_err(|e| format!("[{env}] {e}"))?;
    let stdout = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
    let stderr = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

    if !ok || code != 0 || stdout != expected_out || stderr != expected_err {
        return Err(format!(
            "[{env}] ProcessOutput 不一致: ok={ok}, code={code}, stdout={stdout:?}, stderr={stderr:?}"
        ));
    }
    Ok(())
}

pub(super) fn verify_child_streams_async(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let ok1 = r.read_bool()?;
    let s1 = r.read_str()?;
    let ok2 = r.read_bool()?;
    let so = r.read_str()?;
    let se = r.read_str()?;
    let ok3 = r.read_bool()?;
    let ao = r.read_str()?;
    let ae = r.read_str()?;
    r.ensure_exhausted()?;

    if !(ok1
        && s1 == "async_pipe_line1\nline2\n"
        && ok2
        && so == "sync_out"
        && se == "sync_err"
        && ok3
        && ao == "async_out"
        && ae == "async_err")
    {
        return Err(format!(
            "ChildStreamsAsync 不一致: ok=({ok1},{ok2},{ok3}), s1={s1:?}, sync=({so:?},{se:?}), async=({ao:?},{ae:?})"
        ));
    }
    Ok(())
}

pub(super) fn verify_piped_empty_input_os_specific(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    let win = expect_ok("dotrs-win", &resp.win)?;
    let glibc = expect_ok("dotrs-glibc", &resp.glibc)?;
    let musl = expect_ok("dotrs-musl", &resp.musl)?;

    if orig.payload != win.payload {
        return Err(String::from(
            "[dotrs-win] csharp と空入力パイプ応答が不一致です",
        ));
    }
    if glibc.payload != musl.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-glibc と空入力パイプ応答が不一致です",
        ));
    }

    // Windows find /v "" は空入力（0行マッチ）時に終了コード 1 (success=false) を返す
    check_piped_empty_tuple("dotrs-win", &win.payload, false)?;
    // Linux cat は空入力時に終了コード 0 (success=true) を返す
    check_piped_empty_tuple("dotrs-glibc", &glibc.payload, true)?;
    Ok(())
}

fn check_piped_empty_tuple(env: &str, bytes: &[u8], expected_ok: bool) -> Result<(), String> {
    let mut r = PayloadReader::new(bytes);
    let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let stdout = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
    let stderr = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

    if ok != expected_ok || !stdout.is_empty() || !stderr.is_empty() {
        return Err(format!(
            "[{env}] 空入力パイプ結果不正: ok={ok} (expected={expected_ok}), stdout={stdout:?}, stderr={stderr:?}"
        ));
    }
    Ok(())
}

pub(super) fn verify_resource_usage_and_pid_check(resp: &FourEnvResponses) -> Result<(), String> {
    // Windows の .NET では PID 0 (System Idle Process) に対して GetProcessById(0) が例外を投げないため 5 番目は false
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    {
        let mut r = PayloadReader::new(&orig.payload);
        let b0 = r.read_bool()?;
        let b1 = r.read_bool()?;
        let b2 = r.read_bool()?;
        let b3 = r.read_bool()?;
        let b4 = r.read_bool()?;
        r.ensure_exhausted()?;
        if !(b0 && b1 && b2 && b3) || b4 {
            return Err(format!(
                "[csharp] ResourceUsage/PID0 判定不正: ({b0}, {b1}, {b2}, {b3}, {b4})"
            ));
        }
    }

    // dotrs は Process::is_running(0) が常に false を返す仕様のため 5 番目も true
    let dotrs = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&dotrs.payload);
    for idx in 0..5 {
        let flag = rd
            .read_bool()
            .map_err(|e| format!("[dotrs] idx={idx}: {e}"))?;
        if !flag {
            return Err(format!(
                "[dotrs] ResourceUsage/PID0 idx={idx} が false です"
            ));
        }
    }
    rd.ensure_exhausted()?;
    Ok(())
}
