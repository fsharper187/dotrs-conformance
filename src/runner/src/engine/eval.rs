use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadWriter, RpcOutcome, RpcStatus};

use super::{CallPlan, CompareMode, ProduceDeterminism, TestCase, TestResult};
use crate::client::{FourEnvResponses, ServerPool};
use crate::ulp::{UlpMeasurement, evaluate_ulp_case};

fn empty_responses(err_msg: String) -> FourEnvResponses {
    FourEnvResponses {
        original: Some(Err(err_msg.clone())),
        win: Err(err_msg.clone()),
        glibc: Err(err_msg.clone()),
        musl: Err(err_msg),
    }
}

pub(super) fn run_single_case(pool: &ServerPool, tc: &TestCase) -> TestResult {
    let (responses, expected_payload) = match &tc.plan {
        CallPlan::Direct { args } => {
            let r = match tc.mode {
                CompareMode::DotrsOnly => pool.call_dotrs_parallel(tc.api_id, args),
                _ => pool.call_all_parallel(tc.api_id, args),
            };
            (r, None)
        }
        CallPlan::CrossOriginalToDotrs {
            produce_api_id,
            produce_args,
            consume_prefix_args,
            expected_payload,
        } => {
            let prod = pool.original.call(produce_api_id, produce_args);
            let out = match prod {
                Ok(outcome) if outcome.status == RpcStatus::Ok => outcome,
                Ok(outcome) => {
                    let detail = String::from_utf8_lossy(&outcome.payload);
                    let reason = format!(
                        "[Step1 csharp {produce_api_id}] 生成失敗 ({:?}): {detail}",
                        outcome.status
                    );
                    let resp = FourEnvResponses {
                        original: Some(Ok(outcome)),
                        win: Err(String::from("前段生成失敗のため未実行")),
                        glibc: Err(String::from("前段生成失敗のため未実行")),
                        musl: Err(String::from("前段生成失敗のため未実行")),
                    };
                    return make_result(tc, false, reason, resp, None);
                }
                Err(e) => {
                    let reason = format!("[Step1 csharp {produce_api_id}] 通信エラー: {e}");
                    let resp = empty_responses(reason.clone());
                    return make_result(tc, false, reason, resp, None);
                }
            };
            let mut consume_args =
                Vec::with_capacity(consume_prefix_args.len().saturating_add(out.payload.len()));
            consume_args.extend_from_slice(consume_prefix_args);
            consume_args.extend_from_slice(&out.payload);
            (
                pool.call_all_parallel(tc.api_id, &consume_args),
                expected_payload.as_deref(),
            )
        }
        CallPlan::CrossDotrsToOriginal {
            produce_api_id,
            produce_args,
            consume_prefix_args,
            determinism,
            expected_payload,
        } => {
            let prod_resp = pool.call_dotrs_parallel(produce_api_id, produce_args);
            let w = match expect_ok("dotrs-win", &prod_resp.win) {
                Ok(o) => o,
                Err(e) => {
                    return make_result(
                        tc,
                        false,
                        format!("[Step1 {produce_api_id}] {e}"),
                        prod_resp,
                        None,
                    );
                }
            };
            let g = match expect_ok("dotrs-glibc", &prod_resp.glibc) {
                Ok(o) => o,
                Err(e) => {
                    return make_result(
                        tc,
                        false,
                        format!("[Step1 {produce_api_id}] {e}"),
                        prod_resp,
                        None,
                    );
                }
            };
            let m = match expect_ok("dotrs-musl", &prod_resp.musl) {
                Ok(o) => o,
                Err(e) => {
                    return make_result(
                        tc,
                        false,
                        format!("[Step1 {produce_api_id}] {e}"),
                        prod_resp,
                        None,
                    );
                }
            };
            if let Err(e) =
                ensure_bytes_equal("dotrs-musl(produce vs glibc)", &m.payload, &g.payload)
            {
                return make_result(
                    tc,
                    false,
                    format!("[Step1 決定論検証] {e}"),
                    prod_resp,
                    None,
                );
            }
            match determinism {
                ProduceDeterminism::ByteIdentical => {
                    if let Err(e) =
                        ensure_bytes_equal("dotrs-glibc(produce)", &g.payload, &w.payload)
                    {
                        return make_result(
                            tc,
                            false,
                            format!("[Step1 決定論検証] {e}"),
                            prod_resp,
                            None,
                        );
                    }
                }
                ProduceDeterminism::ZipHostOsDiffOnly => {
                    if let Err(e) = ensure_zip_host_os_diff_only(&w.payload, &g.payload) {
                        return make_result(
                            tc,
                            false,
                            format!("[Step1 ZIP決定論検証] {e}"),
                            prod_resp,
                            None,
                        );
                    }
                }
            }
            let mut consume_args =
                Vec::with_capacity(consume_prefix_args.len().saturating_add(w.payload.len()));
            consume_args.extend_from_slice(consume_prefix_args);
            consume_args.extend_from_slice(&w.payload);
            let resp = match tc.mode {
                CompareMode::DotrsOnly => pool.call_dotrs_parallel(tc.api_id, &consume_args),
                _ => pool.call_all_parallel(tc.api_id, &consume_args),
            };
            if *determinism == ProduceDeterminism::ZipHostOsDiffOnly
                && tc.mode != CompareMode::DotrsOnly
            {
                let mut g_consume =
                    Vec::with_capacity(consume_prefix_args.len().saturating_add(g.payload.len()));
                g_consume.extend_from_slice(consume_prefix_args);
                g_consume.extend_from_slice(&g.payload);
                match pool.original.call(tc.api_id, &g_consume) {
                    Ok(g_orig) if g_orig.status == RpcStatus::Ok => {
                        if let Some(Ok(w_orig)) = &resp.original
                            && let Err(e) = ensure_bytes_equal(
                                "csharp(glibc ZIP vs win ZIP)",
                                &g_orig.payload,
                                &w_orig.payload,
                            )
                        {
                            return make_result(
                                tc,
                                false,
                                format!("[Step2 Linux ZIP検証] {e}"),
                                resp,
                                None,
                            );
                        }
                    }
                    Ok(g_orig) => {
                        let detail = String::from_utf8_lossy(&g_orig.payload);
                        return make_result(
                            tc,
                            false,
                            format!(
                                "[Step2 Linux ZIP検証] csharp が {:?} を返しました: {detail}",
                                g_orig.status
                            ),
                            resp,
                            None,
                        );
                    }
                    Err(e) => {
                        return make_result(
                            tc,
                            false,
                            format!("[Step2 Linux ZIP検証] csharp 通信エラー: {e}"),
                            resp,
                            None,
                        );
                    }
                }
            }
            (resp, expected_payload.as_deref())
        }
        CallPlan::CrossThreeStageDict {
            train_args,
            quality,
            target_raw,
            expected_payload,
        } => {
            let train_resp = pool.call_dotrs_parallel("Compression.Zstd.TrainDictOnly", train_args);
            let w = match expect_ok("dotrs-win", &train_resp.win) {
                Ok(o) => o,
                Err(e) => {
                    return make_result(
                        tc,
                        false,
                        format!("[Step1 辞書学習] {e}"),
                        train_resp,
                        None,
                    );
                }
            };
            let g = match expect_ok("dotrs-glibc", &train_resp.glibc) {
                Ok(o) => o,
                Err(e) => {
                    return make_result(
                        tc,
                        false,
                        format!("[Step1 辞書学習] {e}"),
                        train_resp,
                        None,
                    );
                }
            };
            let m = match expect_ok("dotrs-musl", &train_resp.musl) {
                Ok(o) => o,
                Err(e) => {
                    return make_result(
                        tc,
                        false,
                        format!("[Step1 辞書学習] {e}"),
                        train_resp,
                        None,
                    );
                }
            };
            if let Err(e) = ensure_bytes_equal("dotrs-glibc(dict)", &g.payload, &w.payload) {
                return make_result(
                    tc,
                    false,
                    format!("[Step1 辞書決定論] {e}"),
                    train_resp,
                    None,
                );
            }
            if let Err(e) = ensure_bytes_equal("dotrs-musl(dict)", &m.payload, &w.payload) {
                return make_result(
                    tc,
                    false,
                    format!("[Step1 辞書決定論] {e}"),
                    train_resp,
                    None,
                );
            }

            let mut comp_args = Vec::with_capacity(
                w.payload
                    .len()
                    .saturating_add(target_raw.len())
                    .saturating_add(16),
            );
            comp_args.extend_from_slice(&w.payload);
            let mut tail = PayloadWriter::new();
            tail.write_bool(false);
            tail.write_i32(*quality);
            tail.write_bytes(target_raw);
            comp_args.extend_from_slice(tail.as_bytes());
            let comp_resp = pool
                .original
                .call("Compression.Zstd.CompressWithDict", &comp_args);
            let comp_out = match comp_resp {
                Ok(o) if o.status == RpcStatus::Ok => o,
                Ok(o) => {
                    let detail = String::from_utf8_lossy(&o.payload);
                    let reason = format!("[Step2 csharp 辞書圧縮] 失敗 ({:?}): {detail}", o.status);
                    let resp = FourEnvResponses {
                        original: Some(Ok(o)),
                        win: Err(String::from("Step2 失敗のため未実行")),
                        glibc: Err(String::from("Step2 失敗のため未実行")),
                        musl: Err(String::from("Step2 失敗のため未実行")),
                    };
                    return make_result(tc, false, reason, resp, None);
                }
                Err(e) => {
                    let reason = format!("[Step2 csharp 辞書圧縮] 通信エラー: {e}");
                    let resp = empty_responses(reason.clone());
                    return make_result(tc, false, reason, resp, None);
                }
            };
            (
                pool.call_all_parallel(tc.api_id, &comp_out.payload),
                Some(expected_payload.as_slice()),
            )
        }
    };

    let (passed, reason, ulp_measurement) = match evaluate_case(tc, &responses, expected_payload) {
        Ok(meas) => (true, String::new(), meas),
        Err((meas, msg)) => (false, msg, meas),
    };
    make_result(tc, passed, reason, responses, ulp_measurement)
}

fn make_result(
    tc: &TestCase,
    passed: bool,
    reason: String,
    responses: FourEnvResponses,
    ulp_measurement: Option<UlpMeasurement>,
) -> TestResult {
    TestResult {
        namespace: tc.namespace,
        api_id: tc.api_id,
        case_name: tc.case_name.clone(),
        mode: tc.mode,
        input_summary: tc.input_summary.clone(),
        passed,
        reason,
        responses,
        ulp_measurement,
    }
}

fn evaluate_case(
    tc: &TestCase,
    resp: &FourEnvResponses,
    expected_payload: Option<&[u8]>,
) -> Result<Option<UlpMeasurement>, (Option<UlpMeasurement>, String)> {
    if let Some(orig) = &resp.original {
        check_not_fatal("csharp", orig).map_err(|e| (None, e))?;
    }
    check_not_fatal("dotrs-win", &resp.win).map_err(|e| (None, e))?;
    check_not_fatal("dotrs-glibc", &resp.glibc).map_err(|e| (None, e))?;
    check_not_fatal("dotrs-musl", &resp.musl).map_err(|e| (None, e))?;

    if let Some(verifier) = tc.verifier {
        return verifier(resp).map(|()| None).map_err(|e| (None, e));
    }

    if let Some(spec) = tc.ulp_spec {
        return match evaluate_ulp_case(spec, resp) {
            Ok(meas) => Ok(Some(meas)),
            Err((meas, msg)) => Err((Some(meas), msg)),
        };
    }

    let plain_res = match tc.mode {
        CompareMode::Exact => {
            let orig = resp
                .original
                .as_ref()
                .ok_or_else(|| (None, String::from("Original 応答が欠落しています")))?;
            let o = expect_ok("csharp", orig).map_err(|e| (None, e))?;
            let w = expect_ok("dotrs-win", &resp.win).map_err(|e| (None, e))?;
            let g = expect_ok("dotrs-glibc", &resp.glibc).map_err(|e| (None, e))?;
            let m = expect_ok("dotrs-musl", &resp.musl).map_err(|e| (None, e))?;
            if let Some(exp) = expected_payload {
                ensure_bytes_equal("csharp(vs expected)", &o.payload, exp)
                    .map_err(|e| (None, e))?;
            }
            ensure_bytes_equal("dotrs-win", &w.payload, &o.payload).map_err(|e| (None, e))?;
            ensure_bytes_equal("dotrs-glibc", &g.payload, &o.payload).map_err(|e| (None, e))?;
            ensure_bytes_equal("dotrs-musl", &m.payload, &o.payload).map_err(|e| (None, e))?;
            Ok(())
        }
        CompareMode::Error => {
            let orig = resp
                .original
                .as_ref()
                .ok_or_else(|| (None, String::from("Original 応答が欠落しています")))?;
            expect_expected_error("csharp", orig).map_err(|e| (None, e))?;
            expect_expected_error("dotrs-win", &resp.win).map_err(|e| (None, e))?;
            expect_expected_error("dotrs-glibc", &resp.glibc).map_err(|e| (None, e))?;
            expect_expected_error("dotrs-musl", &resp.musl).map_err(|e| (None, e))?;
            Ok(())
        }
        CompareMode::Changed => {
            let orig = resp
                .original
                .as_ref()
                .ok_or_else(|| (None, String::from("Original 応答が欠落しています")))?;
            let _ = expect_ok_or_expected("csharp", orig).map_err(|e| (None, e))?;
            let w = expect_ok_or_expected("dotrs-win", &resp.win).map_err(|e| (None, e))?;
            let g = expect_ok_or_expected("dotrs-glibc", &resp.glibc).map_err(|e| (None, e))?;
            let m = expect_ok_or_expected("dotrs-musl", &resp.musl).map_err(|e| (None, e))?;
            ensure_outcome_equal("dotrs-glibc", g, w).map_err(|e| (None, e))?;
            ensure_outcome_equal("dotrs-musl", m, w).map_err(|e| (None, e))?;
            Ok(())
        }
        CompareMode::DotrsOnly => {
            let w = expect_ok_or_expected("dotrs-win", &resp.win).map_err(|e| (None, e))?;
            let g = expect_ok_or_expected("dotrs-glibc", &resp.glibc).map_err(|e| (None, e))?;
            let m = expect_ok_or_expected("dotrs-musl", &resp.musl).map_err(|e| (None, e))?;
            ensure_outcome_equal("dotrs-glibc", g, w).map_err(|e| (None, e))?;
            ensure_outcome_equal("dotrs-musl", m, w).map_err(|e| (None, e))?;
            Ok(())
        }
        CompareMode::OsSpecific => Err(String::from(
            "OsSpecific モードにはカスタム検証関数（verifier）が必要です",
        )),
        CompareMode::Ulp => Err(String::from("Ulp モードには ulp_spec が必要です")),
    };
    plain_res.map(|()| None).map_err(|e| (None, e))
}

fn check_not_fatal(env: &str, res: &Result<RpcOutcome, String>) -> Result<(), String> {
    match res {
        Ok(out) if out.status == RpcStatus::Fatal => {
            let detail = String::from_utf8_lossy(&out.payload);
            Err(format!("[{env}] Status=2 (Fatal): {detail}"))
        }
        Ok(_) => Ok(()),
        Err(err) => Err(format!("[{env}] 通信エラー: {err}")),
    }
}

pub fn expect_ok<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(out) if out.status == RpcStatus::Ok => Ok(out),
        Ok(out) => {
            let detail = String::from_utf8_lossy(&out.payload);
            Err(format!(
                "[{env}] Status=0 (Ok) を期待しましたが {:?} でした: {detail}",
                out.status
            ))
        }
        Err(e) => Err(format!("[{env}] エラー: {e}")),
    }
}

pub fn expect_expected_error(env: &str, res: &Result<RpcOutcome, String>) -> Result<(), String> {
    match res {
        Ok(out) if out.status == RpcStatus::ExpectedError => Ok(()),
        Ok(out) => Err(format!(
            "[{env}] Status=1 (ExpectedError) を期待しましたが {:?} (payload {} bytes) でした",
            out.status,
            out.payload.len()
        )),
        Err(e) => Err(format!("[{env}] エラー: {e}")),
    }
}

fn expect_ok_or_expected<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(out) if out.status == RpcStatus::Ok || out.status == RpcStatus::ExpectedError => Ok(out),
        Ok(out) => Err(format!(
            "[{env}] 予期しないステータス {:?} です",
            out.status
        )),
        Err(e) => Err(format!("[{env}] エラー: {e}")),
    }
}

pub fn ensure_bytes_equal(env: &str, actual: &[u8], expected: &[u8]) -> Result<(), String> {
    if actual == expected {
        return Ok(());
    }
    let pos = first_diff_offset(actual, expected);
    let act_preview = preview_bytes_around(actual, pos);
    let exp_preview = preview_bytes_around(expected, pos);
    Err(format!(
        "[{env}] ペイロード不一致 (actual={}B, expected={}B, first_diff={pos}, actual={act_preview}, expected={exp_preview})",
        actual.len(),
        expected.len()
    ))
}

fn ensure_outcome_equal(
    env: &str,
    actual: &RpcOutcome,
    expected: &RpcOutcome,
) -> Result<(), String> {
    if actual.status != expected.status {
        return Err(format!(
            "[{env}] ステータス不一致 (actual={:?}, expected={:?})",
            actual.status, expected.status
        ));
    }
    if actual.status == RpcStatus::Ok && actual.payload != expected.payload {
        let pos = first_diff_offset(&actual.payload, &expected.payload);
        return Err(format!(
            "[{env}] dotrs 3 環境間ペイロード不一致 (actual={} bytes, expected={} bytes, first_diff_byte={pos})",
            actual.payload.len(),
            expected.payload.len()
        ));
    }
    Ok(())
}

fn ensure_zip_host_os_diff_only(win: &[u8], glibc: &[u8]) -> Result<(), String> {
    if win.len() != glibc.len() {
        return Err(format!(
            "ZIP バイト長不一致: win={} bytes, glibc={} bytes",
            win.len(),
            glibc.len()
        ));
    }
    for (i, (&wb, &gb)) in win.iter().zip(glibc.iter()).enumerate() {
        if wb != gb && !(wb == 0x00 && gb == 0x03) {
            return Err(format!(
                "Host OS ID (0x00 vs 0x03) 以外の差分を検出: offset={i}, win=0x{wb:02X}, glibc=0x{gb:02X}"
            ));
        }
    }
    Ok(())
}

fn preview_bytes_around(bytes: &[u8], pos: usize) -> String {
    let start = pos.saturating_sub(8);
    let end = pos.saturating_add(24).min(bytes.len());
    let Some(slice) = bytes.get(start..end) else {
        return String::from("(none)");
    };
    let mut out = String::new();
    for &b in slice {
        if (0x20..=0x7E).contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\x{b:02X}"));
        }
    }
    format!("\"{out}\"")
}

fn first_diff_offset(a: &[u8], b: &[u8]) -> usize {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a.get(i) != b.get(i) {
            return i;
        }
    }
    min_len
}
