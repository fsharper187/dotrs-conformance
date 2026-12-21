use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use dotrs::System::Diagnostics::Stopwatch;
use dotrs::System::Threading::{Mutex, ThreadHandle, spawn_thread};
use dotrs_conformance_shared::{PayloadWriter, RpcOutcome, RpcStatus};

use crate::client::{FourEnvResponses, ServerPool};
use crate::ulp::{PayloadLayout, UlpCategory, UlpMeasurement, UlpSpec, evaluate_ulp_case};

/// 適合テストの比較モードです。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareMode {
    /// Original (.NET 11) と dotrs 3 環境すべてが同一の正常応答（Ok + バイト完全一致）
    Exact,
    /// Original と dotrs 3 環境すべてが想定内エラー（Status = 1 ExpectedError）
    Error,
    /// `design-and-differences.md` に基づく意図的仕様差分（カスタム検証または dotrs 3 環境一致＋Original 正常/想定内応答）
    Changed,
    /// `dotrs` 独自拡張 API（dotrs 3 環境のみで実行・3 環境一致検証）
    DotrsOnly,
    /// OS 固有の正当な差異を含むテスト（カスタム検証関数で環境ごとに判定）
    OsSpecific,
    /// 2 段階 ULP 精度・決定論突合（第 1 段階: dotrs 3 環境間 0 ULP 完全一致、第 2 段階: 対 .NET 11 ULP 上限検証）
    Ulp,
}

impl CompareMode {
    /// 表示名を返します。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "Exact",
            Self::Error => "Error",
            Self::Changed => "Changed",
            Self::DotrsOnly => "DotrsOnly",
            Self::OsSpecific => "OsSpecific",
            Self::Ulp => "Ulp",
        }
    }

    /// 全比較モードの一覧を返します。
    pub const fn all() -> [Self; 6] {
        [
            Self::Exact,
            Self::Error,
            Self::Changed,
            Self::DotrsOnly,
            Self::OsSpecific,
            Self::Ulp,
        ]
    }
}

/// カスタム検証関数型です。
pub type VerifyFn = fn(&FourEnvResponses) -> Result<(), String>;

/// 単一の適合テストケース定義です。
#[derive(Clone)]
pub struct TestCase {
    pub namespace: &'static str,
    pub api_id: &'static str,
    pub case_name: String,
    pub mode: CompareMode,
    pub input_summary: String,
    pub args: Vec<u8>,
    pub verifier: Option<VerifyFn>,
    pub ulp_spec: Option<UlpSpec>,
}

/// テストケースを実行するためのビルダー / レジストリです。
pub struct SuiteRegistry {
    cases: Vec<TestCase>,
}

impl SuiteRegistry {
    /// 空のレジストリを生成します。
    pub const fn new() -> Self {
        Self { cases: Vec::new() }
    }

    /// テストケースを 1 件追加します。
    pub fn add(
        &mut self,
        namespace: &'static str,
        api_id: &'static str,
        case_name: impl Into<String>,
        mode: CompareMode,
        input_summary: impl Into<String>,
        build_args: impl FnOnce(&mut PayloadWriter),
    ) {
        let mut w = PayloadWriter::new();
        build_args(&mut w);
        self.cases.push(TestCase {
            namespace,
            api_id,
            case_name: case_name.into(),
            mode,
            input_summary: input_summary.into(),
            args: w.into_vec(),
            verifier: None,
            ulp_spec: None,
        });
    }

    /// カスタム検証関数付きでテストケースを 1 件追加します。
    pub fn add_with_verifier(
        &mut self,
        namespace: &'static str,
        api_id: &'static str,
        case_name: impl Into<String>,
        mode: CompareMode,
        input_summary: impl Into<String>,
        build_args: impl FnOnce(&mut PayloadWriter),
        verifier: VerifyFn,
    ) {
        let mut w = PayloadWriter::new();
        build_args(&mut w);
        self.cases.push(TestCase {
            namespace,
            api_id,
            case_name: case_name.into(),
            mode,
            input_summary: input_summary.into(),
            args: w.into_vec(),
            verifier: Some(verifier),
            ulp_spec: None,
        });
    }

    /// 2 段階 ULP 検証仕様付きでテストケースを 1 件追加します。
    pub fn add_ulp(
        &mut self,
        namespace: &'static str,
        api_id: &'static str,
        case_name: impl Into<String>,
        spec: UlpSpec,
        input_summary: impl Into<String>,
        build_args: impl FnOnce(&mut PayloadWriter),
    ) {
        let mut w = PayloadWriter::new();
        build_args(&mut w);
        self.cases.push(TestCase {
            namespace,
            api_id,
            case_name: case_name.into(),
            mode: CompareMode::Ulp,
            input_summary: input_summary.into(),
            args: w.into_vec(),
            verifier: None,
            ulp_spec: Some(spec),
        });
    }

    /// 0 ULP 完全一致（ビット・バイト完全一致）仕様付きでテストケースを 1 件追加します。
    pub fn add_exact_ulp(
        &mut self,
        namespace: &'static str,
        api_id: &'static str,
        case_name: impl Into<String>,
        category: UlpCategory,
        layout: PayloadLayout,
        input_summary: impl Into<String>,
        build_args: impl FnOnce(&mut PayloadWriter),
    ) {
        let mut w = PayloadWriter::new();
        build_args(&mut w);
        let mode = match layout {
            PayloadLayout::RawExact => CompareMode::Exact,
            _ => CompareMode::Ulp,
        };
        self.cases.push(TestCase {
            namespace,
            api_id,
            case_name: case_name.into(),
            mode,
            input_summary: input_summary.into(),
            args: w.into_vec(),
            verifier: None,
            ulp_spec: Some(UlpSpec {
                category,
                layout,
                max_ulp: 0,
                allow_zero_cancel: false,
            }),
        });
    }

    /// 登録済みケース一覧の参照を返します。
    pub fn cases(&self) -> &[TestCase] {
        &self.cases
    }
}

/// 単一テストケースの実行結果です。
#[derive(Clone, Debug)]
pub struct TestResult {
    pub namespace: &'static str,
    pub api_id: &'static str,
    pub case_name: String,
    pub mode: CompareMode,
    pub input_summary: String,
    pub passed: bool,
    pub reason: String,
    pub responses: FourEnvResponses,
    pub ulp_measurement: Option<UlpMeasurement>,
}

/// 全実行結果のまとめです。
#[derive(Clone, Debug)]
pub struct RunSummary {
    pub total_defined: usize,
    pub executed: usize,
    pub passed: usize,
    pub failed: usize,
    pub elapsed_ms: i64,
    pub results: Vec<TestResult>,
}

/// フィルタで対象を絞り、指定並列数で全テストを実行します。
pub fn execute_suites(
    pool: Arc<ServerPool>,
    registry: &SuiteRegistry,
    jobs: usize,
    filter: Option<&str>,
) -> Result<RunSummary, String> {
    let total_defined = registry.cases().len();
    let mut selected: Vec<TestCase> = Vec::new();
    for tc in registry.cases() {
        let matched = match filter {
            Some(f) => {
                tc.namespace.contains(f) || tc.api_id.contains(f) || tc.case_name.contains(f)
            }
            None => true,
        };
        if matched {
            selected.push(tc.clone());
        }
    }

    let executed = selected.len();
    let sw = Stopwatch::start_new();

    if executed == 0 {
        return Ok(RunSummary {
            total_defined,
            executed: 0,
            passed: 0,
            failed: 0,
            elapsed_ms: sw.elapsed_millis(),
            results: Vec::new(),
        });
    }

    let worker_count = jobs.clamp(1, executed);
    let next_idx = Arc::new(AtomicUsize::new(0));
    let cases_arc = Arc::new(selected);
    let out_slots: Arc<Mutex<Vec<Option<TestResult>>>> =
        Arc::new(Mutex::new(alloc::vec![None; executed]));

    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let pool_c = Arc::clone(&pool);
        let idx_c = Arc::clone(&next_idx);
        let cases_c = Arc::clone(&cases_arc);
        let out_c = Arc::clone(&out_slots);

        let Some(handle) = spawn_thread(move || {
            loop {
                let idx = idx_c.fetch_add(1, Ordering::Relaxed);
                let Some(tc) = cases_c.get(idx) else {
                    break;
                };
                let res = run_single_case(&pool_c, tc);
                let mut guard = out_c.lock();
                if let Some(slot) = guard.get_mut(idx) {
                    *slot = Some(res);
                }
            }
        }) else {
            return Err(String::from("テストワーカースレッドの起動に失敗しました"));
        };
        handles.push(h_unwrap_identity(handle));
    }

    for h in handles {
        let _ = h.join();
    }

    let elapsed_ms = sw.elapsed_millis();
    let mut guard = out_slots.lock();
    let mut results = Vec::with_capacity(executed);
    let mut passed = 0usize;
    let mut failed = 0usize;

    for slot in guard.iter_mut() {
        if let Some(r) = slot.take() {
            if r.passed {
                passed = passed.saturating_add(1);
            } else {
                failed = failed.saturating_add(1);
            }
            results.push(r);
        }
    }

    Ok(RunSummary {
        total_defined,
        executed,
        passed,
        failed,
        elapsed_ms,
        results,
    })
}

fn h_unwrap_identity(handle: ThreadHandle) -> ThreadHandle {
    handle
}

fn run_single_case(pool: &ServerPool, tc: &TestCase) -> TestResult {
    let responses = match tc.mode {
        CompareMode::DotrsOnly => pool.call_dotrs_parallel(tc.api_id, &tc.args),
        _ => pool.call_all_parallel(tc.api_id, &tc.args),
    };

    let (passed, reason, ulp_measurement) = match evaluate_case(tc, &responses) {
        Ok(meas) => (true, String::new(), meas),
        Err((meas, msg)) => (false, msg, meas),
    };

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

fn expect_ok<'a>(env: &str, res: &'a Result<RpcOutcome, String>) -> Result<&'a RpcOutcome, String> {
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

fn expect_expected_error(env: &str, res: &Result<RpcOutcome, String>) -> Result<(), String> {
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

fn ensure_bytes_equal(env: &str, actual: &[u8], expected: &[u8]) -> Result<(), String> {
    if actual == expected {
        return Ok(());
    }
    let pos = first_diff_offset(actual, expected);
    Err(format!(
        "[{env}] ペイロード不一致 (actual={} bytes, expected={} bytes, first_diff_byte={pos})",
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

fn first_diff_offset(a: &[u8], b: &[u8]) -> usize {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a.get(i) != b.get(i) {
            return i;
        }
    }
    min_len
}
