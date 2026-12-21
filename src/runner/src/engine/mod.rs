mod eval;

pub use self::eval::expect_expected_error;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use dotrs::System::Diagnostics::Stopwatch;
use dotrs::System::Threading::{Mutex, ThreadHandle, spawn_thread};
use dotrs_conformance_shared::PayloadWriter;

use self::eval::run_single_case;
use crate::client::{FourEnvResponses, ServerPool};
use crate::ulp::{PayloadLayout, UlpCategory, UlpMeasurement, UlpSpec};

/// 適合テストの比較モードです。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareMode {
    /// Original (.NET 11) と dotrs 3 環境すべてが同一の正常応答（Ok + バイト完全一致）
    Exact,
    /// Original と dotrs 3 環境すべてが想定内エラー（Status = 1 ExpectedError）
    Error,
    /// 設計仕様に基づく意図的仕様差分（カスタム検証または dotrs 3 環境一致＋Original 正常/想定内応答）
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

/// 双方向クロス生成の決定論モードです。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProduceDeterminism {
    /// dotrs 3 環境の生成バイト列が 1 ビット完全一致
    ByteIdentical,
    /// dotrs-glibc == dotrs-musl が 1 ビット一致、dotrs-win との差分は PKWARE Host OS ID (0x00 vs 0x03) のみ
    ZipHostOsDiffOnly,
}

/// テストケースの呼び出しプランです。
#[derive(Clone)]
pub enum CallPlan {
    /// 単発呼び出し（Direct）
    Direct { args: Vec<u8> },
    /// ① .NET 11 生成 → ② 4 環境並列消費
    CrossOriginalToDotrs {
        produce_api_id: &'static str,
        produce_args: Vec<u8>,
        consume_prefix_args: Vec<u8>,
        expected_payload: Option<Vec<u8>>,
    },
    /// ① dotrs 3 環境生成（決定論一致確認） → ② 4 環境並列消費
    CrossDotrsToOriginal {
        produce_api_id: &'static str,
        produce_args: Vec<u8>,
        consume_prefix_args: Vec<u8>,
        determinism: ProduceDeterminism,
        expected_payload: Option<Vec<u8>>,
    },
    /// ① dotrs 3 環境で辞書学習 → ② .NET 11 で辞書圧縮 → ③ 4 環境並列で辞書解凍
    CrossThreeStageDict {
        train_args: Vec<u8>,
        quality: i32,
        target_raw: Vec<u8>,
        expected_payload: Vec<u8>,
    },
}

/// 単一の適合テストケース定義です。
#[derive(Clone)]
pub struct TestCase {
    pub namespace: &'static str,
    pub api_id: &'static str,
    pub case_name: String,
    pub mode: CompareMode,
    pub input_summary: String,
    pub plan: CallPlan,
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
            plan: CallPlan::Direct { args: w.into_vec() },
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
            plan: CallPlan::Direct { args: w.into_vec() },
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
            plan: CallPlan::Direct { args: w.into_vec() },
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
            plan: CallPlan::Direct { args: w.into_vec() },
            verifier: None,
            ulp_spec: Some(UlpSpec {
                category,
                layout,
                max_ulp: 0,
                allow_zero_cancel: false,
            }),
        });
    }

    /// 双方向クロス検証（.NET 11 生成 → 4 環境消費）を追加します。
    pub fn add_cross_orig_to_dotrs(
        &mut self,
        namespace: &'static str,
        consume_api_id: &'static str,
        case_name: impl Into<String>,
        mode: CompareMode,
        input_summary: impl Into<String>,
        produce_api_id: &'static str,
        build_produce: impl FnOnce(&mut PayloadWriter),
        build_prefix: impl FnOnce(&mut PayloadWriter),
        expected_payload: Option<Vec<u8>>,
        verifier: Option<VerifyFn>,
    ) {
        let mut wp = PayloadWriter::new();
        build_produce(&mut wp);
        let mut wc = PayloadWriter::new();
        build_prefix(&mut wc);
        self.cases.push(TestCase {
            namespace,
            api_id: consume_api_id,
            case_name: case_name.into(),
            mode,
            input_summary: input_summary.into(),
            plan: CallPlan::CrossOriginalToDotrs {
                produce_api_id,
                produce_args: wp.into_vec(),
                consume_prefix_args: wc.into_vec(),
                expected_payload,
            },
            verifier,
            ulp_spec: None,
        });
    }

    /// 双方向クロス検証（dotrs 3 環境生成 → 4 環境消費）を追加します。
    pub fn add_cross_dotrs_to_orig(
        &mut self,
        namespace: &'static str,
        consume_api_id: &'static str,
        case_name: impl Into<String>,
        mode: CompareMode,
        input_summary: impl Into<String>,
        produce_api_id: &'static str,
        build_produce: impl FnOnce(&mut PayloadWriter),
        build_prefix: impl FnOnce(&mut PayloadWriter),
        determinism: ProduceDeterminism,
        expected_payload: Option<Vec<u8>>,
        verifier: Option<VerifyFn>,
    ) {
        let mut wp = PayloadWriter::new();
        build_produce(&mut wp);
        let mut wc = PayloadWriter::new();
        build_prefix(&mut wc);
        self.cases.push(TestCase {
            namespace,
            api_id: consume_api_id,
            case_name: case_name.into(),
            mode,
            input_summary: input_summary.into(),
            plan: CallPlan::CrossDotrsToOriginal {
                produce_api_id,
                produce_args: wp.into_vec(),
                consume_prefix_args: wc.into_vec(),
                determinism,
                expected_payload,
            },
            verifier,
            ulp_spec: None,
        });
    }

    /// 3 段辞書クロス検証（dotrs 学習 → .NET 11 辞書圧縮 → 4 環境辞書解凍）を追加します。
    pub fn add_three_stage_dict(
        &mut self,
        namespace: &'static str,
        api_id: &'static str,
        case_name: impl Into<String>,
        input_summary: impl Into<String>,
        build_train: impl FnOnce(&mut PayloadWriter),
        quality: i32,
        target_raw: Vec<u8>,
    ) {
        let mut wt = PayloadWriter::new();
        build_train(&mut wt);
        let mut expected_w = PayloadWriter::new();
        expected_w.write_bytes(&target_raw);
        self.cases.push(TestCase {
            namespace,
            api_id,
            case_name: case_name.into(),
            mode: CompareMode::Exact,
            input_summary: input_summary.into(),
            plan: CallPlan::CrossThreeStageDict {
                train_args: wt.into_vec(),
                quality,
                target_raw,
                expected_payload: expected_w.into_vec(),
            },
            verifier: None,
            ulp_spec: None,
        });
    }

    /// XML 向け双方向クロス検証（.NET 11 生成 → 4 環境消費）を追加します。
    pub fn add_xml_cross_orig_to_dotrs(
        &mut self,
        namespace: &'static str,
        consume_api_id: &'static str,
        case_name: impl Into<String>,
        input_summary: impl Into<String>,
        produce_api_id: &'static str,
        build_produce: impl FnOnce(&mut PayloadWriter),
        build_prefix: impl FnOnce(&mut PayloadWriter),
    ) {
        self.add_cross_orig_to_dotrs(
            namespace,
            consume_api_id,
            case_name,
            CompareMode::Exact,
            input_summary,
            produce_api_id,
            build_produce,
            build_prefix,
            None,
            None,
        );
    }

    /// XML 向け双方向クロス検証（dotrs 3 環境生成 → 4 環境消費）を追加します。
    pub fn add_xml_cross_dotrs_to_orig(
        &mut self,
        namespace: &'static str,
        consume_api_id: &'static str,
        case_name: impl Into<String>,
        input_summary: impl Into<String>,
        produce_api_id: &'static str,
        build_produce: impl FnOnce(&mut PayloadWriter),
        build_prefix: impl FnOnce(&mut PayloadWriter),
    ) {
        self.add_cross_dotrs_to_orig(
            namespace,
            consume_api_id,
            case_name,
            CompareMode::Exact,
            input_summary,
            produce_api_id,
            build_produce,
            build_prefix,
            ProduceDeterminism::ByteIdentical,
            None,
            None,
        );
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
        handles.push(handle);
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
