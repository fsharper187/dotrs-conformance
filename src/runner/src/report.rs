use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Collections::Dictionary;
use dotrs::System::IO::{Directory, File, IoResult, PathBuf};
use dotrs::System::JstDateTime;
use dotrs_conformance_shared::{RpcOutcome, RpcStatus};

use crate::build::BuildSummary;
use crate::cli::RunnerConfig;
use crate::engine::{CompareMode, RunSummary, TestResult};
use crate::ulp::UlpCategory;

struct NamespaceStat {
    name: &'static str,
    total: usize,
    passed: usize,
    failed: usize,
}

#[derive(Clone, Copy)]
struct UlpCatStat {
    total: usize,
    passed: usize,
    failed: usize,
    dotrs_mismatch: usize,
    pass_max_ulp: Option<u64>,
    all_max_ulp: u64,
    zero_cancel_hits: usize,
}

/// テスト全件完了後にメモリ上の結果を一括で Markdown レポートへ書き出します。
pub fn write_markdown_report(
    out_path: &PathBuf,
    cfg: &RunnerConfig,
    build_summary: &BuildSummary,
    run_summary: &RunSummary,
) -> IoResult<()> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_str().is_empty() {
            Directory::create_all(parent)?;
        }
    }

    let md = build_markdown_string(cfg, build_summary, run_summary);
    File::write_all_text(out_path, &md)
}

fn build_markdown_string(
    cfg: &RunnerConfig,
    build_summary: &BuildSummary,
    run_summary: &RunSummary,
) -> String {
    let mut out = String::new();
    let now_str = JstDateTime::now().to_iso8601();
    let filter_str = cfg.filter.as_deref().unwrap_or("なし（全件実行）");

    out.push_str("# dotrs-conformance 適合テスト実行レポート\n\n");
    out.push_str("## 1. 実行情報\n\n");
    out.push_str("| 項目 | 内容 |\n");
    out.push_str("| :--- | :--- |\n");
    out.push_str(&format!("| 実行日時 (JST) | `{now_str}` |\n"));
    out.push_str(&format!("| 同時並列数 (`--jobs`) | `{}` |\n", cfg.jobs));
    out.push_str(&format!("| フィルタ (`--filter`) | `{filter_str}` |\n"));

    if build_summary.skipped {
        out.push_str("| 事前ビルド (`--skip-build`) | スキップ |\n");
    } else {
        out.push_str(&format!(
            "| 事前ビルド合計所要時間 | `{}` ms ({}.{:03} s) |\n",
            build_summary.total_elapsed_ms,
            build_summary.total_elapsed_ms / 1000,
            (build_summary.total_elapsed_ms % 1000).abs()
        ));
        for rec in &build_summary.records {
            out.push_str(&format!(
                "| ビルド: {} | `{}` ms ({}.{:03} s) |\n",
                rec.target_name,
                rec.elapsed_ms,
                rec.elapsed_ms / 1000,
                (rec.elapsed_ms % 1000).abs()
            ));
        }
    }

    out.push_str(&format!(
        "| テスト実行所要時間 | `{}` ms ({}.{:03} s) |\n\n",
        run_summary.elapsed_ms,
        run_summary.elapsed_ms / 1000,
        (run_summary.elapsed_ms % 1000).abs()
    ));

    out.push_str("## 2. 総合合否サマリ\n\n");
    let overall_badge = if run_summary.failed == 0 && run_summary.executed > 0 {
        "PASS（全件適合）"
    } else if run_summary.executed == 0 {
        "対象ケース 0 件"
    } else {
        "FAIL（不適合あり）"
    };
    out.push_str("| 指標 | 値 |\n");
    out.push_str("| :--- | :--- |\n");
    out.push_str(&format!("| 総合判定 | **{overall_badge}** |\n"));
    out.push_str(&format!(
        "| 登録テスト総数 | `{}` |\n",
        run_summary.total_defined
    ));
    out.push_str(&format!("| 実行件数 | `{}` |\n", run_summary.executed));
    out.push_str(&format!("| PASS | `{}` |\n", run_summary.passed));
    out.push_str(&format!("| FAIL | `{}` |\n\n", run_summary.failed));

    out.push_str("## 3. 比較モード別集計\n\n");
    out.push_str("| 比較モード | 合計 | PASS | FAIL |\n");
    out.push_str("| :--- | ---: | ---: | ---: |\n");
    for mode in CompareMode::all() {
        let mut total = 0usize;
        let mut passed = 0usize;
        let mut failed = 0usize;
        for r in &run_summary.results {
            if r.mode == mode {
                total = total.saturating_add(1);
                if r.passed {
                    passed = passed.saturating_add(1);
                } else {
                    failed = failed.saturating_add(1);
                }
            }
        }
        out.push_str(&format!(
            "| `{}` | `{total}` | `{passed}` | `{failed}` |\n",
            mode.as_str()
        ));
    }
    out.push_str(&format!(
        "| **合計** | **`{}`** | **`{}`** | **`{}`** |\n\n",
        run_summary.executed, run_summary.passed, run_summary.failed
    ));

    append_ulp_section(&mut out, &run_summary.results);

    out.push_str("## 5. 名前空間別集計\n\n");
    out.push_str("| 名前空間 | 合計 | PASS | FAIL |\n");
    out.push_str("| :--- | ---: | ---: | ---: |\n");
    let ns_stats = aggregate_namespaces(&run_summary.results);
    for st in &ns_stats {
        out.push_str(&format!(
            "| `{}` | `{}` | `{}` | `{}` |\n",
            st.name, st.total, st.passed, st.failed
        ));
    }
    out.push('\n');

    out.push_str("## 6. FAIL ケース詳細\n\n");
    if run_summary.failed == 0 {
        out.push_str(
            "FAIL ケースは 0 件です。すべての実行ケースが 4 環境適合基準を満たしています。\n",
        );
    } else {
        for r in &run_summary.results {
            if r.passed {
                continue;
            }
            out.push_str(&format!("### `{}` — `{}`\n\n", r.api_id, r.case_name));
            out.push_str(&format!("- **名前空間:** `{}`\n", r.namespace));
            out.push_str(&format!("- **比較モード:** `{}`\n", r.mode.as_str()));
            out.push_str(&format!("- **入力:** {}\n", r.input_summary));
            out.push_str(&format!("- **失敗理由:** {}\n\n", r.reason));
            out.push_str("| 環境 | ステータス | ペイロード概要 |\n");
            out.push_str("| :--- | :--- | :--- |\n");
            if let Some(orig) = &r.responses.original {
                append_env_row(&mut out, "csharp (.NET 11)", orig);
            } else {
                out.push_str("| csharp (.NET 11) | スキップ | DotrsOnly のため未実行 |\n");
            }
            append_env_row(&mut out, "dotrs-win", &r.responses.win);
            append_env_row(&mut out, "dotrs-glibc", &r.responses.glibc);
            append_env_row(&mut out, "dotrs-musl", &r.responses.musl);
            out.push('\n');
        }
    }

    out
}

fn append_ulp_section(out: &mut String, results: &[TestResult]) {
    let mut stats = [UlpCatStat {
        total: 0,
        passed: 0,
        failed: 0,
        dotrs_mismatch: 0,
        pass_max_ulp: None,
        all_max_ulp: 0,
        zero_cancel_hits: 0,
    }; 12];
    let mut ulp_total = 0usize;
    let mut dotrs_mismatch_total = 0usize;

    for r in results {
        let Some(meas) = r.ulp_measurement else {
            continue;
        };
        ulp_total = ulp_total.saturating_add(1);
        if !meas.dotrs_consistent {
            dotrs_mismatch_total = dotrs_mismatch_total.saturating_add(1);
        }
        if let Some(st) = stats.get_mut(meas.category.index()) {
            st.total = st.total.saturating_add(1);
            if r.passed {
                st.passed = st.passed.saturating_add(1);
                st.pass_max_ulp = Some(match st.pass_max_ulp {
                    Some(prev) => prev.max(meas.csharp_max_ulp),
                    None => meas.csharp_max_ulp,
                });
            } else {
                st.failed = st.failed.saturating_add(1);
            }
            if !meas.dotrs_consistent {
                st.dotrs_mismatch = st.dotrs_mismatch.saturating_add(1);
            }
            if meas.csharp_max_ulp > st.all_max_ulp {
                st.all_max_ulp = meas.csharp_max_ulp;
            }
            st.zero_cancel_hits = st.zero_cancel_hits.saturating_add(meas.zero_cancel_hits);
        }
    }

    out.push_str("## 4. v1.1 数学・Numerics 2段階 ULP 精度集計\n\n");
    if ulp_total == 0 {
        out.push_str("ULP 検証対象ケースは 0 件です。\n\n");
        return;
    }
    out.push_str(&format!(
        "- **第 1 段階（`dotrs-win` / `dotrs-glibc` / `dotrs-musl` 3 環境間 0 ULP 完全一致）:** 対象 `{ulp_total}` 件 / 不一致 `{dotrs_mismatch_total}` 件\n\n"
    ));
    out.push_str("| カテゴリ | 件数 | PASS | FAIL | 3環境不一致 | PASS最大ULP | 全体最大ULP | 許容上限 ULP | 相殺ガード適用 |\n");
    out.push_str("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for cat in UlpCategory::all() {
        let Some(st) = stats.get(cat.index()) else {
            continue;
        };
        if st.total == 0 {
            continue;
        }
        let pass_max_str = match st.pass_max_ulp {
            Some(v) => format!("`{v}`"),
            None => String::from("-"),
        };
        out.push_str(&format!(
            "| {} | `{}` | `{}` | `{}` | `{}` | {} | `{}` | `{}` | `{}` |\n",
            cat.label(),
            st.total,
            st.passed,
            st.failed,
            st.dotrs_mismatch,
            pass_max_str,
            st.all_max_ulp,
            cat.default_max_ulp(),
            st.zero_cancel_hits
        ));
    }
    out.push('\n');
}

fn aggregate_namespaces(results: &[TestResult]) -> Vec<NamespaceStat> {
    let mut index_map: Dictionary<&'static str, usize> = Dictionary::new();
    let mut stats: Vec<NamespaceStat> = Vec::new();

    for r in results {
        let idx = match index_map.get(r.namespace).copied() {
            Some(i) => i,
            None => {
                let i = stats.len();
                let _ = index_map.insert(r.namespace, i);
                stats.push(NamespaceStat {
                    name: r.namespace,
                    total: 0,
                    passed: 0,
                    failed: 0,
                });
                i
            }
        };
        if let Some(st) = stats.get_mut(idx) {
            st.total = st.total.saturating_add(1);
            if r.passed {
                st.passed = st.passed.saturating_add(1);
            } else {
                st.failed = st.failed.saturating_add(1);
            }
        }
    }
    stats
}

fn append_env_row(out: &mut String, env_name: &str, res: &Result<RpcOutcome, String>) {
    match res {
        Ok(outcome) => {
            let status_str = match outcome.status {
                RpcStatus::Ok => "Ok (0)",
                RpcStatus::ExpectedError => "ExpectedError (1)",
                RpcStatus::Fatal => "Fatal (2)",
            };
            let summary = summarize_payload(&outcome.payload, outcome.status != RpcStatus::Ok);
            out.push_str(&format!("| {env_name} | `{status_str}` | {summary} |\n"));
        }
        Err(err) => {
            out.push_str(&format!("| {env_name} | `TransportError` | `{err}` |\n"));
        }
    }
}

fn summarize_payload(payload: &[u8], prefer_utf8: bool) -> String {
    if payload.is_empty() {
        return String::from("`0 bytes`");
    }
    if prefer_utf8 {
        if let Ok(text) = core::str::from_utf8(payload) {
            return format!("`{} bytes`: `{text}`", payload.len());
        }
    }
    let preview_len = payload.len().min(24);
    let mut hex = String::with_capacity(preview_len.saturating_mul(2));
    for byte in payload.iter().take(preview_len) {
        hex.push_str(&format!("{byte:02x}"));
    }
    if payload.len() > preview_len {
        format!("`{} bytes`: `0x{hex}...`", payload.len())
    } else {
        format!("`{} bytes`: `0x{hex}`", payload.len())
    }
}
