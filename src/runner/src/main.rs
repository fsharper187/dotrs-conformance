#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]
#![windows_subsystem = "console"]

extern crate alloc;

mod build;
mod cli;
mod client;
mod engine;
mod report;
mod suites;
mod ulp;

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use dotrs::System::Console;

use crate::build::{BuildSummary, build_all_servers};
use crate::cli::{detect_repo_root, help_text, parse_args, resolve_output_path};
use crate::client::ServerPool;
use crate::engine::{SuiteRegistry, execute_suites};
use crate::report::write_markdown_report;

fn runner_main() -> i32 {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            Console::write_error_line(&format!("引数エラー: {e}"));
            Console::write_error_line(help_text());
            return 2;
        }
    };

    if cfg.show_help {
        Console::write(help_text());
        return 0;
    }

    let repo_root = match detect_repo_root() {
        Ok(p) => p,
        Err(e) => {
            Console::write_error_line(&format!("環境検出エラー: {e}"));
            return 2;
        }
    };

    let build_summary = if cfg.skip_build {
        Console::write_line("[1/4] サーバー事前ビルドをスキップします (--skip-build)");
        BuildSummary {
            total_elapsed_ms: 0,
            skipped: true,
            records: Vec::new(),
        }
    } else {
        Console::write_line("[1/4] 4 環境サーバーを並列ビルド中...");
        match build_all_servers(&repo_root) {
            Ok(summary) => {
                for rec in &summary.records {
                    Console::write_line(&format!(
                        "  - {} : {}.{:03}s",
                        rec.target_name,
                        rec.elapsed_ms / 1000,
                        (rec.elapsed_ms % 1000).abs()
                    ));
                }
                Console::write_line(&format!(
                    "  合計ビルド時間: {}.{:03}s",
                    summary.total_elapsed_ms / 1000,
                    (summary.total_elapsed_ms % 1000).abs()
                ));
                summary
            }
            Err(e) => {
                Console::write_error_line(&e);
                return 1;
            }
        }
    };

    Console::write_line("[2/4] 4 環境常駐 RPC サーバーを起動中...");
    let pool = match ServerPool::start_all(&repo_root) {
        Ok(p) => Arc::new(p),
        Err(e) => {
            Console::write_error_line(&e);
            return 1;
        }
    };

    let mut suite_registry = SuiteRegistry::new();
    suites::register_all(&mut suite_registry);

    Console::write_line(&format!(
        "[3/4] 適合テストを実行中 (並列数: {}, 登録総数: {})...",
        cfg.jobs,
        suite_registry.cases().len()
    ));
    let run_summary = match execute_suites(
        Arc::clone(&pool),
        &suite_registry,
        cfg.jobs,
        cfg.filter.as_deref(),
    ) {
        Ok(s) => s,
        Err(e) => {
            pool.shutdown_all();
            Console::write_error_line(&format!("テスト実行エンジンエラー: {e}"));
            return 1;
        }
    };

    pool.shutdown_all();

    let out_abs = resolve_output_path(&repo_root, &cfg.output_path);
    Console::write_line(&format!(
        "[4/4] レポートを一括出力中 ({})...",
        cfg.output_path
    ));
    if let Err(e) = write_markdown_report(&out_abs, &cfg, &build_summary, &run_summary) {
        Console::write_error_line(&format!("レポート書き込みエラー: {e}"));
        return 1;
    }

    Console::write_line(&format!(
        "完了: 実行={}, PASS={}, FAIL={}, 所要={}.{:03}s",
        run_summary.executed,
        run_summary.passed,
        run_summary.failed,
        run_summary.elapsed_ms / 1000,
        (run_summary.elapsed_ms % 1000).abs()
    ));

    if run_summary.failed > 0 {
        for r in &run_summary.results {
            if !r.passed {
                Console::write_error_line(&format!(
                    "  FAIL [{}] {}: {}",
                    r.api_id, r.case_name, r.reason
                ));
            }
        }
        return 1;
    }

    0
}

dotrs::entry!(runner_main);
