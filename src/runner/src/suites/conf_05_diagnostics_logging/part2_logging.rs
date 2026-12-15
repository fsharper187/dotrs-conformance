use crate::engine::{CompareMode, SuiteRegistry};

use super::verifiers::{verify_bools_1, verify_bools_2, verify_bools_3, verify_bools_4};

const NS: &str = "System.Logging";

/// `System.Logging` 名前空間の適合テストケース群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        NS,
        "System.Logging.LogLevel.Properties",
        "all_variants_ord_str_short_display",
        CompareMode::DotrsOnly,
        "LogLevel 全7バリアントの repr(u8), Ord 順序, as_str, short_label, Display",
        |_| {},
        verify_bools_2,
    );

    reg.add_with_verifier(
        NS,
        "System.Logging.ColorChoice.Variants",
        "default_auto_and_variants",
        CompareMode::DotrsOnly,
        "ColorChoice::default (Auto) および Always / Never 比較・Debug",
        |_| {},
        verify_bools_1,
    );

    reg.add_with_verifier(
        NS,
        "System.Logging.NullLogger.Behavior",
        "null_logger_all_levels_disabled",
        CompareMode::DotrsOnly,
        "NullLogger / NULL_LOGGER の全レベル is_enabled==false と無操作 log",
        |_| {},
        verify_bools_1,
    );

    reg.add_with_verifier(
        NS,
        "System.Logging.Logger.CustomInMemory",
        "custom_logger_filter_kv_timestamp_multithread",
        CompareMode::DotrsOnly,
        "カスタム Logger トレイト実装: メモリ収集, timestamp, key_values, 4スレッド並行記録",
        |_| {},
        verify_bools_3,
    );

    reg.add_with_verifier(
        NS,
        "System.Logging.ConsoleLogger.BuilderAndFilter",
        "const_builder_default_and_filter_matrix",
        CompareMode::DotrsOnly,
        "ConsoleLogger const ビルダー (with_stderr/with_color/with_jst), Default, フィルタ抑止",
        |_| {},
        verify_bools_3,
    );

    reg.add_with_verifier(
        NS,
        "System.Logging.ConsoleLogger.FormatRecord",
        "utc_jst_target_kv_escape_ansi_color_auto_ts",
        CompareMode::DotrsOnly,
        "format_record: UTC/JST時刻, 空ターゲット省略, KVクォート/エスケープ, ANSIカラー7種, 自動時刻補完",
        |_| {},
        verify_bools_4,
    );

    reg.add_with_verifier(
        NS,
        "System.Logging.GlobalLogging.ReadAndAliasIdentity",
        "non_destructive_read_noop_and_alias_identity",
        CompareMode::DotrsOnly,
        "GlobalLogging 非破壊読取・無害フィルタ呼出・System::Diagnostics::Logging エイリアス同一性",
        |_| {},
        verify_bools_3,
    );
}
