use crate::engine::SuiteRegistry;

mod suite_03_zstd;

/// ユニット `conf_23`（Compression Zstandard & Dictionary: Suite 03）の全適合テストを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    suite_03_zstd::register(reg);
}
