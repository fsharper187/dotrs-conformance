use crate::engine::SuiteRegistry;

mod suite_04_zip;
mod suite_05_tar;

/// ユニット `conf_24`（Compression Archives & Security: Suite 04/05）の全適合テストを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    suite_04_zip::register(reg);
    suite_05_tar::register(reg);
}
