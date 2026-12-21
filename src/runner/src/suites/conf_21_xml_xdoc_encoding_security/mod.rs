use crate::engine::SuiteRegistry;

mod suite_04_xdocument;
mod suite_05_convert_encoding;
mod suite_06_security;

/// ユニット `conf_21`（XML XDocument / Convert / Encoding / Security: Suite 04〜06）の全適合テストを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    suite_04_xdocument::register(reg);
    suite_05_convert_encoding::register(reg);
    suite_06_security::register(reg);
}
