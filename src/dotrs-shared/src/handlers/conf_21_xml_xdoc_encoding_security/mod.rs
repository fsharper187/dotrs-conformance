use crate::server::HandlerRegistry;

pub mod suite_04_xdocument;
pub mod suite_05_convert_encoding;
pub mod suite_06_security;

/// ユニット `conf_21`（XML XDocument / Convert / Encoding / Security）の全ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    suite_04_xdocument::register(reg);
    suite_05_convert_encoding::register(reg);
    suite_06_security::register(reg);
}
