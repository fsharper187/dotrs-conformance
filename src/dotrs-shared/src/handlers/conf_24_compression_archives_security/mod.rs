use crate::server::HandlerRegistry;

pub mod suite_04_zip;
pub mod suite_05_tar;

/// ユニット `conf_24`（Compression Archives & Security）の全ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    suite_04_zip::register(reg);
    suite_05_tar::register(reg);
}
