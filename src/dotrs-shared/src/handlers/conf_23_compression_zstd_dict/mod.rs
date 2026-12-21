use crate::server::HandlerRegistry;

pub mod suite_03_zstd;

/// ユニット `conf_23`（Compression Zstandard & Dictionary）の全ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    suite_03_zstd::register(reg);
}
