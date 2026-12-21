use crate::server::HandlerRegistry;

pub mod common;
pub mod suite_00_meta;
pub mod suite_01_deflate_zlib;
pub mod suite_02_gzip;
pub mod suite_06_http;

/// ユニット `conf_22`（Compression Streams & HTTP）の全ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    suite_00_meta::register(reg);
    suite_01_deflate_zlib::register(reg);
    suite_02_gzip::register(reg);
    suite_06_http::register(reg);
}
