use crate::server::HandlerRegistry;

pub mod conf_01_runtime_console_env;
pub mod conf_02_system_numeric_version_uri;
pub mod conf_03_system_datetime;
pub mod conf_04_buffers_collections;
pub mod conf_05_diagnostics_logging;
pub mod conf_06_io_streams_path_hashing;
pub mod conf_07_io_filesystem_watchers;
pub mod conf_08_net_dns_sockets;
pub mod conf_09_net_security_sse_ws;
pub mod conf_10_net_http;
pub mod conf_11_crypto_hash_mac_kdf;
pub mod conf_12_crypto_aead_ecc_pem;
pub mod conf_13_text_utils_encoding;
pub mod conf_14_text_csv_regex;
pub mod conf_15_text_json;
pub mod conf_16_threading_sync;
pub mod conf_17_threading_async_channels;
pub mod conf_18_math_transcendental;
pub mod conf_19_system_numerics;
pub mod conf_20_xml_core;
pub mod conf_21_xml_xdoc_encoding_security;
pub mod conf_22_compression_streams_http;
pub mod conf_23_compression_zstd_dict;
pub mod conf_24_compression_archives_security;
pub mod conf_25_crypto_ext;
pub mod meta;

/// 全ハンドラモジュールをレジストリへ登録します。
pub fn register_all(reg: &mut HandlerRegistry) {
    meta::register(reg);
    conf_01_runtime_console_env::register(reg);
    conf_02_system_numeric_version_uri::register(reg);
    conf_03_system_datetime::register(reg);
    conf_04_buffers_collections::register(reg);
    conf_05_diagnostics_logging::register(reg);
    conf_06_io_streams_path_hashing::register(reg);
    conf_07_io_filesystem_watchers::register(reg);
    conf_08_net_dns_sockets::register(reg);
    conf_09_net_security_sse_ws::register(reg);
    conf_10_net_http::register(reg);
    conf_11_crypto_hash_mac_kdf::register(reg);
    conf_12_crypto_aead_ecc_pem::register(reg);
    conf_13_text_utils_encoding::register(reg);
    conf_14_text_csv_regex::register(reg);
    conf_15_text_json::register(reg);
    conf_16_threading_sync::register(reg);
    conf_17_threading_async_channels::register(reg);
    conf_18_math_transcendental::register(reg);
    conf_19_system_numerics::register(reg);
    conf_20_xml_core::register(reg);
    conf_21_xml_xdoc_encoding_security::register(reg);
    conf_22_compression_streams_http::register(reg);
    conf_23_compression_zstd_dict::register(reg);
    conf_24_compression_archives_security::register(reg);
    conf_25_crypto_ext::register(reg);
}
