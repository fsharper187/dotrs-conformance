use crate::server::HandlerRegistry;

pub mod common;
pub mod suite_00_harness;
pub mod suite_01_reader;
pub mod suite_02_namespaces;
pub mod suite_03_writer;

/// ユニット `conf_20`（XML Core）の全ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    suite_00_harness::register(reg);
    suite_01_reader::register(reg);
    suite_02_namespaces::register(reg);
    suite_03_writer::register(reg);
}
