mod part1_ieee;
mod part2_f64_trig;
mod part3_f64_explog_hyp;
mod part4_f32_all;

use crate::engine::SuiteRegistry;

pub const NS: &str = "System";

/// ユニット `conf-18`（`System.Math` 超越関数・IEEE 754 操作 ＆ `System.MathF` 全関数）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1_ieee::register(reg);
    part2_f64_trig::register(reg);
    part3_f64_explog_hyp::register(reg);
    part4_f32_all::register(reg);
}
