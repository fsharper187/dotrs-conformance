mod part1_ieee;
mod part2_f64_trig;
mod part3_f64_explog_hyp;
mod part4_f32_all;

use crate::server::HandlerRegistry;

/// ユニット `conf-18`（`System.Math` 超越関数・IEEE 754 操作 ＆ `System.MathF` 全関数）の全ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1_ieee::register(reg);
    part2_f64_trig::register(reg);
    part3_f64_explog_hyp::register(reg);
    part4_f32_all::register(reg);
}
