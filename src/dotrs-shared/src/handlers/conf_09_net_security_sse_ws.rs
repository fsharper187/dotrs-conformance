use crate::server::HandlerRegistry;

mod part1;
mod part1b;
mod part2;
mod part3;
mod part4;
mod part5;

/// フェーズ 2 ユニット `conf-09` のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part1b::register(reg);
    part2::register(reg);
    part3::register(reg);
    part4::register(reg);
    part5::register(reg);
}
