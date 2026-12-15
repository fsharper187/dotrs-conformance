use crate::server::HandlerRegistry;

mod part1;
mod part2;
mod part3;
mod part4;

/// フェーズ 2 ユニット `conf-15` (`System.Text.Json`) のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part2::register(reg);
    part3::register(reg);
    part4::register(reg);
}
