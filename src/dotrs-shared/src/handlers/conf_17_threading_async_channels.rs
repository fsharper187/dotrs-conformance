use crate::server::HandlerRegistry;

mod part1;
mod part1b;
mod part1c;
mod part2;

/// フェーズ 2 ユニット `conf-17`（`System.Threading` 非同期タスク ＆ `System.Threading.Channels`）のハンドラ登録です。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part1b::register(reg);
    part1c::register(reg);
    part2::register(reg);
}
