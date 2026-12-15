mod part1;
mod part2;

use crate::server::HandlerRegistry;

/// フェーズ 2 ユニット `conf-08`（`System.Net` ＆ `System.Net.Sockets`）のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part2::register(reg);
}
