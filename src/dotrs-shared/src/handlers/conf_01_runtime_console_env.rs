mod part1;
mod part1b;
mod part2;

use crate::server::HandlerRegistry;

/// フェーズ 2 ユニット `conf-01`（`runtime` ＆ `System` 基盤・識別子・乱数・変換）のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part1b::register(reg);
    part2::register(reg);
}
