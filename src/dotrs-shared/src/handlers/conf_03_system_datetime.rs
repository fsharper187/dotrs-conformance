mod helpers;
mod part1;
mod part2;
mod part3;

use crate::server::HandlerRegistry;

/// フェーズ 2 ユニット `conf-03`（`System` 日時・時間間隔・暦）のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part2::register(reg);
    part3::register(reg);
}
