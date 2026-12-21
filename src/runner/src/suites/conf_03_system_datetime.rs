mod helpers;
mod part1;
mod part2;
mod part3;
mod part3b;
mod part4;

use crate::engine::SuiteRegistry;

/// フェーズ 2 ユニット `conf-03`（`System` 日時・時間間隔・暦）のテストスイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register(reg);
    part2::register(reg);
    part3::register(reg);
    part3b::register(reg);
    part4::register(reg);
}
