mod part1;
mod part2;
mod verifiers;
mod verifiers_env_guid;
mod verifiers_random_convert;

use crate::engine::SuiteRegistry;

/// フェーズ 2 ユニット `conf-01`（`runtime` ＆ `System` 基盤・識別子・乱数・変換）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register(reg);
    part2::register(reg);
}
