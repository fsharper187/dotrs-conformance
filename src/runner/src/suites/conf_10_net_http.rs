mod part1;
mod part1b;
mod part2;
mod verifiers;

use crate::engine::SuiteRegistry;

/// フェーズ 2 ユニット `conf-10`（`System.Net.Http`）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register(reg);
    part1b::register(reg);
    part2::register(reg);
}
