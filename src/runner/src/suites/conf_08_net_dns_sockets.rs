mod part1;
mod part2;
mod verifiers;

use crate::engine::SuiteRegistry;

/// フェーズ 2 ユニット `conf-08`（`System.Net` ＆ `System.Net.Sockets`）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register(reg);
    part2::register(reg);
}
