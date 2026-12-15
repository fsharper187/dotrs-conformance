mod part1_diagnostics;
mod part2_logging;
mod verifiers;

use crate::engine::SuiteRegistry;

/// フェーズ 2 ユニット `conf-05`（`System.Diagnostics` ＆ `System.Logging`）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1_diagnostics::register(reg);
    part2_logging::register(reg);
}
