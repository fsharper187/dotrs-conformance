use crate::engine::SuiteRegistry;

mod part1;
mod part2;
mod part3;

/// フェーズ 2 ユニット `conf-15` (`System.Text.Json`) の適合テストスイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register(reg);
    part2::register(reg);
    part3::register(reg);
}
