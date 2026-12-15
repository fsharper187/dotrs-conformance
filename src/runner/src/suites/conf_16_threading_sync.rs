use crate::engine::SuiteRegistry;

mod part1;
mod part2;

/// フェーズ 2 ユニット `conf-16`（`System.Threading` 前半：スレッド・同期プリミティブ）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register_thread_cases(reg);
    part1::register_mutex_cases(reg);
    part1::register_condvar_cases(reg);
    part2::register_rwlock_cases(reg);
    part2::register_oncelock_cases(reg);
    part2::register_lazylock_cases(reg);
}
