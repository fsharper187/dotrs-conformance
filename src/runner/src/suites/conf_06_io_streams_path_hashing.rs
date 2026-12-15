use crate::engine::SuiteRegistry;

mod path_hashing;
mod streams;
mod verifiers;
mod verifiers_path_hash;

/// フェーズ 2 ユニット `conf-06`（`System.IO` 前半 ＆ `System.IO.Hashing`）テストスイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    streams::register(reg);
    path_hashing::register(reg);
}
