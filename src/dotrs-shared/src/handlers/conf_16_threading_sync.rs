use crate::server::HandlerRegistry;

mod part1;
mod part2;

/// フェーズ 2 ユニット `conf-16`（`System.Threading` 前半：スレッド・同期プリミティブ）のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part2::register(reg);
}
