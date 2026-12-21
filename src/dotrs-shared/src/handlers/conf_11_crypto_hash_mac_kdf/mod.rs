mod part1;
mod part2;
mod part3;

use crate::server::HandlerRegistry;

/// フェーズ 2 ユニット `conf-11`（`System.Security.Cryptography` 前半）の `dotrs` 側ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part2::register(reg);
    part3::register(reg);
}
