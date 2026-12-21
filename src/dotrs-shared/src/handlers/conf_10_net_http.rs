mod part1;
mod part1_msg;
mod part2;
mod part3;
mod part3_dotrs;
mod part3b;

use crate::server::HandlerRegistry;

/// フェーズ 2 ユニット `conf-10`（`System.Net.Http`）のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part1_msg::register(reg);
    part2::register(reg);
    part3::register(reg);
    part3b::register(reg);
    part3_dotrs::register(reg);
}
