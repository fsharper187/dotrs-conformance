use crate::server::HandlerRegistry;

mod buffered_copy;
mod path_hashing;
mod streams;

/// フェーズ 2 ユニット `conf-06`（`System.IO` 前半 ＆ `System.IO.Hashing`）ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    streams::register(reg);
    buffered_copy::register(reg);
    path_hashing::register(reg);
}
