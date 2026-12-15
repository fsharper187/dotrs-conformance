mod byteset_dict;
mod ordered_set_pq_aliases;

use crate::server::HandlerRegistry;

/// ユニット `conf-04`（`System.Buffers` ＆ `System.Collections`）の全ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    byteset_dict::register(reg);
    ordered_set_pq_aliases::register(reg);
}
