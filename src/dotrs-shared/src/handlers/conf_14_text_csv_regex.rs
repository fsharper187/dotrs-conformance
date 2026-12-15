use crate::server::HandlerRegistry;

mod csv_handlers;
mod regex_handlers;

/// フェーズ 2 ユニット `conf-14`（`System.Text.Csv` / `System.Text.RegularExpressions`）ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    csv_handlers::register(reg);
    regex_handlers::register(reg);
}
