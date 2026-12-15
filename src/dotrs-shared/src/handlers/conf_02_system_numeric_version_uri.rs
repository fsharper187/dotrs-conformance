mod decimal_handlers;
mod math_handlers;
mod uri_handlers;
mod version_semver_handlers;

use crate::server::HandlerRegistry;

/// ユニット `conf-02`（`System` 数値・バージョン・URI）の全ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    decimal_handlers::register(reg);
    math_handlers::register(reg);
    version_semver_handlers::register(reg);
    uri_handlers::register(reg);
}
