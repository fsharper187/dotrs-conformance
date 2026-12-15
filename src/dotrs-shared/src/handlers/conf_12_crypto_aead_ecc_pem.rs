use crate::server::HandlerRegistry;

mod part1;
mod part2;
mod part3;
mod part4;

/// ユニット `conf-12`（`System.Security.Cryptography` 後半：AEAD・楕円曲線・PEM/DER 鍵）のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part2::register(reg);
    part3::register(reg);
    part4::register(reg);
}
