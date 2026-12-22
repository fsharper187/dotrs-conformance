mod kat_ext;
mod sha3_aes;

use crate::server::HandlerRegistry;

/// v1.3 ユニット `conf_25`（SHA-3 / SHAKE / HMAC-SHA3 / Keccak256 / BLAKE2b / Argon2id / AES-CBC）のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    sha3_aes::register(reg);
    kat_ext::register(reg);
}
