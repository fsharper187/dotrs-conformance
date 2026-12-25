mod enc_and_gen;
mod keys_and_sig;

use crate::server::HandlerRegistry;

/// v1.3 ユニット `conf_26`（RSA）のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    keys_and_sig::register(reg);
    enc_and_gen::register(reg);
}
