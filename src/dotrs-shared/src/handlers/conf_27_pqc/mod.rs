mod mldsa;
mod mlkem;
mod slhdsa;

use alloc::format;
use dotrs::System::Security::Cryptography::PqcPreHashAlgorithm;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// v1.3 ユニット `conf_27`（耐量子暗号 PQC：ML-KEM / ML-DSA / SLH-DSA）のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.Pqc.Capabilities",
        handle_pqc_capabilities,
    );
    mlkem::register(reg);
    mldsa::register(reg);
    slhdsa::register(reg);
}

fn handle_pqc_capabilities(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    RpcOutcome::ok_with(|w| {
        // MLKem, MLDsa, MLDsa.Mu, PreHash 8 種, SlhDsa = 全 12 bool
        for _ in 0..12 {
            w.write_bool(true);
        }
    })
}

pub(super) fn parse_pre_hash_oid(oid: &str) -> Result<PqcPreHashAlgorithm, RpcOutcome> {
    PqcPreHashAlgorithm::from_oid_str(oid)
        .map_err(|e| RpcOutcome::expected_error(&format!("未対応 PreHash OID: {}", e.message())))
}

pub(super) fn as_utf8<'a>(bytes: &'a [u8]) -> Result<&'a str, RpcOutcome> {
    core::str::from_utf8(bytes).map_err(|_| RpcOutcome::expected_error("不正な UTF-8 文字列です"))
}

pub(super) fn to_array_32(bytes: &[u8]) -> Result<[u8; 32], RpcOutcome> {
    let mut arr = [0u8; 32];
    if bytes.len() != 32 {
        return Err(RpcOutcome::expected_error("32 バイト配列長が一致しません"));
    }
    arr.copy_from_slice(bytes);
    Ok(arr)
}
