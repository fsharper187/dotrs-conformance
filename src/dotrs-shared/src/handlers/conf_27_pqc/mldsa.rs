use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{MLDsa, MLDsaAlgorithm, Shake256};

use super::{as_utf8, parse_pre_hash_oid, to_array_32};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.MLDsa.DeriveAndExport",
        handle_derive_and_export,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.ImportAndInspect",
        handle_import_and_inspect,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.ProducePkcs8Both",
        handle_produce_pkcs8_both,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.SignData",
        handle_sign_data,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.SignDeterministic",
        handle_sign_deterministic,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.SignInternal",
        handle_sign_internal,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.VerifyData",
        handle_verify_data,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.SignPreHash",
        handle_sign_pre_hash,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.SignPreHashDeterministic",
        handle_sign_pre_hash_det,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.VerifyPreHash",
        handle_verify_pre_hash,
    );
    reg.register("System.Security.Cryptography.MLDsa.SignMu", handle_sign_mu);
    reg.register(
        "System.Security.Cryptography.MLDsa.ProduceMuSignatureForMsg",
        handle_produce_mu_sig_for_msg,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.VerifyMu",
        handle_verify_mu,
    );
    reg.register(
        "System.Security.Cryptography.MLDsa.LiveSmoke",
        handle_live_smoke,
    );
}

fn parse_alg(code: u8) -> Result<MLDsaAlgorithm, RpcOutcome> {
    match code {
        0 => Ok(MLDsaAlgorithm::MLDsa44),
        1 => Ok(MLDsaAlgorithm::MLDsa65),
        2 => Ok(MLDsaAlgorithm::MLDsa87),
        _ => Err(RpcOutcome::fatal(&format!(
            "未知の ML-DSA アルゴリズム識別子です: {code}"
        ))),
    }
}

fn load_by_fmt(alg: MLDsaAlgorithm, fmt: u8, data: &[u8]) -> Result<MLDsa, RpcOutcome> {
    let res = match fmt {
        0 => MLDsa::import_private_seed(alg, data),
        1 => MLDsa::import_secret_key(alg, data),
        2 => MLDsa::from_pkcs8_der(data),
        3 => MLDsa::import_public_key(alg, data),
        4 => MLDsa::from_spki_der(data),
        _ => {
            return Err(RpcOutcome::fatal(&format!(
                "未知の ML-DSA 鍵読み込み形式です: {fmt}"
            )));
        }
    };
    res.map_err(|e| RpcOutcome::expected_error(e.message()))
}

fn handle_derive_and_export(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match MLDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };

    let output: Vec<u8> = match fmt {
        0 => dsa.export_public_key(),
        1 => match dsa.export_secret_key() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        2 => match dsa.export_private_seed() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        3 => dsa.to_spki_der(),
        4 => dsa.to_spki_pem().into_bytes(),
        5 => match dsa.to_pkcs8_der() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        6 => match dsa.to_pkcs8_pem() {
            Ok(s) => s.as_bytes().to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        7 => {
            let sk = match dsa.export_secret_key() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            let exp = match MLDsa::import_secret_key(alg, &sk) {
                Ok(k) => k,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            match exp.to_pkcs8_der() {
                Ok(v) => v.to_vec(),
                Err(e) => return RpcOutcome::expected_error(e.message()),
            }
        }
        8 => {
            let sk = match dsa.export_secret_key() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            let exp = match MLDsa::import_secret_key(alg, &sk) {
                Ok(k) => k,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            match exp.to_pkcs8_pem() {
                Ok(s) => s.as_bytes().to_vec(),
                Err(e) => return RpcOutcome::expected_error(e.message()),
            }
        }
        _ => return RpcOutcome::fatal(&format!("未知の ML-DSA 出力形式です: {fmt}")),
    };
    RpcOutcome::ok_with(|w| w.write_bytes(&output))
}

fn handle_import_and_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let check_alg = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let action = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match fmt {
        0 => MLDsa::import_public_key(alg, key_data),
        1 => MLDsa::import_secret_key(alg, key_data),
        2 => MLDsa::from_spki_der(key_data),
        3 => {
            let s = match as_utf8(key_data) {
                Ok(v) => v,
                Err(r) => return r,
            };
            MLDsa::from_spki_pem(s)
        }
        4 => MLDsa::from_pkcs8_der(key_data),
        5 => {
            let s = match as_utf8(key_data) {
                Ok(v) => v,
                Err(r) => return r,
            };
            MLDsa::from_pkcs8_pem(s)
        }
        6 => {
            let s = match as_utf8(key_data) {
                Ok(v) => v,
                Err(r) => return r,
            };
            MLDsa::from_pem(s)
        }
        _ => return RpcOutcome::fatal(&format!("未知の ML-DSA インポート形式です: {fmt}")),
    };
    let dsa = match dsa {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    if check_alg && dsa.algorithm() != alg {
        return RpcOutcome::expected_error("ML-DSA アルゴリズム OID が期待値と一致しません");
    }

    match action {
        0 => {
            let pk = dsa.export_public_key();
            let spki = dsa.to_spki_der();
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&pk);
                w.write_bytes(&spki);
            })
        }
        1 => match dsa.export_secret_key() {
            Ok(sk) => RpcOutcome::ok_with(|w| w.write_bytes(&sk)),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        2 => match dsa.export_private_seed() {
            Ok(seed) => RpcOutcome::ok_with(|w| w.write_bytes(&seed)),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        3 => match dsa.to_pkcs8_der() {
            Ok(p8) => RpcOutcome::ok_with(|w| w.write_bytes(&p8)),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        _ => RpcOutcome::fatal(&format!("未知の ML-DSA アクションです: {action}")),
    }
}

fn handle_produce_pkcs8_both(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match MLDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match dsa.to_pkcs8_both_der() {
        Ok(der) => RpcOutcome::ok_with(|w| w.write_bytes(&der)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_sign_data(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let context = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match load_by_fmt(alg, key_fmt, key_data) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if dsa.algorithm() != alg {
        return RpcOutcome::expected_error("ML-DSA アルゴリズム OID が期待値と一致しません");
    }
    match dsa.sign_data_with_context(data, context) {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_sign_deterministic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let context = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let rnd_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rnd = match to_array_32(rnd_bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match MLDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match dsa.sign_deterministic(data, context, &rnd) {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_sign_internal(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let msg_prime = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let rnd_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rnd = match to_array_32(rnd_bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match MLDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match dsa.sign_internal(msg_prime, &rnd) {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_verify_data(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let context = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let sig = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match key_fmt {
        0 => MLDsa::import_public_key(alg, key_data),
        1 => MLDsa::from_spki_der(key_data),
        _ => return RpcOutcome::fatal(&format!("未知の ML-DSA 検証鍵形式です: {key_fmt}")),
    };
    let dsa = match dsa {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    if dsa.algorithm() != alg {
        return RpcOutcome::expected_error("ML-DSA アルゴリズム OID が期待値と一致しません");
    }
    match dsa.verify_data_with_context(data, sig, context) {
        Ok(ok) => RpcOutcome::ok_with(|w| w.write_bool(ok)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_sign_pre_hash(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash_oid = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let context = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ph_alg = match parse_pre_hash_oid(hash_oid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match load_by_fmt(alg, key_fmt, key_data) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if dsa.algorithm() != alg {
        return RpcOutcome::expected_error("ML-DSA アルゴリズム OID が期待値と一致しません");
    }
    match dsa.sign_pre_hash(hash, ph_alg, context) {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_sign_pre_hash_det(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash_oid = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let context = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let rnd_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ph_alg = match parse_pre_hash_oid(hash_oid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rnd = match to_array_32(rnd_bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match MLDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match dsa.sign_pre_hash_deterministic(hash, ph_alg, context, &rnd) {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_verify_pre_hash(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash_oid = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let context = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let sig = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ph_alg = match parse_pre_hash_oid(hash_oid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match key_fmt {
        0 => MLDsa::import_public_key(alg, key_data),
        1 => MLDsa::from_spki_der(key_data),
        _ => return RpcOutcome::fatal(&format!("未知の ML-DSA 検証鍵形式です: {key_fmt}")),
    };
    let dsa = match dsa {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    if dsa.algorithm() != alg {
        return RpcOutcome::expected_error("ML-DSA アルゴリズム OID が期待値と一致しません");
    }
    match dsa.verify_pre_hash(hash, sig, ph_alg, context) {
        Ok(ok) => RpcOutcome::ok_with(|w| w.write_bool(ok)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_sign_mu(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mu = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let rnd_opt = match reader.read_option(|r| r.read_bytes()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match MLDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let res = match rnd_opt {
        Some(rnd_bytes) => {
            let rnd = match to_array_32(rnd_bytes) {
                Ok(v) => v,
                Err(r) => return r,
            };
            dsa.sign_mu_with_rnd(mu, &rnd)
        }
        None => dsa.sign_mu(mu),
    };
    match res {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_produce_mu_sig_for_msg(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let context = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let rnd_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if context.len() > 255 {
        return RpcOutcome::expected_error("コンテキスト文字列長は 255 バイト以下です");
    }
    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rnd = match to_array_32(rnd_bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match MLDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let pk = dsa.export_public_key();
    let tr = Shake256::hash::<64>(&pk);
    let mut mu_in = Vec::with_capacity(
        64usize
            .saturating_add(2)
            .saturating_add(context.len())
            .saturating_add(data.len()),
    );
    mu_in.extend_from_slice(&tr);
    mu_in.push(0x00);
    mu_in.push(context.len() as u8);
    mu_in.extend_from_slice(context);
    mu_in.extend_from_slice(data);
    let mu = Shake256::hash::<64>(&mu_in);
    match dsa.sign_mu_with_rnd(&mu, &rnd) {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_verify_mu(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let spki_der = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mu = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let sig = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match MLDsa::from_spki_der(spki_der) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    if dsa.algorithm() != alg {
        return RpcOutcome::expected_error("ML-DSA アルゴリズム OID が期待値と一致しません");
    }
    match dsa.verify_mu(mu, sig) {
        Ok(ok) => RpcOutcome::ok_with(|w| w.write_bool(ok)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_live_smoke(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dsa = match MLDsa::generate_key(alg) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let pk = dsa.export_public_key();
    let msg = b"dotrs-mldsa-live-smoke";
    let ctx = b"smoke";
    let sig = match dsa.sign_data_with_context(msg, ctx) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let ok = dsa.verify_data_with_context(msg, &sig, ctx) == Ok(true);
    RpcOutcome::ok_with(|w| {
        w.write_bool(ok);
        w.write_u32(pk.len() as u32);
        w.write_u32(sig.len() as u32);
    })
}
