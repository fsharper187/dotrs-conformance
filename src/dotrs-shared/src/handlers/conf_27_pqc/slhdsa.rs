use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{PqcPreHashAlgorithm, Sha256, SlhDsa, SlhDsaAlgorithm};

use super::{as_utf8, parse_pre_hash_oid};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.SlhDsa.KeyRoundTrip",
        handle_key_roundtrip,
    );
    reg.register(
        "System.Security.Cryptography.SlhDsa.ImportAndInspect",
        handle_import_and_inspect,
    );
    reg.register(
        "System.Security.Cryptography.SlhDsa.SignDeterministicSuite",
        handle_sign_det_suite,
    );
    reg.register(
        "System.Security.Cryptography.SlhDsa.SignAndVerifyPreHash",
        handle_sign_and_verify_pre_hash,
    );
    reg.register(
        "System.Security.Cryptography.SlhDsa.SignData",
        handle_sign_data,
    );
    reg.register(
        "System.Security.Cryptography.SlhDsa.VerifyData",
        handle_verify_data,
    );
    reg.register(
        "System.Security.Cryptography.SlhDsa.SignInternal",
        handle_sign_internal,
    );
    reg.register(
        "System.Security.Cryptography.SlhDsa.LiveHedgedSmoke",
        handle_live_hedged_smoke,
    );
}

fn parse_alg(code: u8) -> Result<SlhDsaAlgorithm, RpcOutcome> {
    match code {
        0 => Ok(SlhDsaAlgorithm::SlhDsaSha2_128s),
        1 => Ok(SlhDsaAlgorithm::SlhDsaSha2_128f),
        2 => Ok(SlhDsaAlgorithm::SlhDsaSha2_192s),
        3 => Ok(SlhDsaAlgorithm::SlhDsaSha2_192f),
        4 => Ok(SlhDsaAlgorithm::SlhDsaSha2_256s),
        5 => Ok(SlhDsaAlgorithm::SlhDsaSha2_256f),
        6 => Ok(SlhDsaAlgorithm::SlhDsaShake128s),
        7 => Ok(SlhDsaAlgorithm::SlhDsaShake128f),
        8 => Ok(SlhDsaAlgorithm::SlhDsaShake192s),
        9 => Ok(SlhDsaAlgorithm::SlhDsaShake192f),
        10 => Ok(SlhDsaAlgorithm::SlhDsaShake256s),
        11 => Ok(SlhDsaAlgorithm::SlhDsaShake256f),
        _ => Err(RpcOutcome::fatal(&format!(
            "未知の SLH-DSA アルゴリズム識別子です: {code}"
        ))),
    }
}

fn handle_key_roundtrip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    let key = match SlhDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let pk = key.export_public_key();
    let sk = match key.export_secret_key() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let spki_der = key.to_spki_der();
    let spki_pem = key.to_spki_pem();
    let pkcs8_der = match key.to_pkcs8_der() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let pkcs8_pem = match key.to_pkcs8_pem() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };

    let rt_ok = SlhDsa::from_spki_der(&spki_der)
        .is_ok_and(|k| k.algorithm() == alg && k.export_public_key() == pk && !k.has_private_key())
        && SlhDsa::from_spki_pem(&spki_pem)
            .is_ok_and(|k| k.algorithm() == alg && k.export_public_key() == pk)
        && SlhDsa::from_pkcs8_der(&pkcs8_der).is_ok_and(|k| {
            k.algorithm() == alg && k.export_secret_key().is_ok_and(|s| s.as_slice() == &*sk)
        })
        && SlhDsa::from_pkcs8_pem(&pkcs8_pem).is_ok_and(|k| {
            k.algorithm() == alg && k.export_public_key() == pk && k.has_private_key()
        })
        && SlhDsa::from_pem(&spki_pem).is_ok_and(|k| k.algorithm() == alg && !k.has_private_key())
        && SlhDsa::from_pem(&pkcs8_pem).is_ok_and(|k| k.algorithm() == alg && k.has_private_key())
        && key
            .export_private_seed()
            .is_ok_and(|s| s.as_slice() == seed);

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&pk);
        w.write_bytes(&sk);
        w.write_bytes(&spki_der);
        w.write_bytes(&pkcs8_der);
        w.write_bool(rt_ok);
    })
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
    let slh = match fmt {
        0 => SlhDsa::import_private_seed(alg, key_data),
        1 => SlhDsa::import_public_key(alg, key_data),
        2 => SlhDsa::import_secret_key(alg, key_data),
        3 => SlhDsa::from_spki_der(key_data),
        4 => {
            let s = match as_utf8(key_data) {
                Ok(v) => v,
                Err(r) => return r,
            };
            SlhDsa::from_spki_pem(s)
        }
        5 => SlhDsa::from_pkcs8_der(key_data),
        6 => {
            let s = match as_utf8(key_data) {
                Ok(v) => v,
                Err(r) => return r,
            };
            SlhDsa::from_pkcs8_pem(s)
        }
        7 => {
            let s = match as_utf8(key_data) {
                Ok(v) => v,
                Err(r) => return r,
            };
            SlhDsa::from_pem(s)
        }
        _ => return RpcOutcome::fatal(&format!("未知の SLH-DSA インポート形式です: {fmt}")),
    };
    let slh = match slh {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    if check_alg && slh.algorithm() != alg {
        return RpcOutcome::expected_error("SLH-DSA アルゴリズム OID が期待値と一致しません");
    }

    match action {
        0 => {
            let pk = slh.export_public_key();
            let has_priv = slh.has_private_key();
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&pk);
                w.write_bool(has_priv);
            })
        }
        1 => match slh.export_secret_key() {
            Ok(sk) => RpcOutcome::ok_with(|w| w.write_bytes(&sk)),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        2 => match slh.export_private_seed() {
            Ok(seed) => RpcOutcome::ok_with(|w| w.write_bytes(&seed)),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        3 => match slh.to_pkcs8_pem() {
            Ok(pem) => RpcOutcome::ok_with(|w| w.write_bytes(pem.as_bytes())),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        _ => RpcOutcome::fatal(&format!("未知の SLH-DSA アクションです: {action}")),
    }
}

fn handle_sign_det_suite(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    let opt_rand = match reader.read_option(|r| r.read_bytes()) {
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
    let key = match SlhDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let sig = match key.sign_deterministic(data, context, opt_rand) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let sig_sha256 = Sha256::hash(&sig);
    let pk = key.export_public_key();
    let pub_key = match SlhDsa::import_public_key(alg, &pk) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };

    let mut mask: u8 = 0;
    // bit 0: 正常検証 true
    if pub_key.verify_data_with_context(data, &sig, context) == Ok(true) {
        mask |= 0x01;
    }
    // bit 1: 先頭 1bit 改ざん false
    let mut t_head = sig.clone();
    if let Some(b) = t_head.get_mut(0) {
        *b ^= 0x01;
    }
    if pub_key.verify_data_with_context(data, &t_head, context) == Ok(false) {
        mask |= 0x02;
    }
    // bit 2: 中間 1bit 改ざん false
    let mut t_mid = sig.clone();
    let mid = t_mid.len() / 2;
    if let Some(b) = t_mid.get_mut(mid) {
        *b ^= 0x04;
    }
    if pub_key.verify_data_with_context(data, &t_mid, context) == Ok(false) {
        mask |= 0x04;
    }
    // bit 3: 末尾 1bit 改ざん false
    let mut t_tail = sig.clone();
    let last = t_tail.len().saturating_sub(1);
    if let Some(b) = t_tail.get_mut(last) {
        *b ^= 0x80;
    }
    if pub_key.verify_data_with_context(data, &t_tail, context) == Ok(false) {
        mask |= 0x08;
    }
    // bit 4: メッセージ改ざん false
    let mut bad_msg: Vec<u8> = data.to_vec();
    if let Some(b) = bad_msg.get_mut(0) {
        *b ^= 0x01;
    } else {
        bad_msg.push(0x00);
    }
    if pub_key.verify_data_with_context(&bad_msg, &sig, context) == Ok(false) {
        mask |= 0x10;
    }
    // bit 5: 別 context false
    let bad_ctx: &[u8] = if context.is_empty() { b"x" } else { b"" };
    if pub_key.verify_data_with_context(data, &sig, bad_ctx) == Ok(false) {
        mask |= 0x20;
    }

    RpcOutcome::ok_with(|w| {
        w.write_u32(sig.len() as u32);
        w.write_bytes(&sig_sha256);
        w.write_u8(mask);
    })
}

fn handle_sign_and_verify_pre_hash(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let sign_oid = match reader.read_str() {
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
    let verify_oid = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let verify_as_pure = match reader.read_bool() {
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
    let sign_ph = match parse_pre_hash_oid(sign_oid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let key = match SlhDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let sig = match key.sign_pre_hash_deterministic(hash, sign_ph, context, None) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let sig_sha256 = Sha256::hash(&sig);
    let verified = if verify_as_pure {
        match key.verify_data_with_context(hash, &sig, context) {
            Ok(ok) => ok,
            Err(e) => return RpcOutcome::expected_error(e.message()),
        }
    } else {
        let verify_ph = match parse_pre_hash_oid(verify_oid) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let v_hash_buf;
        let v_hash: &[u8] = if verify_ph.output_size_in_bytes() == hash.len() {
            hash
        } else {
            v_hash_buf = verify_ph.hash_message(hash);
            &v_hash_buf
        };
        match key.verify_pre_hash(v_hash, &sig, verify_ph, context) {
            Ok(ok) => ok,
            Err(e) => return RpcOutcome::expected_error(e.message()),
        }
    };

    RpcOutcome::ok_with(|w| {
        w.write_u32(sig.len() as u32);
        w.write_bytes(&sig_sha256);
        w.write_bool(verified);
    })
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
    let slh = match key_fmt {
        0 => SlhDsa::import_public_key(alg, key_data),
        1 => SlhDsa::import_secret_key(alg, key_data),
        2 => SlhDsa::from_pkcs8_der(key_data),
        _ => return RpcOutcome::fatal(&format!("未知の SLH-DSA 鍵形式です: {key_fmt}")),
    };
    let slh = match slh {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match slh.sign_data_with_context(data, context) {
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
    let slh = match key_fmt {
        0 => SlhDsa::import_public_key(alg, key_data),
        1 => SlhDsa::from_spki_der(key_data),
        _ => return RpcOutcome::fatal(&format!("未知の SLH-DSA 検証鍵形式です: {key_fmt}")),
    };
    let slh = match slh {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match slh.verify_data_with_context(data, sig, context) {
        Ok(ok) => RpcOutcome::ok_with(|w| w.write_bool(ok)),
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
    let addrnd = match reader.read_bytes() {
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
    let key = match SlhDsa::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let sig = match key.sign_internal(msg_prime, addrnd) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let sig_sha256 = Sha256::hash(&sig);
    let verified = key.verify_internal(msg_prime, &sig);
    RpcOutcome::ok_with(|w| {
        w.write_bytes(&sig_sha256);
        w.write_bool(verified);
    })
}

fn handle_live_hedged_smoke(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    let key = match SlhDsa::generate_key(alg) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let pk = key.export_public_key();
    let msg = b"dotrs-slhdsa-live-smoke";
    let ctx = b"live";
    let sig_pure = match key.sign_data(msg) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let sig_ctx = match key.sign_data_with_context(msg, ctx) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let sig_ph = match key.sign_data_pre_hash(msg, PqcPreHashAlgorithm::Sha256, ctx) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let ok = key.verify_data(msg, &sig_pure) == Ok(true)
        && key.verify_data_with_context(msg, &sig_ctx, ctx) == Ok(true)
        && key.verify_data_pre_hash(msg, &sig_ph, PqcPreHashAlgorithm::Sha256, ctx) == Ok(true);
    RpcOutcome::ok_with(|w| {
        w.write_bool(ok);
        w.write_u32(pk.len() as u32);
        w.write_u32(sig_pure.len() as u32);
    })
}
