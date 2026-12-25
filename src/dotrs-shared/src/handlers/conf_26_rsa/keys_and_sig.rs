use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{
    Rsa, RsaHashAlgorithm, RsaParameters, RsaSignaturePadding,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.Rsa.Sha3Capabilities",
        handle_sha3_capabilities,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.ExportKeyFormat",
        handle_export_key_format,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.ImportKeyAndReexport",
        handle_import_key_and_reexport,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.ExportParameters",
        handle_export_parameters,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.ImportParameters",
        handle_import_parameters,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.InvalidKeyBoundary",
        handle_invalid_key_boundary,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.SignData",
        handle_sign_data,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.SignHash",
        handle_sign_hash,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.VerifyData",
        handle_verify_data,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.VerifyHash",
        handle_verify_hash,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.SignPssDeterministic",
        handle_sign_pss_deterministic,
    );
}

pub(super) fn parse_hash_alg(code: u8) -> Result<RsaHashAlgorithm, RpcOutcome> {
    match code {
        0 => Ok(RsaHashAlgorithm::Sha1),
        1 => Ok(RsaHashAlgorithm::Sha256),
        2 => Ok(RsaHashAlgorithm::Sha384),
        3 => Ok(RsaHashAlgorithm::Sha512),
        4 => Ok(RsaHashAlgorithm::Sha3_256),
        5 => Ok(RsaHashAlgorithm::Sha3_384),
        6 => Ok(RsaHashAlgorithm::Sha3_512),
        _ => Err(RpcOutcome::fatal(&format!(
            "未知の RSA ハッシュ識別子です: {code}"
        ))),
    }
}

fn parse_sig_pad(code: u8) -> Result<RsaSignaturePadding, RpcOutcome> {
    match code {
        0 => Ok(RsaSignaturePadding::pkcs1()),
        1 => Ok(RsaSignaturePadding::pss()),
        _ => Err(RpcOutcome::fatal(&format!(
            "未知の RSA 署名パディング識別子です: {code}"
        ))),
    }
}

fn handle_sha3_capabilities(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pkcs8 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    if let Err(e) = Rsa::from_pkcs8_der(pkcs8) {
        return RpcOutcome::expected_error(e.message());
    }
    RpcOutcome::ok_with(|w| {
        for _ in 0..9 {
            w.write_bool(true);
        }
    })
}

fn handle_export_key_format(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pkcs8 = match reader.read_bytes() {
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
    let rsa = match Rsa::from_pkcs8_der(pkcs8) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let out: Vec<u8> = match fmt {
        0 => rsa.to_pkcs1_public_der(),
        1 => rsa.to_pkcs1_public_pem().into_bytes(),
        2 => rsa.to_spki_der(),
        3 => rsa.to_spki_pem().into_bytes(),
        4 => match rsa.to_pkcs1_private_der() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        5 => match rsa.to_pkcs1_private_pem() {
            Ok(s) => s.as_bytes().to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        6 => match rsa.to_pkcs8_der() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        7 => match rsa.to_pkcs8_pem() {
            Ok(s) => s.as_bytes().to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        _ => return RpcOutcome::fatal(&format!("未知の鍵形式識別子です: {fmt}")),
    };
    RpcOutcome::ok_with(|w| w.write_bytes(&out))
}

fn handle_import_key_and_reexport(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let as_utf8 = || core::str::from_utf8(data).map_err(|_| "不正な UTF-8 文字列です");
    let rsa_res = match fmt {
        0 => Rsa::from_pkcs1_public_der(data).map_err(|e| e.message()),
        1 => as_utf8().and_then(|s| Rsa::from_pkcs1_public_pem(s).map_err(|e| e.message())),
        2 => Rsa::from_spki_der(data).map_err(|e| e.message()),
        3 => as_utf8().and_then(|s| Rsa::from_spki_pem(s).map_err(|e| e.message())),
        4 => Rsa::from_pkcs1_private_der(data).map_err(|e| e.message()),
        5 => as_utf8().and_then(|s| Rsa::from_pkcs1_private_pem(s).map_err(|e| e.message())),
        6 => Rsa::from_pkcs8_der(data).map_err(|e| e.message()),
        7 => as_utf8().and_then(|s| Rsa::from_pkcs8_pem(s).map_err(|e| e.message())),
        8 => as_utf8().and_then(|s| Rsa::from_pem(s).map_err(|e| e.message())),
        _ => return RpcOutcome::fatal(&format!("未知の鍵インポート形式です: {fmt}")),
    };
    let rsa = match rsa_res {
        Ok(k) => k,
        Err(msg) => return RpcOutcome::expected_error(msg),
    };

    let has_priv = rsa.has_private_key();
    let spki = rsa.to_spki_der();
    let pkcs8 = if has_priv {
        match rsa.to_pkcs8_der() {
            Ok(v) => Some(v.to_vec()),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        }
    } else {
        None
    };
    RpcOutcome::ok_with(|w| {
        w.write_bool(has_priv);
        w.write_bytes(&spki);
        w.write_option(pkcs8.as_deref(), |lw, b| lw.write_bytes(b));
    })
}

fn handle_export_parameters(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let is_priv_src = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_der = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let include_priv = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let rsa = if is_priv_src {
        Rsa::from_pkcs8_der(key_der)
    } else {
        Rsa::from_spki_der(key_der)
    };
    let rsa = match rsa {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let p = match rsa.export_parameters(include_priv) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    RpcOutcome::ok_with(|w| {
        w.write_bytes(&p.modulus);
        w.write_bytes(&p.exponent);
        w.write_option(p.d.as_deref(), |lw, b| lw.write_bytes(b));
        w.write_option(p.p.as_deref(), |lw, b| lw.write_bytes(b));
        w.write_option(p.q.as_deref(), |lw, b| lw.write_bytes(b));
        w.write_option(p.dp.as_deref(), |lw, b| lw.write_bytes(b));
        w.write_option(p.dq.as_deref(), |lw, b| lw.write_bytes(b));
        w.write_option(p.inverse_q.as_deref(), |lw, b| lw.write_bytes(b));
    })
}

fn handle_import_parameters(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let modulus = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let exponent = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let d = match reader.read_option(|r| r.read_bytes().map(|s| s.to_vec())) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p = match reader.read_option(|r| r.read_bytes().map(|s| s.to_vec())) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let q = match reader.read_option(|r| r.read_bytes().map(|s| s.to_vec())) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let dp = match reader.read_option(|r| r.read_bytes().map(|s| s.to_vec())) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let dq = match reader.read_option(|r| r.read_bytes().map(|s| s.to_vec())) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let inverse_q = match reader.read_option(|r| r.read_bytes().map(|s| s.to_vec())) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let params = RsaParameters {
        modulus,
        exponent,
        d,
        p,
        q,
        dp,
        dq,
        inverse_q,
    };
    let rsa = match Rsa::from_parameters(&params) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let has_priv = rsa.has_private_key();
    let spki = rsa.to_spki_der();
    RpcOutcome::ok_with(|w| {
        w.write_bool(has_priv);
        w.write_bytes(&spki);
    })
}

fn handle_invalid_key_boundary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match kind {
        0 => match Rsa::generate(1024) {
            Ok(k) => RpcOutcome::ok_with(|w| w.write_i32(k.key_size_bits() as i32)),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        1 => {
            let rsa = match Rsa::from_pkcs8_der(data) {
                Ok(k) => k,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            let full = match rsa.export_parameters(true) {
                Ok(p) => p,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            let d_only = RsaParameters {
                modulus: full.modulus.clone(),
                exponent: full.exponent.clone(),
                d: full.d.clone(),
                p: None,
                q: None,
                dp: None,
                dq: None,
                inverse_q: None,
            };
            match Rsa::from_parameters(&d_only) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(e) => RpcOutcome::expected_error(e.message()),
            }
        }
        _ => RpcOutcome::fatal(&format!("未知の境界検証識別子です: {kind}")),
    }
}

fn handle_sign_data(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key_der = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_private = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_hash_alg(hash_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let pad = match parse_sig_pad(pad_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rsa = if is_private {
        Rsa::from_pkcs8_der(key_der)
    } else {
        Rsa::from_spki_der(key_der)
    };
    let rsa = match rsa {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match rsa.sign_data(data, alg, pad) {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_sign_hash(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key_der = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_private = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_hash_alg(hash_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let pad = match parse_sig_pad(pad_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rsa = if is_private {
        Rsa::from_pkcs8_der(key_der)
    } else {
        Rsa::from_spki_der(key_der)
    };
    let rsa = match rsa {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match rsa.sign_hash(hash, alg, pad) {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_verify_data(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let spki = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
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

    let alg = match parse_hash_alg(hash_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let pad = match parse_sig_pad(pad_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rsa = match Rsa::from_spki_der(spki) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match rsa.verify_data(data, sig, alg, pad) {
        Ok(ok) => RpcOutcome::ok_with(|w| w.write_bool(ok)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_verify_hash(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let spki = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash = match reader.read_bytes() {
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

    let alg = match parse_hash_alg(hash_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let pad = match parse_sig_pad(pad_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rsa = match Rsa::from_spki_der(spki) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match rsa.verify_hash(hash, sig, alg, pad) {
        Ok(ok) => RpcOutcome::ok_with(|w| w.write_bool(ok)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_sign_pss_deterministic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pkcs8 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hash_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let salt = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_hash_alg(hash_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rsa = match Rsa::from_pkcs8_der(pkcs8) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match rsa.sign_pss_with_salt(data, alg, salt) {
        Ok(sig) => RpcOutcome::ok_with(|w| w.write_bytes(&sig)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}
