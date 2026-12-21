use alloc::format;
use dotrs::System::Security::Cryptography::{
    CryptoErrorKind, P256Signature, P256SigningKey, P256VerifyingKey, Secp256k1Signature,
    Secp256k1SigningKey, Secp256k1VerifyingKey, Sha256, p256_ecdh, secp256k1_ecdh,
};

use super::part1::{crypto_err_outcome, read_dotrs_ext_args};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.P256.DotrsExt",
        handle_p256_dotrs_ext,
    );
    reg.register(
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        handle_secp256k1_dotrs_ext,
    );
}

fn sub_be_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    let mut idx = 32usize;
    while idx > 0 {
        idx -= 1;
        let av = a.get(idx).copied().unwrap_or(0) as u16;
        let bv = b.get(idx).copied().unwrap_or(0) as u16;
        let sub = bv.saturating_add(borrow);
        if av >= sub {
            if let Some(slot) = out.get_mut(idx) {
                *slot = (av - sub) as u8;
            }
            borrow = 0;
        } else {
            if let Some(slot) = out.get_mut(idx) {
                *slot = (av + 256 - sub) as u8;
            }
            borrow = 1;
        }
    }
    out
}

fn build_64(r: &[u8; 32], s: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (dst, src) in out.iter_mut().zip(r.iter().chain(s.iter())) {
        *dst = *src;
    }
    out
}

fn handle_p256_dotrs_ext(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let (op, b1, b2, b3) = match read_dotrs_ext_args(reader) {
        Ok(v) => v,
        Err(out) => return out,
    };

    match op {
        "key_derivation_and_formats" => {
            let Ok(b1_arr) = <[u8; 32]>::try_from(b1) else {
                return RpcOutcome::expected_error("InvalidPrivateKey");
            };
            let sk = match P256SigningKey::from_bytes(&b1_arr) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sk_slice = match P256SigningKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sk_clone = sk.clone();
            let dbg = format!("{sk:?}");
            let vk = sk.verifying_key();
            let comp = vk.to_compressed_bytes();
            let uncomp = vk.to_uncompressed_bytes();
            let sec1_t = vk.to_sec1_bytes(true);
            let sec1_f = vk.to_sec1_bytes(false);

            let vk_c = match P256VerifyingKey::from_sec1_bytes(&comp) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let vk_u = match P256VerifyingKey::from_sec1_bytes(&uncomp) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let r_pkcs8_der = match P256SigningKey::from_pkcs8_der(&sk.to_pkcs8_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_pkcs8_pem = match P256SigningKey::from_pkcs8_pem(&sk.to_pkcs8_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_sec1_der = match P256SigningKey::from_sec1_der(&sk.to_sec1_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_sec1_pem = match P256SigningKey::from_sec1_pem(&sk.to_sec1_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_spki_der = match P256VerifyingKey::from_spki_der(&vk.to_spki_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_spki_pem = match P256VerifyingKey::from_spki_pem(&vk.to_spki_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let ok = *sk.to_bytes() == b1_arr
                && *sk_slice.to_bytes() == b1_arr
                && *sk_clone.to_bytes() == b1_arr
                && dbg == "P256SigningKey([REDACTED])"
                && sec1_t.as_slice() == comp.as_slice()
                && sec1_f.as_slice() == uncomp.as_slice()
                && vk_c == vk
                && vk_u == vk
                && r_pkcs8_der.verifying_key() == vk
                && r_pkcs8_pem.verifying_key() == vk
                && r_sec1_der.verifying_key() == vk
                && r_sec1_pem.verifying_key() == vk
                && r_spki_der == vk
                && r_spki_pem == vk;

            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&comp);
                w.write_bytes(&uncomp);
            })
        }
        "rfc6979_and_sig_methods" => {
            let sk = match P256SigningKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let vk = sk.verifying_key();
            let sig1 = sk.sign(b2);
            let sig2 = sk.sign(b2);
            let digest = Sha256::hash(b2);
            let sig_pre = sk.sign_prehashed(&digest);
            let raw64 = sig1.to_bytes();
            let der = sig1.to_der();

            let parsed_b = match P256Signature::from_bytes(&raw64) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let parsed_s = match P256Signature::from_slice(&raw64) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let parsed_d = match P256Signature::from_der(&der) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let v_ok = vk.verify(b2, &sig1).is_ok()
                && vk.verify_prehashed(&digest, &sig1).is_ok()
                && vk.verify_der(b2, &der).is_ok()
                && vk.verify_prehashed_der(&digest, &der).is_ok()
                && vk.verify(b"wrong-msg", &sig1).err().map(|e| e.kind())
                    == Some(CryptoErrorKind::SignatureVerificationFailed);

            let high_ok = if b3.is_empty() {
                true
            } else {
                let high_sig = match P256Signature::from_slice(b3) {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                !high_sig.is_low_s()
                    && vk.verify(b2, &high_sig).is_ok()
                    && high_sig.normalize_s() == sig1
            };

            let ok = sig1 == sig2
                && sig_pre == sig1
                && sig1.is_low_s()
                && sig1.normalize_s() == sig1
                && raw64.get(0..32) == Some(sig1.r_bytes().as_slice())
                && raw64.get(32..64) == Some(sig1.s_bytes().as_slice())
                && parsed_b == sig1
                && parsed_s == sig1
                && parsed_d == sig1
                && v_ok
                && high_ok;

            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&raw64);
                w.write_bytes(&der);
            })
        }
        "ecdh_symmetry_and_random" => {
            let sk1 = match P256SigningKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sk2 = match P256SigningKey::from_slice(b2) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let s12 = match sk1.diffie_hellman(&sk2.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let s21 = match sk2.diffie_hellman(&sk1.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let s_fn = match p256_ecdh(&sk1, &sk2.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let r1 = match P256SigningKey::create_random() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r2 = match P256SigningKey::create_random() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let rs12 = match r1.diffie_hellman(&r2.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let rs21 = match r2.diffie_hellman(&r1.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_sig = r1.sign(b"rand-p256");
            let r_ver = r1.verifying_key().verify(b"rand-p256", &r_sig).is_ok();

            let ok = *s12 == *s21 && *s12 == *s_fn && *rs12 == *rs21 && r_ver;
            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&*s12);
            })
        }
        "expect_err_sk" => match P256SigningKey::from_slice(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_vk" => match P256VerifyingKey::from_sec1_bytes(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_sig_slice" => match P256Signature::from_slice(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_sig_der" => match P256Signature::from_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_pkcs8_der" => match P256SigningKey::from_pkcs8_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_pkcs8_pem" => match core::str::from_utf8(b1) {
            Ok(pem) => match P256SigningKey::from_pkcs8_pem(pem) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(e) => crypto_err_outcome(e),
            },
            Err(_) => RpcOutcome::expected_error("InvalidPem"),
        },
        "expect_err_sec1_der" => match P256SigningKey::from_sec1_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_sec1_pem" => match core::str::from_utf8(b1) {
            Ok(pem) => match P256SigningKey::from_sec1_pem(pem) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(e) => crypto_err_outcome(e),
            },
            Err(_) => RpcOutcome::expected_error("InvalidPem"),
        },
        "expect_err_spki_der" => match P256VerifyingKey::from_spki_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_spki_pem" => match core::str::from_utf8(b1) {
            Ok(pem) => match P256VerifyingKey::from_spki_pem(pem) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(e) => crypto_err_outcome(e),
            },
            Err(_) => RpcOutcome::expected_error("InvalidPem"),
        },
        _ => RpcOutcome::fatal("未知の P256.DotrsExt 操作です"),
    }
}

fn handle_secp256k1_dotrs_ext(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let (op, b1, b2, b3) = match read_dotrs_ext_args(reader) {
        Ok(v) => v,
        Err(out) => return out,
    };

    match op {
        "key_derivation_and_formats" => {
            let Ok(b1_arr) = <[u8; 32]>::try_from(b1) else {
                return RpcOutcome::expected_error("InvalidPrivateKey");
            };
            let sk = match Secp256k1SigningKey::from_bytes(&b1_arr) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sk_slice = match Secp256k1SigningKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sk_clone = sk.clone();
            let dbg = format!("{sk:?}");
            let vk = sk.verifying_key();
            let comp = vk.to_compressed_bytes();
            let uncomp = vk.to_uncompressed_bytes();
            let sec1_t = vk.to_sec1_bytes(true);
            let sec1_f = vk.to_sec1_bytes(false);

            let vk_c = match Secp256k1VerifyingKey::from_sec1_bytes(&comp) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let vk_u = match Secp256k1VerifyingKey::from_sec1_bytes(&uncomp) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let r_pkcs8_der = match Secp256k1SigningKey::from_pkcs8_der(&sk.to_pkcs8_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_pkcs8_pem = match Secp256k1SigningKey::from_pkcs8_pem(&sk.to_pkcs8_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_sec1_der = match Secp256k1SigningKey::from_sec1_der(&sk.to_sec1_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_sec1_pem = match Secp256k1SigningKey::from_sec1_pem(&sk.to_sec1_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_spki_der = match Secp256k1VerifyingKey::from_spki_der(&vk.to_spki_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_spki_pem = match Secp256k1VerifyingKey::from_spki_pem(&vk.to_spki_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let ok = *sk.to_bytes() == b1_arr
                && *sk_slice.to_bytes() == b1_arr
                && *sk_clone.to_bytes() == b1_arr
                && dbg == "Secp256k1SigningKey([REDACTED])"
                && sec1_t.as_slice() == comp.as_slice()
                && sec1_f.as_slice() == uncomp.as_slice()
                && vk_c == vk
                && vk_u == vk
                && r_pkcs8_der.verifying_key() == vk
                && r_pkcs8_pem.verifying_key() == vk
                && r_sec1_der.verifying_key() == vk
                && r_sec1_pem.verifying_key() == vk
                && r_spki_der == vk
                && r_spki_pem == vk;

            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&comp);
                w.write_bytes(&uncomp);
            })
        }
        "sign_bip62_and_high_s_reject" => {
            let sk = match Secp256k1SigningKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let Ok(order_n) = <[u8; 32]>::try_from(b3) else {
                return RpcOutcome::fatal("secp256k1 群位数 n は 32 バイトである必要があります");
            };
            let vk = sk.verifying_key();
            let sig1 = sk.sign(b2);
            let sig2 = sk.sign(b2);
            let digest = Sha256::hash(b2);
            let sig_pre = sk.sign_prehashed(&digest);
            let raw64 = sig1.to_bytes();
            let der = sig1.to_der();

            let parsed_b = match Secp256k1Signature::from_bytes(&raw64) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let parsed_s = match Secp256k1Signature::from_slice(&raw64) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let parsed_d = match Secp256k1Signature::from_der(&der) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let s_high_bytes = sub_be_32(&order_n, &sig1.s_bytes());
            let high_raw64 = build_64(&sig1.r_bytes(), &s_high_bytes);
            let high_sig = match Secp256k1Signature::from_bytes(&high_raw64) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let high_rejected = !high_sig.is_low_s()
                && vk.verify(b2, &high_sig).err().map(|e| e.kind())
                    == Some(CryptoErrorKind::SignatureVerificationFailed)
                && vk
                    .verify_prehashed(&digest, &high_sig)
                    .err()
                    .map(|e| e.kind())
                    == Some(CryptoErrorKind::SignatureVerificationFailed)
                && high_sig.normalize_s() == sig1
                && vk.verify(b2, &high_sig.normalize_s()).is_ok();

            let ok = sig1 == sig2
                && sig_pre == sig1
                && sig1.is_low_s()
                && sig1.normalize_s() == sig1
                && raw64.get(0..32) == Some(sig1.r_bytes().as_slice())
                && raw64.get(32..64) == Some(sig1.s_bytes().as_slice())
                && parsed_b == sig1
                && parsed_s == sig1
                && parsed_d == sig1
                && vk.verify(b2, &sig1).is_ok()
                && vk.verify_prehashed(&digest, &sig1).is_ok()
                && vk
                    .verify(b"tampered-secp256k1", &sig1)
                    .err()
                    .map(|e| e.kind())
                    == Some(CryptoErrorKind::SignatureVerificationFailed)
                && high_rejected;

            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&raw64);
                w.write_bytes(&der);
            })
        }
        "ecdh_symmetry_and_random" => {
            let sk1 = match Secp256k1SigningKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sk2 = match Secp256k1SigningKey::from_slice(b2) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let s12 = match sk1.diffie_hellman(&sk2.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let s21 = match sk2.diffie_hellman(&sk1.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let s_fn = match secp256k1_ecdh(&sk1, &sk2.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let r1 = match Secp256k1SigningKey::create_random() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r2 = match Secp256k1SigningKey::create_random() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let rs12 = match r1.diffie_hellman(&r2.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let rs21 = match r2.diffie_hellman(&r1.verifying_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_sig = r1.sign(b"rand-k1");
            let r_ver = r1.verifying_key().verify(b"rand-k1", &r_sig).is_ok();

            let ok = *s12 == *s21 && *s12 == *s_fn && *rs12 == *rs21 && r_ver;
            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&*s12);
            })
        }
        "expect_err_sk" => match Secp256k1SigningKey::from_slice(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_vk" => match Secp256k1VerifyingKey::from_sec1_bytes(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_sig_slice" => match Secp256k1Signature::from_slice(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_sig_der" => match Secp256k1Signature::from_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_pkcs8_der" => match Secp256k1SigningKey::from_pkcs8_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_sec1_der" => match Secp256k1SigningKey::from_sec1_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_spki_der" => match Secp256k1VerifyingKey::from_spki_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        _ => RpcOutcome::fatal("未知の Secp256k1.DotrsExt 操作です"),
    }
}
