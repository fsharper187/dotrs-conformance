use alloc::format;
use dotrs::System::Collections::HashSet;
use dotrs::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey,
    KeyAlgorithm, PrivateKey, PublicKey, X25519PublicKey, X25519SecretKey, decode_pem,
    decode_pem_secret, encode_pem, encode_pem_secret, x25519_diffie_hellman,
};

use super::part1::{crypto_err_outcome, public_key_raw_bytes, read_dotrs_ext_args};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.Ed25519.DotrsExt",
        handle_ed25519_dotrs_ext,
    );
    reg.register(
        "System.Security.Cryptography.X25519.DotrsExt",
        handle_x25519_dotrs_ext,
    );
    reg.register(
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        handle_unified_dotrs_ext,
    );
}

fn alg_to_u8(alg: KeyAlgorithm) -> u8 {
    match alg {
        KeyAlgorithm::P256 => 1,
        KeyAlgorithm::Secp256k1 => 2,
        KeyAlgorithm::Ed25519 => 3,
        KeyAlgorithm::X25519 => 4,
    }
}

fn handle_ed25519_dotrs_ext(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let (op, b1, b2, b3) = match read_dotrs_ext_args(reader) {
        Ok(v) => v,
        Err(out) => return out,
    };

    match op {
        "sign_and_verify" => {
            let Ok(seed_arr) = <[u8; 32]>::try_from(b1) else {
                return RpcOutcome::expected_error("InvalidPrivateKey");
            };
            let sk = Ed25519SigningKey::from_bytes(&seed_arr);
            let sk_slice = match Ed25519SigningKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sk_clone = sk.clone();
            let dbg = format!("{sk:?}");
            let vk = sk.verifying_key();
            let vk_bytes = vk.to_bytes();

            let vk_b = match Ed25519VerifyingKey::from_bytes(&vk_bytes) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let vk_s = match Ed25519VerifyingKey::from_slice(&vk_bytes) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let sig1 = sk.sign(b2);
            let sig2 = sk.sign(b2);
            let sig_raw = sig1.to_bytes();
            let sig_b = Ed25519Signature::from_bytes(&sig_raw);
            let sig_s = match Ed25519Signature::from_slice(&sig_raw) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let r_pkcs8_der = match Ed25519SigningKey::from_pkcs8_der(&sk.to_pkcs8_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_pkcs8_pem = match Ed25519SigningKey::from_pkcs8_pem(&sk.to_pkcs8_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_spki_der = match Ed25519VerifyingKey::from_spki_der(&vk.to_spki_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_spki_pem = match Ed25519VerifyingKey::from_spki_pem(&vk.to_spki_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let mut tampered_sig = sig_raw;
            if let Some(first) = tampered_sig.get_mut(0) {
                *first ^= 0x01;
            }
            let t_sig = Ed25519Signature::from_bytes(&tampered_sig);

            let ok = Ed25519SigningKey::SEED_SIZE == 32
                && Ed25519VerifyingKey::PUBLIC_KEY_SIZE == 32
                && Ed25519Signature::SIGNATURE_SIZE == 64
                && *sk.to_bytes() == seed_arr
                && *sk_slice.to_bytes() == seed_arr
                && *sk_clone.to_bytes() == seed_arr
                && dbg == "Ed25519SigningKey([REDACTED])"
                && vk_b == vk
                && vk_s == vk
                && sig1 == sig2
                && sig_b == sig1
                && sig_s == sig1
                && vk.verify(b2, &sig1).is_ok()
                && vk.verify(b2, &t_sig).err().map(|e| e.kind())
                    == Some(CryptoErrorKind::SignatureVerificationFailed)
                && vk
                    .verify(b"ed25519-tampered-msg", &sig1)
                    .err()
                    .map(|e| e.kind())
                    == Some(CryptoErrorKind::SignatureVerificationFailed)
                && r_pkcs8_der.verifying_key() == vk
                && r_pkcs8_pem.verifying_key() == vk
                && r_spki_der == vk
                && r_spki_pem == vk;

            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&vk_bytes);
                w.write_bytes(&sig_raw);
            })
        }
        "verify_only" => {
            let vk = match Ed25519VerifyingKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sig = match Ed25519Signature::from_slice(b3) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            match vk.verify(b2, &sig) {
                Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(e) => crypto_err_outcome(e),
            }
        }
        "pkcs8_pem_roundtrip" => {
            let pem = match core::str::from_utf8(b1) {
                Ok(s) => s,
                Err(_) => return RpcOutcome::expected_error("InvalidPem"),
            };
            let sk = match Ed25519SigningKey::from_pkcs8_pem(pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let der = sk.to_pkcs8_der();
            let sk2 = match Ed25519SigningKey::from_pkcs8_der(&der) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let vk = sk.verifying_key();
            let sig = sk2.sign(b"rfc8410-ed25519");
            let ok =
                vk.verify(b"rfc8410-ed25519", &sig).is_ok() && *sk.to_bytes() == *sk2.to_bytes();
            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&vk.to_bytes());
            })
        }
        "spki_pem_roundtrip" => {
            let pem = match core::str::from_utf8(b1) {
                Ok(s) => s,
                Err(_) => return RpcOutcome::expected_error("InvalidPem"),
            };
            let vk = match Ed25519VerifyingKey::from_spki_pem(pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let der = vk.to_spki_der();
            let vk2 = match Ed25519VerifyingKey::from_spki_der(&der) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let ok = vk == vk2;
            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&vk.to_bytes());
            })
        }
        "random_gen" => {
            let sk1 = match Ed25519SigningKey::create_random() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sk2 = match Ed25519SigningKey::create_random() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sig = sk1.sign(b"random-ed25519");
            let v_ok = sk1.verifying_key().verify(b"random-ed25519", &sig).is_ok();
            let r_ok = Ed25519SigningKey::from_pkcs8_pem(&sk1.to_pkcs8_pem())
                .map(|k| k.verifying_key() == sk1.verifying_key())
                .unwrap_or(false);
            let ok = *sk1.to_bytes() != *sk2.to_bytes() && v_ok && r_ok;
            RpcOutcome::ok_with(|w| w.write_bool(ok))
        }
        "expect_err_sk" => match Ed25519SigningKey::from_slice(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_vk" => match Ed25519VerifyingKey::from_slice(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_sig" => match Ed25519Signature::from_slice(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_pkcs8_der" => match Ed25519SigningKey::from_pkcs8_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_spki_der" => match Ed25519VerifyingKey::from_spki_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        _ => RpcOutcome::fatal("未知の Ed25519.DotrsExt 操作です"),
    }
}

fn handle_x25519_dotrs_ext(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let (op, b1, b2, _b3) = match read_dotrs_ext_args(reader) {
        Ok(v) => v,
        Err(out) => return out,
    };

    match op {
        "derive_and_formats" => {
            let Ok(sk_arr) = <[u8; 32]>::try_from(b1) else {
                return RpcOutcome::expected_error("InvalidPrivateKey");
            };
            let sk = X25519SecretKey::from_bytes(sk_arr);
            let sk_slice = match X25519SecretKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sk_clone = sk.clone();
            let dbg = format!("{sk:?}");
            let pk = sk.public_key();
            let pk_bytes = pk.to_bytes();
            let pk_b = X25519PublicKey::from_bytes(pk_bytes);
            let pk_s = match X25519PublicKey::from_slice(&pk_bytes) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let r_pkcs8_der = match X25519SecretKey::from_pkcs8_der(&sk.to_pkcs8_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_pkcs8_pem = match X25519SecretKey::from_pkcs8_pem(&sk.to_pkcs8_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_spki_der = match X25519PublicKey::from_spki_der(&pk.to_spki_der()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_spki_pem = match X25519PublicKey::from_spki_pem(&pk.to_spki_pem()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let ok = X25519SecretKey::KEY_SIZE == 32
                && X25519PublicKey::KEY_SIZE == 32
                && *sk.to_bytes() == sk_arr
                && *sk_slice.to_bytes() == sk_arr
                && *sk_clone.to_bytes() == sk_arr
                && dbg == "X25519SecretKey([REDACTED])"
                && pk_b == pk
                && pk_s == pk
                && r_pkcs8_der.public_key() == pk
                && r_pkcs8_pem.public_key() == pk
                && r_spki_der == pk
                && r_spki_pem == pk;

            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&pk_bytes);
            })
        }
        "diffie_hellman" => {
            let sk = match X25519SecretKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let pk = match X25519PublicKey::from_slice(b2) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let shared1 = match sk.diffie_hellman(&pk) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let shared2 = match x25519_diffie_hellman(&sk, &pk) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            // RFC 7748 §5: 公開鍵 u 座標の最上位ビット（第 255 ビット）はマスクされる
            let mut masked_pk_bytes = pk.to_bytes();
            if let Some(last) = masked_pk_bytes.get_mut(31) {
                *last ^= 0x80;
            }
            let masked_pk = X25519PublicKey::from_bytes(masked_pk_bytes);
            let shared_masked = match sk.diffie_hellman(&masked_pk) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let ok = *shared1 == *shared2 && *shared1 == *shared_masked;
            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&*shared1);
            })
        }
        "diffie_hellman_raw" => {
            let sk = match X25519SecretKey::from_slice(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let pk = match X25519PublicKey::from_slice(b2) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            match sk.diffie_hellman(&pk) {
                Ok(shared) => RpcOutcome::ok_with(|w| w.write_bytes(&*shared)),
                Err(e) => crypto_err_outcome(e),
            }
        }
        "pkcs8_and_spki_pem" => {
            let p8_pem = match core::str::from_utf8(b1) {
                Ok(s) => s,
                Err(_) => return RpcOutcome::expected_error("InvalidPem"),
            };
            let spki_pem = match core::str::from_utf8(b2) {
                Ok(s) => s,
                Err(_) => return RpcOutcome::expected_error("InvalidPem"),
            };
            let sk = match X25519SecretKey::from_pkcs8_pem(p8_pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let pk = match X25519PublicKey::from_spki_pem(spki_pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let ok = sk.public_key() == pk;
            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&pk.to_bytes());
            })
        }
        "random_gen" => {
            let a = match X25519SecretKey::create_random() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let b = match X25519SecretKey::create_random() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sa = match a.diffie_hellman(&b.public_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sb = match b.diffie_hellman(&a.public_key()) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_ok = X25519SecretKey::from_pkcs8_pem(&a.to_pkcs8_pem())
                .map(|k| k.public_key() == a.public_key())
                .unwrap_or(false);
            let ok = *a.to_bytes() != *b.to_bytes() && *sa == *sb && r_ok;
            RpcOutcome::ok_with(|w| w.write_bool(ok))
        }
        "expect_err_sk" => match X25519SecretKey::from_slice(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_pk" => match X25519PublicKey::from_slice(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_pkcs8_der" => match X25519SecretKey::from_pkcs8_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_spki_der" => match X25519PublicKey::from_spki_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        _ => RpcOutcome::fatal("未知の X25519.DotrsExt 操作です"),
    }
}

fn handle_unified_dotrs_ext(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let (op, b1, b2, _b3) = match read_dotrs_ext_args(reader) {
        Ok(v) => v,
        Err(out) => return out,
    };

    match op {
        "private_key_roundtrip" => {
            let key = match PrivateKey::from_pkcs8_der(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let key_clone = key.clone();
            let dbg = format!("{key:?}");
            let alg = key.algorithm();
            let pk = key.public_key();
            let p8_der = key.to_pkcs8_der();
            let p8_pem = key.to_pkcs8_pem();
            let spki_der = pk.to_spki_der();
            let spki_pem = pk.to_spki_pem();

            let r_der = match PrivateKey::from_pkcs8_der(&p8_der) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_pem = match PrivateKey::from_pkcs8_pem(&p8_pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_auto = match PrivateKey::from_pem(&p8_pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let pk_der = match PublicKey::from_spki_der(&spki_der) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let pk_pem = match PublicKey::from_spki_pem(&spki_pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let ok = dbg == "PrivateKey([REDACTED])"
                && key_clone.algorithm() == alg
                && key_clone.public_key() == pk
                && pk.algorithm() == alg
                && r_der.public_key() == pk
                && r_pem.public_key() == pk
                && r_auto.public_key() == pk
                && pk_der == pk
                && pk_pem == pk;

            let (alg_u8, raw_pub) = public_key_raw_bytes(&pk);
            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_u8(alg_u8);
                w.write_bytes(&raw_pub);
                w.write_bytes(&spki_der);
            })
        }
        "private_key_sec1_roundtrip" => {
            let key = match PrivateKey::from_sec1_der(b1) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let sec1_pem = match &key {
                PrivateKey::P256(k) => k.to_sec1_pem(),
                PrivateKey::Secp256k1(k) => k.to_sec1_pem(),
                _ => return RpcOutcome::expected_error("UnsupportedAlgorithm"),
            };
            let r_sec1_pem = match PrivateKey::from_sec1_pem(&sec1_pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let r_auto = match PrivateKey::from_pem(&sec1_pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let pk = key.public_key();
            let ok = r_sec1_pem.public_key() == pk && r_auto.public_key() == pk;
            let (alg_u8, raw_pub) = public_key_raw_bytes(&pk);
            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_u8(alg_u8);
                w.write_bytes(&raw_pub);
            })
        }
        "pem_secret_roundtrip" => {
            let label = match core::str::from_utf8(b1) {
                Ok(s) => s,
                Err(_) => return RpcOutcome::expected_error("InvalidParameter"),
            };
            let pem_pub = encode_pem(label, b2);
            let pem_sec = encode_pem_secret(label, b2);
            let dec_pub = match decode_pem(&pem_pub) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let dec_sec = match decode_pem_secret(&pem_sec) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let crlf_pem = pem_sec.replace('\n', "\r\n");
            let dec_crlf = match decode_pem_secret(&crlf_pem) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };

            let ok = pem_pub == *pem_sec
                && dec_pub.0 == label
                && dec_pub.1.as_slice() == b2
                && dec_sec.0 == label
                && dec_sec.1.as_slice() == b2
                && dec_crlf.0 == label
                && dec_crlf.1.as_slice() == b2;

            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_str(&pem_pub);
                w.write_str(&dec_sec.0);
                w.write_bytes(&dec_sec.1);
            })
        }
        "key_algorithm_and_error_traits" => {
            let mut set = HashSet::new();
            let _ = set.insert(KeyAlgorithm::P256);
            let _ = set.insert(KeyAlgorithm::Secp256k1);
            let _ = set.insert(KeyAlgorithm::Ed25519);
            let _ = set.insert(KeyAlgorithm::X25519);
            let _ = set.insert(KeyAlgorithm::P256);

            let err = CryptoError::new(CryptoErrorKind::InvalidParameter, "テストエラー");
            let dbg_alg = format!("{:?}", KeyAlgorithm::Ed25519);
            let disp_err = format!("{err}");
            let ok = set.len() == 4
                && set.contains(&KeyAlgorithm::Secp256k1)
                && alg_to_u8(KeyAlgorithm::P256) == 1
                && alg_to_u8(KeyAlgorithm::X25519) == 4
                && dbg_alg == "Ed25519"
                && err.kind() == CryptoErrorKind::InvalidParameter
                && err.message() == "テストエラー"
                && disp_err == "暗号処理エラー: テストエラー";

            RpcOutcome::ok_with(|w| w.write_bool(ok))
        }
        "expect_err_priv_pkcs8_der" => match PrivateKey::from_pkcs8_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_priv_sec1_der" => match PrivateKey::from_sec1_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_priv_pem" => match core::str::from_utf8(b1) {
            Ok(pem) => match PrivateKey::from_pem(pem) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(e) => crypto_err_outcome(e),
            },
            Err(_) => RpcOutcome::expected_error("InvalidPem"),
        },
        "expect_err_pub_spki_der" => match PublicKey::from_spki_der(b1) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => crypto_err_outcome(e),
        },
        "expect_err_pub_spki_pem" => match core::str::from_utf8(b1) {
            Ok(pem) => match PublicKey::from_spki_pem(pem) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(e) => crypto_err_outcome(e),
            },
            Err(_) => RpcOutcome::expected_error("InvalidPem"),
        },
        "expect_err_decode_pem" => match core::str::from_utf8(b1) {
            Ok(pem) => match decode_pem(pem) {
                Ok((l, d)) => RpcOutcome::ok_with(|w| {
                    w.write_str(&l);
                    w.write_bytes(&d);
                }),
                Err(e) => crypto_err_outcome(e),
            },
            Err(_) => RpcOutcome::expected_error("InvalidPem"),
        },
        "expect_err_decode_pem_secret" => match core::str::from_utf8(b1) {
            Ok(pem) => match decode_pem_secret(pem) {
                Ok((l, d)) => RpcOutcome::ok_with(|w| {
                    w.write_str(&l);
                    w.write_bytes(&d);
                }),
                Err(e) => crypto_err_outcome(e),
            },
            Err(_) => RpcOutcome::expected_error("InvalidPem"),
        },
        _ => RpcOutcome::fatal("未知の UnifiedKeysAndPem.DotrsExt 操作です"),
    }
}
