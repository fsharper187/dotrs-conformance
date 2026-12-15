use alloc::format;
use dotrs::System::Security::Cryptography::{
    Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, CryptoErrorKind,
};

use super::part1::{crypto_err_outcome, read_dotrs_ext_args};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.AesGcm.DotrsExt",
        handle_aes_gcm_dotrs_ext,
    );
    reg.register(
        "System.Security.Cryptography.ChaCha20Poly1305.DotrsExt",
        handle_chacha_dotrs_ext,
    );
}

fn handle_aes_gcm_dotrs_ext(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let (op, b1, b2, b3) = match read_dotrs_ext_args(reader) {
        Ok(v) => v,
        Err(out) => return out,
    };

    match op {
        "roundtrip_concat" => {
            let Ok(nonce) = <[u8; 12]>::try_from(b2) else {
                return RpcOutcome::expected_error("InvalidNonceLength");
            };
            let aad = b"dotrs-aead-aad";
            if b1.len() == 16 {
                let Ok(key) = <[u8; 16]>::try_from(b1) else {
                    return RpcOutcome::expected_error("InvalidKeyLength");
                };
                let c = Aes128Gcm::new(&key);
                let c_clone = c.clone();
                let dbg = format!("{c:?}");
                let constants_ok = Aes128Gcm::KEY_SIZE == 16
                    && Aes128Gcm::NONCE_SIZE == 12
                    && Aes128Gcm::TAG_SIZE == 16
                    && dbg == "Aes128Gcm([REDACTED])";
                let sealed = match c.encrypt(&nonce, aad, b3) {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let plain = match c_clone.decrypt(&nonce, aad, &sealed) {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let ok = constants_ok && plain.as_slice() == b3;
                RpcOutcome::ok_with(|w| {
                    w.write_bool(ok);
                    w.write_bytes(&sealed);
                    w.write_bytes(&plain);
                })
            } else {
                let Ok(key) = <[u8; 32]>::try_from(b1) else {
                    return RpcOutcome::expected_error("InvalidKeyLength");
                };
                let c = Aes256Gcm::new(&key);
                let c_clone = c.clone();
                let dbg = format!("{c:?}");
                let constants_ok = Aes256Gcm::KEY_SIZE == 32
                    && Aes256Gcm::NONCE_SIZE == 12
                    && Aes256Gcm::TAG_SIZE == 16
                    && dbg == "Aes256Gcm([REDACTED])";
                let sealed = match c.encrypt(&nonce, aad, b3) {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let plain = match c_clone.decrypt(&nonce, aad, &sealed) {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let ok = constants_ok && plain.as_slice() == b3;
                RpcOutcome::ok_with(|w| {
                    w.write_bool(ok);
                    w.write_bytes(&sealed);
                    w.write_bytes(&plain);
                })
            }
        }
        "tamper_zeroize" => {
            let Ok(nonce) = <[u8; 12]>::try_from(b2) else {
                return RpcOutcome::expected_error("InvalidNonceLength");
            };
            let aad = b"dotrs-tamper-aad";
            if b1.len() == 16 {
                let cipher = match Aes128Gcm::from_key_slice(b1) {
                    Ok(c) => c,
                    Err(e) => return crypto_err_outcome(e),
                };
                let mut ct = b3.to_vec();
                let tag = match cipher.encrypt_in_place_detached(&nonce, aad, &mut ct) {
                    Ok(t) => t,
                    Err(e) => return crypto_err_outcome(e),
                };
                let mut bad_tag = tag;
                if let Some(first) = bad_tag.get_mut(0) {
                    *first ^= 0x01;
                }
                let mut buf1 = ct.clone();
                let e1 = cipher
                    .decrypt_in_place_detached(&nonce, aad, &mut buf1, &bad_tag)
                    .err()
                    .map(|e| e.kind());
                let z1 = buf1.iter().all(|&x| x == 0);

                let mut buf2 = ct.clone();
                if let Some(first) = buf2.get_mut(0) {
                    *first ^= 0x01;
                }
                let e2 = cipher
                    .decrypt_in_place_detached(&nonce, aad, &mut buf2, &tag)
                    .err()
                    .map(|e| e.kind());
                let z2 = buf2.iter().all(|&x| x == 0);

                let mut buf3 = ct;
                let e3 = cipher
                    .decrypt_in_place_detached(&nonce, b"tampered-aad", &mut buf3, &tag)
                    .err()
                    .map(|e| e.kind());
                let z3 = buf3.iter().all(|&x| x == 0);

                let all_ok = e1 == Some(CryptoErrorKind::AuthenticationFailed)
                    && e2 == Some(CryptoErrorKind::AuthenticationFailed)
                    && e3 == Some(CryptoErrorKind::AuthenticationFailed)
                    && z1
                    && z2
                    && z3;
                RpcOutcome::ok_with(|w| w.write_bool(all_ok))
            } else {
                let cipher = match Aes256Gcm::from_key_slice(b1) {
                    Ok(c) => c,
                    Err(e) => return crypto_err_outcome(e),
                };
                let mut ct = b3.to_vec();
                let tag = match cipher.encrypt_in_place_detached(&nonce, aad, &mut ct) {
                    Ok(t) => t,
                    Err(e) => return crypto_err_outcome(e),
                };
                let mut bad_tag = tag;
                if let Some(last) = bad_tag.get_mut(15) {
                    *last ^= 0x80;
                }
                let mut buf1 = ct.clone();
                let e1 = cipher
                    .decrypt_in_place_detached(&nonce, aad, &mut buf1, &bad_tag)
                    .err()
                    .map(|e| e.kind());
                let z1 = buf1.iter().all(|&x| x == 0);

                let mut buf2 = ct;
                let e2 = cipher
                    .decrypt_in_place_detached(&nonce, b"tampered-aad", &mut buf2, &tag)
                    .err()
                    .map(|e| e.kind());
                let z2 = buf2.iter().all(|&x| x == 0);

                let all_ok = e1 == Some(CryptoErrorKind::AuthenticationFailed)
                    && e2 == Some(CryptoErrorKind::AuthenticationFailed)
                    && z1
                    && z2;
                RpcOutcome::ok_with(|w| w.write_bool(all_ok))
            }
        }
        "decrypt_short_tag" => {
            let Ok(nonce) = <[u8; 12]>::try_from(b2) else {
                return RpcOutcome::expected_error("InvalidNonceLength");
            };
            let res = if b1.len() == 16 {
                match Aes128Gcm::from_key_slice(b1) {
                    Ok(c) => c.decrypt(&nonce, b"", b3),
                    Err(e) => Err(e),
                }
            } else {
                match Aes256Gcm::from_key_slice(b1) {
                    Ok(c) => c.decrypt(&nonce, b"", b3),
                    Err(e) => Err(e),
                }
            };
            match res {
                Ok(v) => RpcOutcome::ok_with(|w| w.write_bytes(&v)),
                Err(e) => crypto_err_outcome(e),
            }
        }
        "random_gen" => {
            let is_128 = b1.first().copied().unwrap_or(16) == 16;
            let ok = if is_128 {
                let c1 = match Aes128Gcm::create_random() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let k1 = match Aes128Gcm::generate_key() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let k2 = match Aes128Gcm::generate_key() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let n1 = match Aes128Gcm::generate_nonce() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let n2 = match Aes128Gcm::generate_nonce() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let c2 = Aes128Gcm::new(&k1);
                let s1 = c1.encrypt(&n1, b"aad", b"hello");
                let s2 = c2.encrypt(&n2, b"aad", b"world");
                match (s1, s2) {
                    (Ok(ct1), Ok(ct2)) => {
                        let p1 = c1.decrypt(&n1, b"aad", &ct1);
                        let p2 = c2.decrypt(&n2, b"aad", &ct2);
                        *k1 != *k2
                            && n1 != n2
                            && p1.as_deref().ok() == Some(b"hello".as_slice())
                            && p2.as_deref().ok() == Some(b"world".as_slice())
                    }
                    _ => false,
                }
            } else {
                let c1 = match Aes256Gcm::create_random() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let k1 = match Aes256Gcm::generate_key() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let k2 = match Aes256Gcm::generate_key() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let n1 = match Aes256Gcm::generate_nonce() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let n2 = match Aes256Gcm::generate_nonce() {
                    Ok(v) => v,
                    Err(e) => return crypto_err_outcome(e),
                };
                let c2 = Aes256Gcm::new(&k1);
                let s1 = c1.encrypt(&n1, b"aad", b"hello");
                let s2 = c2.encrypt(&n2, b"aad", b"world");
                match (s1, s2) {
                    (Ok(ct1), Ok(ct2)) => {
                        let p1 = c1.decrypt(&n1, b"aad", &ct1);
                        let p2 = c2.decrypt(&n2, b"aad", &ct2);
                        *k1 != *k2
                            && n1 != n2
                            && p1.as_deref().ok() == Some(b"hello".as_slice())
                            && p2.as_deref().ok() == Some(b"world".as_slice())
                    }
                    _ => false,
                }
            };
            RpcOutcome::ok_with(|w| w.write_bool(ok))
        }
        _ => RpcOutcome::fatal("未知の AesGcm.DotrsExt 操作です"),
    }
}

fn handle_chacha_dotrs_ext(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let (op, b1, b2, b3) = match read_dotrs_ext_args(reader) {
        Ok(v) => v,
        Err(out) => return out,
    };

    match op {
        "roundtrip_concat" => {
            let Ok(key) = <[u8; 32]>::try_from(b1) else {
                return RpcOutcome::expected_error("InvalidKeyLength");
            };
            let Ok(nonce) = <[u8; 12]>::try_from(b2) else {
                return RpcOutcome::expected_error("InvalidNonceLength");
            };
            let aad = b"dotrs-chacha-aad";
            let c = ChaCha20Poly1305::new(&key);
            let c_clone = c.clone();
            let dbg = format!("{c:?}");
            let constants_ok = ChaCha20Poly1305::KEY_SIZE == 32
                && ChaCha20Poly1305::NONCE_SIZE == 12
                && ChaCha20Poly1305::TAG_SIZE == 16
                && dbg == "ChaCha20Poly1305([REDACTED])";
            let sealed = match c.encrypt(&nonce, aad, b3) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let plain = match c_clone.decrypt(&nonce, aad, &sealed) {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let ok = constants_ok && plain.as_slice() == b3;
            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_bytes(&sealed);
                w.write_bytes(&plain);
            })
        }
        "tamper_zeroize" => {
            let cipher = match ChaCha20Poly1305::from_key_slice(b1) {
                Ok(c) => c,
                Err(e) => return crypto_err_outcome(e),
            };
            let Ok(nonce) = <[u8; 12]>::try_from(b2) else {
                return RpcOutcome::expected_error("InvalidNonceLength");
            };
            let aad = b"chacha-tamper-aad";
            let mut ct = b3.to_vec();
            let tag = match cipher.encrypt_in_place_detached(&nonce, aad, &mut ct) {
                Ok(t) => t,
                Err(e) => return crypto_err_outcome(e),
            };

            let mut bad_tag = tag;
            if let Some(first) = bad_tag.get_mut(0) {
                *first ^= 0x01;
            }
            let mut buf1 = ct.clone();
            let e1 = cipher
                .decrypt_in_place_detached(&nonce, aad, &mut buf1, &bad_tag)
                .err()
                .map(|e| e.kind());
            let z1 = buf1.iter().all(|&x| x == 0);

            let mut buf2 = ct.clone();
            if let Some(first) = buf2.get_mut(0) {
                *first ^= 0x01;
            }
            let e2 = cipher
                .decrypt_in_place_detached(&nonce, aad, &mut buf2, &tag)
                .err()
                .map(|e| e.kind());
            let z2 = buf2.iter().all(|&x| x == 0);

            let mut buf3 = ct;
            let e3 = cipher
                .decrypt_in_place_detached(&nonce, b"tampered-aad", &mut buf3, &tag)
                .err()
                .map(|e| e.kind());
            let z3 = buf3.iter().all(|&x| x == 0);

            let all_ok = e1 == Some(CryptoErrorKind::AuthenticationFailed)
                && e2 == Some(CryptoErrorKind::AuthenticationFailed)
                && e3 == Some(CryptoErrorKind::AuthenticationFailed)
                && z1
                && z2
                && z3;
            RpcOutcome::ok_with(|w| w.write_bool(all_ok))
        }
        "decrypt_short_tag" => {
            let cipher = match ChaCha20Poly1305::from_key_slice(b1) {
                Ok(c) => c,
                Err(e) => return crypto_err_outcome(e),
            };
            let Ok(nonce) = <[u8; 12]>::try_from(b2) else {
                return RpcOutcome::expected_error("InvalidNonceLength");
            };
            match cipher.decrypt(&nonce, b"", b3) {
                Ok(v) => RpcOutcome::ok_with(|w| w.write_bytes(&v)),
                Err(e) => crypto_err_outcome(e),
            }
        }
        "random_gen" => {
            let c1 = match ChaCha20Poly1305::create_random() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let k1 = match ChaCha20Poly1305::generate_key() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let k2 = match ChaCha20Poly1305::generate_key() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let n1 = match ChaCha20Poly1305::generate_nonce() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let n2 = match ChaCha20Poly1305::generate_nonce() {
                Ok(v) => v,
                Err(e) => return crypto_err_outcome(e),
            };
            let c2 = ChaCha20Poly1305::new(&k1);
            let s1 = c1.encrypt(&n1, b"aad", b"hello");
            let s2 = c2.encrypt(&n2, b"aad", b"world");
            let ok = match (s1, s2) {
                (Ok(ct1), Ok(ct2)) => {
                    let p1 = c1.decrypt(&n1, b"aad", &ct1);
                    let p2 = c2.decrypt(&n2, b"aad", &ct2);
                    *k1 != *k2
                        && n1 != n2
                        && format!("{c1:?}") == "ChaCha20Poly1305([REDACTED])"
                        && p1.as_deref().ok() == Some(b"hello".as_slice())
                        && p2.as_deref().ok() == Some(b"world".as_slice())
                }
                _ => false,
            };
            RpcOutcome::ok_with(|w| w.write_bool(ok))
        }
        _ => RpcOutcome::fatal("未知の ChaCha20Poly1305.DotrsExt 操作です"),
    }
}
