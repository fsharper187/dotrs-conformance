use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{
    CryptoErrorKind, HkdfSha256, HkdfSha384, HkdfSha512, HmacSha1, HmacSha256, HmacSha384,
    HmacSha512, Pbkdf2,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `Hmac`・`Hkdf`・`Pbkdf2` のハンドラを登録します。
pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.Hmac.OneShot",
        handle_hmac_one_shot,
    );
    reg.register(
        "System.Security.Cryptography.Hmac.Incremental",
        handle_hmac_incremental,
    );
    reg.register(
        "System.Security.Cryptography.Hmac.Verify",
        handle_hmac_verify,
    );
    reg.register(
        "System.Security.Cryptography.Hmac.ConstantsAndDebug",
        handle_hmac_constants_and_debug,
    );
    reg.register(
        "System.Security.Cryptography.Hkdf.Extract",
        handle_hkdf_extract,
    );
    reg.register(
        "System.Security.Cryptography.Hkdf.Expand",
        handle_hkdf_expand,
    );
    reg.register(
        "System.Security.Cryptography.Hkdf.DeriveKey",
        handle_hkdf_derive_key,
    );
    reg.register(
        "System.Security.Cryptography.Hkdf.DotrsExtensions",
        handle_hkdf_dotrs_extensions,
    );
    reg.register(
        "System.Security.Cryptography.Pbkdf2.Derive",
        handle_pbkdf2_derive,
    );
    reg.register(
        "System.Security.Cryptography.Pbkdf2.DotrsErrorZeroize",
        handle_pbkdf2_dotrs_error_zeroize,
    );
}

fn handle_hmac_one_shot(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key = match reader.read_bytes() {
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

    match alg {
        0 => {
            let tag = HmacSha256::mac(key, data);
            RpcOutcome::ok_with(|w| w.write_bytes(&tag))
        }
        1 => {
            let tag = HmacSha384::mac(key, data);
            RpcOutcome::ok_with(|w| w.write_bytes(&tag))
        }
        2 => {
            let tag = HmacSha512::mac(key, data);
            RpcOutcome::ok_with(|w| w.write_bytes(&tag))
        }
        3 => {
            let tag = HmacSha1::mac(key, data);
            RpcOutcome::ok_with(|w| w.write_bytes(&tag))
        }
        _ => RpcOutcome::fatal(&format!("未知の HMAC アルゴリズム識別子です: {alg}")),
    }
}

fn run_hmac_incremental<M: Clone, const N: usize>(
    mut mac: M,
    chunks: &[Vec<u8>],
    dirty: &[u8],
    update_fn: fn(&mut M, &[u8]),
    reset_fn: fn(&mut M),
    finalize_reset_fn: fn(&mut M) -> [u8; N],
    finalize_fn: fn(M) -> [u8; N],
) -> ([u8; N], [u8; N]) {
    update_fn(&mut mac, dirty);
    reset_fn(&mut mac);
    for chunk in chunks {
        update_fn(&mut mac, chunk);
    }
    let tag1 = finalize_reset_fn(&mut mac);

    let mut cloned = mac.clone();
    for chunk in chunks {
        update_fn(&mut cloned, chunk);
    }
    let tag2 = finalize_fn(cloned);
    (tag1, tag2)
}

fn handle_hmac_incremental(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunks = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let dirty = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match alg {
        0 => {
            let (t1, t2) = run_hmac_incremental(
                HmacSha256::new(key),
                &chunks,
                dirty,
                HmacSha256::update,
                HmacSha256::reset,
                HmacSha256::finalize_reset,
                HmacSha256::finalize,
            );
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&t1);
                w.write_bytes(&t2);
            })
        }
        1 => {
            let (t1, t2) = run_hmac_incremental(
                HmacSha384::new(key),
                &chunks,
                dirty,
                HmacSha384::update,
                HmacSha384::reset,
                HmacSha384::finalize_reset,
                HmacSha384::finalize,
            );
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&t1);
                w.write_bytes(&t2);
            })
        }
        2 => {
            let (t1, t2) = run_hmac_incremental(
                HmacSha512::new(key),
                &chunks,
                dirty,
                HmacSha512::update,
                HmacSha512::reset,
                HmacSha512::finalize_reset,
                HmacSha512::finalize,
            );
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&t1);
                w.write_bytes(&t2);
            })
        }
        3 => {
            let (t1, t2) = run_hmac_incremental(
                HmacSha1::new(key),
                &chunks,
                dirty,
                HmacSha1::update,
                HmacSha1::reset,
                HmacSha1::finalize_reset,
                HmacSha1::finalize,
            );
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&t1);
                w.write_bytes(&t2);
            })
        }
        _ => RpcOutcome::fatal(&format!("未知の HMAC アルゴリズム識別子です: {alg}")),
    }
}

fn handle_hmac_verify(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let tag = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_streaming = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match (alg, use_streaming) {
        (0, false) => HmacSha256::verify_tag(key, data, tag),
        (0, true) => {
            let mut m = HmacSha256::new(key);
            m.update(data);
            m.verify(tag)
        }
        (1, false) => HmacSha384::verify_tag(key, data, tag),
        (1, true) => {
            let mut m = HmacSha384::new(key);
            m.update(data);
            m.verify(tag)
        }
        (2, false) => HmacSha512::verify_tag(key, data, tag),
        (2, true) => {
            let mut m = HmacSha512::new(key);
            m.update(data);
            m.verify(tag)
        }
        (3, false) => HmacSha1::verify_tag(key, data, tag),
        (3, true) => {
            let mut m = HmacSha1::new(key);
            m.update(data);
            m.verify(tag)
        }
        _ => return RpcOutcome::fatal(&format!("未知の HMAC アルゴリズム識別子です: {alg}")),
    };

    match res {
        Ok(()) => RpcOutcome::ok(Vec::new()),
        Err(err) => {
            if err.kind() != CryptoErrorKind::AuthenticationFailed {
                return RpcOutcome::fatal(
                    "HMAC 検証エラー種別が AuthenticationFailed ではありません",
                );
            }
            RpcOutcome::expected_error(err.message())
        }
    }
}

fn handle_hmac_constants_and_debug(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let m256 = HmacSha256::new(b"k");
    let m384 = HmacSha384::new(b"k");
    let m512 = HmacSha512::new(b"k");
    let m1 = HmacSha1::new(b"k");

    let sizes_ok = HmacSha256::BLOCK_SIZE == 64
        && HmacSha256::TAG_SIZE == 32
        && HmacSha384::BLOCK_SIZE == 128
        && HmacSha384::TAG_SIZE == 48
        && HmacSha512::BLOCK_SIZE == 128
        && HmacSha512::TAG_SIZE == 64
        && HmacSha1::BLOCK_SIZE == 64
        && HmacSha1::TAG_SIZE == 20;

    let dbg_ok = format!("{m256:?}") == "HmacSha256([REDACTED])"
        && format!("{m384:?}") == "HmacSha384([REDACTED])"
        && format!("{m512:?}") == "HmacSha512([REDACTED])"
        && format!("{m1:?}") == "HmacSha1([REDACTED])";

    RpcOutcome::ok_with(|w| w.write_bool(sizes_ok && dbg_ok))
}

fn handle_hkdf_extract(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let salt = match reader.read_option(|r| r.read_bytes()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ikm = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match alg {
        0 => {
            let prk = HkdfSha256::extract(salt, ikm);
            RpcOutcome::ok_with(|w| w.write_bytes(prk.as_ref()))
        }
        1 => {
            let prk = HkdfSha384::extract(salt, ikm);
            RpcOutcome::ok_with(|w| w.write_bytes(prk.as_ref()))
        }
        2 => {
            let prk = HkdfSha512::extract(salt, ikm);
            RpcOutcome::ok_with(|w| w.write_bytes(prk.as_ref()))
        }
        _ => RpcOutcome::fatal(&format!("未知の HKDF アルゴリズム識別子です: {alg}")),
    }
}

fn handle_hkdf_expand(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let prk = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let info = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let out_len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut okm = vec![0xAAu8; out_len];
    let res = match alg {
        0 => HkdfSha256::expand(prk, info, &mut okm),
        1 => HkdfSha384::expand(prk, info, &mut okm),
        2 => HkdfSha512::expand(prk, info, &mut okm),
        _ => return RpcOutcome::fatal(&format!("未知の HKDF アルゴリズム識別子です: {alg}")),
    };

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bytes(&okm)),
        Err(err) => {
            if !okm.iter().all(|b| *b == 0) {
                return RpcOutcome::fatal("HKDF expand 失敗時に出力バッファがゼロ化されていません");
            }
            RpcOutcome::expected_error(err.message())
        }
    }
}

fn handle_hkdf_derive_key(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let salt = match reader.read_option(|r| r.read_bytes()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ikm = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let info = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let out_len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut okm = vec![0xAAu8; out_len];
    let res = match alg {
        0 => HkdfSha256::derive_key(salt, ikm, info, &mut okm),
        1 => HkdfSha384::derive_key(salt, ikm, info, &mut okm),
        2 => HkdfSha512::derive_key(salt, ikm, info, &mut okm),
        _ => return RpcOutcome::fatal(&format!("未知の HKDF アルゴリズム識別子です: {alg}")),
    };

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bytes(&okm)),
        Err(err) => {
            if !okm.iter().all(|b| *b == 0) {
                return RpcOutcome::fatal(
                    "HKDF derive_key 失敗時に出力バッファがゼロ化されていません",
                );
            }
            RpcOutcome::expected_error(err.message())
        }
    }
}

fn handle_hkdf_dotrs_extensions(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let consts_ok = HkdfSha256::PRK_SIZE == 32
        && HkdfSha256::MAX_OUTPUT_SIZE == 8160
        && HkdfSha384::PRK_SIZE == 48
        && HkdfSha384::MAX_OUTPUT_SIZE == 12240
        && HkdfSha512::PRK_SIZE == 64
        && HkdfSha512::MAX_OUTPUT_SIZE == 16320;

    let mut okm256 = [0u8; 32];
    let _ = HkdfSha256::derive_key(Some(b"salt"), b"ikm", b"info", &mut okm256);
    let arr256_ok = match HkdfSha256::derive_array::<32>(Some(b"salt"), b"ikm", b"info") {
        Ok(arr) => arr.as_ref() == &okm256,
        Err(_) => false,
    };

    let mut okm384 = [0u8; 48];
    let _ = HkdfSha384::derive_key(None, b"ikm", b"info", &mut okm384);
    let arr384_ok = match HkdfSha384::derive_array::<48>(None, b"ikm", b"info") {
        Ok(arr) => arr.as_ref() == &okm384,
        Err(_) => false,
    };

    let mut okm512 = [0u8; 64];
    let _ = HkdfSha512::derive_key(Some(&[]), b"ikm", b"info", &mut okm512);
    let arr512_ok = match HkdfSha512::derive_array::<64>(Some(&[]), b"ikm", b"info") {
        Ok(arr) => arr.as_ref() == &okm512,
        Err(_) => false,
    };

    let arr0_ok =
        matches!(HkdfSha256::derive_array::<0>(None, b"ikm", b"info"), Ok(a) if a.is_empty());

    let mut buf_short_prk = [0xAAu8; 16];
    let short_prk_err_ok = match HkdfSha256::expand(&[0u8; 31], b"info", &mut buf_short_prk) {
        Err(e) => e.kind() == CryptoErrorKind::InvalidKeyLength && buf_short_prk == [0u8; 16],
        Ok(()) => false,
    };

    let mut buf_over_max = vec![0xAAu8; HkdfSha256::MAX_OUTPUT_SIZE + 1];
    let over_max_err_ok = match HkdfSha256::derive_key(None, b"ikm", b"info", &mut buf_over_max) {
        Err(e) => {
            e.kind() == CryptoErrorKind::InvalidOutputLength && buf_over_max.iter().all(|b| *b == 0)
        }
        Ok(()) => false,
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(
            consts_ok
                && arr256_ok
                && arr384_ok
                && arr512_ok
                && arr0_ok
                && short_prk_err_ok
                && over_max_err_ok,
        );
    })
}

fn handle_pbkdf2_derive(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let password = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let salt = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let iterations = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let out_len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut output = vec![0xAAu8; out_len];
    let res = match alg {
        0 => Pbkdf2::pbkdf2_hmac_sha256(password, salt, iterations, &mut output),
        1 => Pbkdf2::pbkdf2_hmac_sha384(password, salt, iterations, &mut output),
        2 => Pbkdf2::pbkdf2_hmac_sha512(password, salt, iterations, &mut output),
        3 => Pbkdf2::pbkdf2_hmac_sha1(password, salt, iterations, &mut output),
        _ => return RpcOutcome::fatal(&format!("未知の PBKDF2 アルゴリズム識別子です: {alg}")),
    };

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bytes(&output)),
        Err(err) => {
            if !output.iter().all(|b| *b == 0) {
                return RpcOutcome::fatal("PBKDF2 失敗時に出力バッファがゼロ化されていません");
            }
            RpcOutcome::expected_error(err.message())
        }
    }
}

fn handle_pbkdf2_dotrs_error_zeroize(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut buf256 = [0xAAu8; 32];
    let err_iter_256 = matches!(
        Pbkdf2::pbkdf2_hmac_sha256(b"pw", b"salt", 0, &mut buf256),
        Err(e) if e.kind() == CryptoErrorKind::InvalidParameter
    ) && buf256 == [0u8; 32];

    let mut buf384 = [0xAAu8; 48];
    let err_iter_384 = matches!(
        Pbkdf2::pbkdf2_hmac_sha384(b"pw", b"salt", 0, &mut buf384),
        Err(e) if e.kind() == CryptoErrorKind::InvalidParameter
    ) && buf384 == [0u8; 48];

    let mut buf512 = [0xAAu8; 64];
    let err_iter_512 = matches!(
        Pbkdf2::pbkdf2_hmac_sha512(b"pw", b"salt", 0, &mut buf512),
        Err(e) if e.kind() == CryptoErrorKind::InvalidParameter
    ) && buf512 == [0u8; 64];

    let mut buf1 = [0xAAu8; 20];
    let err_iter_1 = matches!(
        Pbkdf2::pbkdf2_hmac_sha1(b"pw", b"salt", 0, &mut buf1),
        Err(e) if e.kind() == CryptoErrorKind::InvalidParameter
    ) && buf1 == [0u8; 20];

    let err_empty_256 = matches!(
        Pbkdf2::pbkdf2_hmac_sha256(b"pw", b"salt", 1, &mut []),
        Err(e) if e.kind() == CryptoErrorKind::InvalidOutputLength
    );
    let err_empty_384 = matches!(
        Pbkdf2::pbkdf2_hmac_sha384(b"pw", b"salt", 1, &mut []),
        Err(e) if e.kind() == CryptoErrorKind::InvalidOutputLength
    );
    let err_empty_512 = matches!(
        Pbkdf2::pbkdf2_hmac_sha512(b"pw", b"salt", 1, &mut []),
        Err(e) if e.kind() == CryptoErrorKind::InvalidOutputLength
    );
    let err_empty_1 = matches!(
        Pbkdf2::pbkdf2_hmac_sha1(b"pw", b"salt", 1, &mut []),
        Err(e) if e.kind() == CryptoErrorKind::InvalidOutputLength
    );

    RpcOutcome::ok_with(|w| {
        w.write_bool(
            err_iter_256
                && err_iter_384
                && err_iter_512
                && err_iter_1
                && err_empty_256
                && err_empty_384
                && err_empty_512
                && err_empty_1,
        );
    })
}
