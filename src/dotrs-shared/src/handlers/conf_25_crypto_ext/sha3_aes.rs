use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{
    AesCbc, HmacSha3_256, HmacSha3_384, HmacSha3_512, Sha3_256, Sha3_384, Sha3_512, Shake128,
    Shake256,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// SHA-3 / SHAKE / HMAC-SHA3 / AES-CBC の `dotrs` 側ハンドラを登録します。
pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.Sha3.Capabilities",
        handle_sha3_capabilities,
    );
    reg.register(
        "System.Security.Cryptography.Sha3.OneShot",
        handle_sha3_one_shot,
    );
    reg.register(
        "System.Security.Cryptography.Sha3.Incremental",
        handle_sha3_incremental,
    );
    reg.register(
        "System.Security.Cryptography.Shake.OneShot",
        handle_shake_one_shot,
    );
    reg.register(
        "System.Security.Cryptography.Shake.StreamingSqueeze",
        handle_shake_streaming_squeeze,
    );
    reg.register(
        "System.Security.Cryptography.Shake.InvalidPostSqueeze",
        handle_shake_invalid_post_squeeze,
    );
    reg.register(
        "System.Security.Cryptography.HmacSha3.OneShot",
        handle_hmac_sha3_one_shot,
    );
    reg.register(
        "System.Security.Cryptography.HmacSha3.Incremental",
        handle_hmac_sha3_incremental,
    );
    reg.register(
        "System.Security.Cryptography.HmacSha3.Verify",
        handle_hmac_sha3_verify,
    );
    reg.register(
        "System.Security.Cryptography.AesCbc.Encrypt",
        handle_aes_cbc_encrypt,
    );
    reg.register(
        "System.Security.Cryptography.AesCbc.Decrypt",
        handle_aes_cbc_decrypt,
    );
}

fn handle_sha3_capabilities(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    RpcOutcome::ok_with(|w| {
        for _ in 0..8 {
            w.write_bool(true);
        }
    })
}

fn handle_sha3_one_shot(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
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
            let d = Sha3_256::hash(data);
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_bytes(&d);
            })
        }
        1 => {
            let d = Sha3_384::hash(data);
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_bytes(&d);
            })
        }
        2 => {
            let d = Sha3_512::hash(data);
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_bytes(&d);
            })
        }
        _ => RpcOutcome::fatal(&format!("未知の SHA-3 アルゴリズム識別子です: {alg}")),
    }
}

fn run_inc_sha3<H, const N: usize>(
    mut hasher: H,
    chunks: &[Vec<u8>],
    reset_after_first: bool,
    update_fn: fn(&mut H, &[u8]),
    finalize_reset_fn: fn(&mut H) -> [u8; N],
) -> Vec<Vec<u8>> {
    let mut outputs = Vec::new();
    if !reset_after_first {
        for chunk in chunks {
            update_fn(&mut hasher, chunk);
        }
        outputs.push(finalize_reset_fn(&mut hasher).to_vec());
    } else {
        let split = chunks.len() >> 1;
        for chunk in chunks.iter().take(split) {
            update_fn(&mut hasher, chunk);
        }
        outputs.push(finalize_reset_fn(&mut hasher).to_vec());
        for chunk in chunks.iter().skip(split) {
            update_fn(&mut hasher, chunk);
        }
        outputs.push(finalize_reset_fn(&mut hasher).to_vec());
    }
    outputs
}

fn handle_sha3_incremental(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunks = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let reset_after_first = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let outputs = match alg {
        0 => run_inc_sha3(
            Sha3_256::new(),
            &chunks,
            reset_after_first,
            Sha3_256::update,
            Sha3_256::finalize_reset,
        ),
        1 => run_inc_sha3(
            Sha3_384::new(),
            &chunks,
            reset_after_first,
            Sha3_384::update,
            Sha3_384::finalize_reset,
        ),
        2 => run_inc_sha3(
            Sha3_512::new(),
            &chunks,
            reset_after_first,
            Sha3_512::update,
            Sha3_512::finalize_reset,
        ),
        _ => return RpcOutcome::fatal(&format!("未知の SHA-3 アルゴリズム識別子です: {alg}")),
    };
    RpcOutcome::ok_with(|w| {
        w.write_bool(true);
        w.write_bytes_array(&outputs);
    })
}

fn handle_shake_one_shot(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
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

    let out = match alg {
        0 => Shake128::hash_to_vec(data, out_len),
        1 => Shake256::hash_to_vec(data, out_len),
        _ => return RpcOutcome::fatal(&format!("未知の SHAKE アルゴリズム識別子です: {alg}")),
    };
    RpcOutcome::ok_with(|w| {
        w.write_bool(true);
        w.write_bytes(&out);
    })
}

fn handle_shake_streaming_squeeze(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunks = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let count = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mut lens = Vec::with_capacity(count);
    for _ in 0..count {
        match reader.read_u32() {
            Ok(v) => lens.push(v as usize),
            Err(e) => return RpcOutcome::fatal(&e),
        }
    }
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut segments = Vec::with_capacity(lens.len());
    match alg {
        0 => {
            let mut xof = Shake128::new();
            for c in &chunks {
                xof.update(c);
            }
            for &n in &lens {
                segments.push(xof.squeeze_to_vec(n));
            }
        }
        1 => {
            let mut xof = Shake256::new();
            for c in &chunks {
                xof.update(c);
            }
            for &n in &lens {
                segments.push(xof.squeeze_to_vec(n));
            }
        }
        _ => return RpcOutcome::fatal(&format!("未知の SHAKE アルゴリズム識別子です: {alg}")),
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(true);
        w.write_bytes_array(&segments);
    })
}

fn handle_shake_invalid_post_squeeze(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let prefix = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let sq_len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let late = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match alg {
        0 => {
            let mut xof = Shake128::new();
            xof.update(prefix);
            let _ = xof.squeeze_to_vec(sq_len);
            xof.try_update(late)
        }
        1 => {
            let mut xof = Shake256::new();
            xof.update(prefix);
            let _ = xof.squeeze_to_vec(sq_len);
            xof.try_update(late)
        }
        _ => return RpcOutcome::fatal(&format!("未知の SHAKE アルゴリズム識別子です: {alg}")),
    };
    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_hmac_sha3_one_shot(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
            let t = HmacSha3_256::mac(key, data);
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_bytes(&t);
            })
        }
        1 => {
            let t = HmacSha3_384::mac(key, data);
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_bytes(&t);
            })
        }
        2 => {
            let t = HmacSha3_512::mac(key, data);
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_bytes(&t);
            })
        }
        _ => RpcOutcome::fatal(&format!("未知の HMAC-SHA3 アルゴリズム識別子です: {alg}")),
    }
}

fn handle_hmac_sha3_incremental(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match alg {
        0 => {
            let mut h = HmacSha3_256::new(key);
            for c in &chunks {
                h.update(c);
            }
            let t1 = h.finalize_reset();
            for c in &chunks {
                h.update(c);
            }
            let t2 = h.finalize();
            let tags = alloc::vec![t1.to_vec(), t2.to_vec()];
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_bytes_array(&tags);
            })
        }
        1 => {
            let mut h = HmacSha3_384::new(key);
            for c in &chunks {
                h.update(c);
            }
            let t1 = h.finalize_reset();
            for c in &chunks {
                h.update(c);
            }
            let t2 = h.finalize();
            let tags = alloc::vec![t1.to_vec(), t2.to_vec()];
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_bytes_array(&tags);
            })
        }
        2 => {
            let mut h = HmacSha3_512::new(key);
            for c in &chunks {
                h.update(c);
            }
            let t1 = h.finalize_reset();
            for c in &chunks {
                h.update(c);
            }
            let t2 = h.finalize();
            let tags = alloc::vec![t1.to_vec(), t2.to_vec()];
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_bytes_array(&tags);
            })
        }
        _ => RpcOutcome::fatal(&format!("未知の HMAC-SHA3 アルゴリズム識別子です: {alg}")),
    }
}

fn handle_hmac_sha3_verify(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match alg {
        0 => HmacSha3_256::verify_tag(key, data, tag),
        1 => HmacSha3_384::verify_tag(key, data, tag),
        2 => HmacSha3_512::verify_tag(key, data, tag),
        _ => return RpcOutcome::fatal(&format!("未知の HMAC-SHA3 アルゴリズム識別子です: {alg}")),
    };
    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_aes_cbc_encrypt(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let iv = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let plaintext = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match pad_mode {
        0 => AesCbc::encrypt_cbc_pkcs7(key, iv, plaintext),
        1 => AesCbc::encrypt_cbc_no_padding(key, iv, plaintext),
        _ => return RpcOutcome::fatal(&format!("未知のパディングモードです: {pad_mode}")),
    };
    match res {
        Ok(ct) => RpcOutcome::ok_with(|w| w.write_bytes(&ct)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_aes_cbc_decrypt(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let iv = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ciphertext = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match pad_mode {
        0 => AesCbc::decrypt_cbc_pkcs7(key, iv, ciphertext),
        1 => AesCbc::decrypt_cbc_no_padding(key, iv, ciphertext),
        _ => return RpcOutcome::fatal(&format!("未知のパディングモードです: {pad_mode}")),
    };
    match res {
        Ok(pt) => RpcOutcome::ok_with(|w| w.write_bytes(&pt)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}
