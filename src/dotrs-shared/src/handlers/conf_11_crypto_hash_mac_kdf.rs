use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use dotrs::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, HkdfSha256, HkdfSha384, HkdfSha512, HmacSha1, HmacSha256,
    HmacSha384, HmacSha512, Pbkdf2, RandomNumberGenerator, Ripemd160, Sha1, Sha256, Sha384, Sha512,
    Zeroize, Zeroizing, fixed_time_eq, zeroize_bytes,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// フェーズ 2 ユニット `conf-11`（`System.Security.Cryptography` 前半）の `dotrs` 側ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.RandomNumberGenerator.FillBytes",
        handle_rng_fill_bytes,
    );
    reg.register(
        "System.Security.Cryptography.RandomNumberGenerator.GetBytes",
        handle_rng_get_bytes,
    );
    reg.register(
        "System.Security.Cryptography.RandomNumberGenerator.GetArray",
        handle_rng_get_array,
    );
    reg.register(
        "System.Security.Cryptography.RandomNumberGenerator.GetU32Below",
        handle_rng_get_u32_below,
    );
    reg.register(
        "System.Security.Cryptography.CryptographicOperations.FixedTimeEquals",
        handle_fixed_time_equals,
    );
    reg.register(
        "System.Security.Cryptography.CryptographicOperations.ZeroMemory",
        handle_zero_memory,
    );
    reg.register(
        "System.Security.Cryptography.Zeroizing.Lifecycle",
        handle_zeroizing_lifecycle,
    );
    reg.register(
        "System.Security.Cryptography.CryptoError.VerifyApi",
        handle_crypto_error_verify_api,
    );
    reg.register(
        "System.Security.Cryptography.Hash.OneShot",
        handle_hash_one_shot,
    );
    reg.register(
        "System.Security.Cryptography.Hash.Incremental",
        handle_hash_incremental,
    );
    reg.register(
        "System.Security.Cryptography.Hash.ResetAndClone",
        handle_hash_reset_and_clone,
    );
    reg.register(
        "System.Security.Cryptography.Hash.ConstantsAndDebug",
        handle_hash_constants_and_debug,
    );
    reg.register(
        "System.Security.Cryptography.Ripemd160.OneShot",
        handle_ripemd160_one_shot,
    );
    reg.register(
        "System.Security.Cryptography.Ripemd160.Incremental",
        handle_ripemd160_incremental,
    );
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

fn handle_rng_fill_bytes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut buf1 = vec![0u8; len];
    let mut buf2 = vec![0u8; len];
    if let Err(err) = RandomNumberGenerator::fill_bytes(&mut buf1) {
        return RpcOutcome::expected_error(err.message());
    }
    if let Err(err) = RandomNumberGenerator::fill_bytes(&mut buf2) {
        return RpcOutcome::expected_error(err.message());
    }
    RpcOutcome::ok_with(|w| {
        w.write_bytes(&buf1);
        w.write_bytes(&buf2);
    })
}

fn handle_rng_get_bytes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let buf1 = match RandomNumberGenerator::get_bytes(len) {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(err.message()),
    };
    let buf2 = match RandomNumberGenerator::get_bytes(len) {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(err.message()),
    };
    RpcOutcome::ok_with(|w| {
        w.write_bytes(&buf1);
        w.write_bytes(&buf2);
    })
}

fn handle_rng_get_array(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let size_tag = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match size_tag {
        0 => {
            let (Ok(a1), Ok(a2)) = (
                RandomNumberGenerator::get_array::<0>(),
                RandomNumberGenerator::get_array::<0>(),
            ) else {
                return RpcOutcome::expected_error("get_array<0> に失敗しました");
            };
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&a1);
                w.write_bytes(&a2);
            })
        }
        12 => {
            let (Ok(a1), Ok(a2)) = (
                RandomNumberGenerator::get_array::<12>(),
                RandomNumberGenerator::get_array::<12>(),
            ) else {
                return RpcOutcome::expected_error("get_array<12> に失敗しました");
            };
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&a1);
                w.write_bytes(&a2);
            })
        }
        32 => {
            let (Ok(a1), Ok(a2)) = (
                RandomNumberGenerator::get_array::<32>(),
                RandomNumberGenerator::get_array::<32>(),
            ) else {
                return RpcOutcome::expected_error("get_array<32> に失敗しました");
            };
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&a1);
                w.write_bytes(&a2);
            })
        }
        64 => {
            let (Ok(a1), Ok(a2)) = (
                RandomNumberGenerator::get_array::<64>(),
                RandomNumberGenerator::get_array::<64>(),
            ) else {
                return RpcOutcome::expected_error("get_array<64> に失敗しました");
            };
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&a1);
                w.write_bytes(&a2);
            })
        }
        _ => RpcOutcome::fatal(&format!("未対応の get_array サイズ指定です: {size_tag}")),
    }
}

fn handle_rng_get_u32_below(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let upper = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match RandomNumberGenerator::get_u32_below(upper) {
        Ok(v) => RpcOutcome::ok_with(|w| w.write_u32(v)),
        Err(err) => {
            if upper == 0 && err.kind() != CryptoErrorKind::InvalidParameter {
                return RpcOutcome::fatal("upper == 0 のエラー種別が InvalidParameter ではありません");
            }
            RpcOutcome::expected_error(err.message())
        }
    }
}

fn handle_fixed_time_equals(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let eq = fixed_time_eq(a, b);
    RpcOutcome::ok_with(|w| w.write_bool(eq))
}

fn handle_zero_memory(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut buf = initial.to_vec();
    zeroize_bytes(&mut buf);
    RpcOutcome::ok_with(|w| w.write_bytes(&buf))
}

struct DropZeroizeFlag {
    secret: [u8; 8],
    dropped: Arc<AtomicBool>,
}

impl Zeroize for DropZeroizeFlag {
    fn zeroize(&mut self) {
        self.secret.zeroize();
        self.dropped.store(true, Ordering::SeqCst);
    }
}

fn handle_zeroizing_lifecycle(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const CONST_ZERO: Zeroizing<[u8; 8]> = Zeroizing::new([0u8; 8]);
    let mut z_arr = Zeroizing::new([0x42u8; 16]);
    if let Some(first) = z_arr.get_mut(0) {
        *first = 0x99;
    }
    let deref_ok = z_arr.as_ref().first() == Some(&0x99)
        && AsRef::<[u8; 16]>::as_ref(&z_arr).get(1) == Some(&0x42);
    let cloned = z_arr.clone();
    let clone_ok = cloned.as_ref() == z_arr.as_ref();
    let def_z = Zeroizing::<[u8; 4]>::default();
    let default_ok = def_z.as_ref() == &[0u8; 4] && CONST_ZERO.as_ref() == &[0u8; 8];
    let dbg_str = format!("{z_arr:?}");

    let mut arr_u8 = [0xAAu8; 16];
    let mut arr_u32 = [0x1234_5678u32; 4];
    let mut arr_u64 = [0xDEAD_BEEF_CAFE_BABEu64; 2];
    let mut boxed: Box<[u8]> = vec![0x77u8; 12].into_boxed_slice();
    arr_u8.zeroize();
    arr_u32.zeroize();
    arr_u64.zeroize();
    boxed.zeroize();

    let mut z_vec = Zeroizing::from(Vec::with_capacity(64));
    z_vec.extend_from_slice(b"ephemeral-bearer-token");
    z_vec.zeroize();
    let vec_ok = z_vec.is_empty() && z_vec.capacity() >= 64;

    let mut z_str = Zeroizing::new(String::from("db-password-日本語"));
    z_str.zeroize();
    let str_ok = z_str.is_empty();

    let flag = Arc::new(AtomicBool::new(false));
    let guarded = Zeroizing::new(DropZeroizeFlag {
        secret: [0x5Au8; 8],
        dropped: Arc::clone(&flag),
    });
    drop(guarded);
    let drop_ok = flag.load(Ordering::SeqCst);

    let primitives_zero_ok = arr_u8 == [0u8; 16]
        && arr_u32 == [0u32; 4]
        && arr_u64 == [0u64; 2]
        && boxed.iter().all(|b| *b == 0);

    RpcOutcome::ok_with(|w| {
        w.write_bool(deref_ok && clone_ok && default_ok);
        w.write_str(&dbg_str);
        w.write_bool(primitives_zero_ok && vec_ok && str_ok);
        w.write_bool(drop_ok);
    })
}

fn handle_crypto_error_verify_api(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const SAMPLE: CryptoError = CryptoError::new(CryptoErrorKind::InvalidParameter, "上限値不正");
    let kind_ok = SAMPLE.kind() == CryptoErrorKind::InvalidParameter;
    let msg_ok = SAMPLE.message() == "上限値不正";
    let disp_str = format!("{SAMPLE}");
    let eq_ok = SAMPLE.clone() == SAMPLE;

    let all_kinds = [
        CryptoErrorKind::AuthenticationFailed,
        CryptoErrorKind::SignatureVerificationFailed,
        CryptoErrorKind::InvalidKeyLength,
        CryptoErrorKind::InvalidNonceLength,
        CryptoErrorKind::InvalidTagLength,
        CryptoErrorKind::InvalidOutputLength,
        CryptoErrorKind::InvalidParameter,
        CryptoErrorKind::InvalidPrivateKey,
        CryptoErrorKind::InvalidPublicKey,
        CryptoErrorKind::InvalidSignature,
        CryptoErrorKind::InvalidPem,
        CryptoErrorKind::InvalidAsn1Der,
        CryptoErrorKind::UnsupportedAlgorithm,
        CryptoErrorKind::RandomGenerationFailed,
    ];
    let mut all_distinct = true;
    for (i, &ki) in all_kinds.iter().enumerate() {
        let e = CryptoError::new(ki, "静的");
        if e.kind() != ki {
            all_distinct = false;
        }
        for (j, &kj) in all_kinds.iter().enumerate() {
            if i != j && ki == kj {
                all_distinct = false;
            }
        }
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(kind_ok && msg_ok && eq_ok && all_distinct);
        w.write_str(&disp_str);
        w.write_u32(all_kinds.len() as u32);
    })
}

fn handle_hash_one_shot(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
            let d = Sha256::hash(data);
            RpcOutcome::ok_with(|w| w.write_bytes(&d))
        }
        1 => {
            let d = Sha384::hash(data);
            RpcOutcome::ok_with(|w| w.write_bytes(&d))
        }
        2 => {
            let d = Sha512::hash(data);
            RpcOutcome::ok_with(|w| w.write_bytes(&d))
        }
        3 => {
            let d = Sha1::hash(data);
            RpcOutcome::ok_with(|w| w.write_bytes(&d))
        }
        _ => RpcOutcome::fatal(&format!("未知のハッシュアルゴリズム識別子です: {alg}")),
    }
}

fn run_incremental_hash<H, const N: usize>(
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
        let split = chunks.len() / 2;
        if let Some(first_half) = chunks.get(..split) {
            for chunk in first_half {
                update_fn(&mut hasher, chunk);
            }
        }
        outputs.push(finalize_reset_fn(&mut hasher).to_vec());

        if let Some(second_half) = chunks.get(split..) {
            for chunk in second_half {
                update_fn(&mut hasher, chunk);
            }
        }
        outputs.push(finalize_reset_fn(&mut hasher).to_vec());
    }
    outputs
}

fn handle_hash_incremental(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
        0 => run_incremental_hash(
            Sha256::new(),
            &chunks,
            reset_after_first,
            Sha256::update,
            Sha256::finalize_reset,
        ),
        1 => run_incremental_hash(
            Sha384::new(),
            &chunks,
            reset_after_first,
            Sha384::update,
            Sha384::finalize_reset,
        ),
        2 => run_incremental_hash(
            Sha512::new(),
            &chunks,
            reset_after_first,
            Sha512::update,
            Sha512::finalize_reset,
        ),
        3 => run_incremental_hash(
            Sha1::new(),
            &chunks,
            reset_after_first,
            Sha1::update,
            Sha1::finalize_reset,
        ),
        _ => return RpcOutcome::fatal(&format!("未知のハッシュアルゴリズム識別子です: {alg}")),
    };

    RpcOutcome::ok_with(|w| w.write_bytes_array(&outputs))
}

fn run_reset_and_clone_hash<H: Clone, const N: usize>(
    new_fn: fn() -> H,
    update_fn: fn(&mut H, &[u8]),
    reset_fn: fn(&mut H),
    finalize_fn: fn(H) -> [u8; N],
    dirty: &[u8],
    prefix: &[u8],
    suffix_a: &[u8],
    suffix_b: &[u8],
) -> ([u8; N], [u8; N], [u8; N]) {
    let mut h_reset = new_fn();
    update_fn(&mut h_reset, dirty);
    reset_fn(&mut h_reset);
    update_fn(&mut h_reset, prefix);
    update_fn(&mut h_reset, suffix_a);
    let d_reset = finalize_fn(h_reset);

    let mut base = new_fn();
    update_fn(&mut base, prefix);
    let mut branch = base.clone();
    update_fn(&mut base, suffix_a);
    update_fn(&mut branch, suffix_b);
    let d_a = finalize_fn(base);
    let d_b = finalize_fn(branch);
    (d_reset, d_a, d_b)
}

fn handle_hash_reset_and_clone(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let dirty = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let prefix = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let suffix_a = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let suffix_b = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match alg {
        0 => {
            let (r, a, b) = run_reset_and_clone_hash(
                Sha256::default,
                Sha256::update,
                Sha256::reset,
                Sha256::finalize,
                dirty,
                prefix,
                suffix_a,
                suffix_b,
            );
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&r);
                w.write_bytes(&a);
                w.write_bytes(&b);
            })
        }
        1 => {
            let (r, a, b) = run_reset_and_clone_hash(
                Sha384::default,
                Sha384::update,
                Sha384::reset,
                Sha384::finalize,
                dirty,
                prefix,
                suffix_a,
                suffix_b,
            );
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&r);
                w.write_bytes(&a);
                w.write_bytes(&b);
            })
        }
        2 => {
            let (r, a, b) = run_reset_and_clone_hash(
                Sha512::default,
                Sha512::update,
                Sha512::reset,
                Sha512::finalize,
                dirty,
                prefix,
                suffix_a,
                suffix_b,
            );
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&r);
                w.write_bytes(&a);
                w.write_bytes(&b);
            })
        }
        3 => {
            let (r, a, b) = run_reset_and_clone_hash(
                Sha1::default,
                Sha1::update,
                Sha1::reset,
                Sha1::finalize,
                dirty,
                prefix,
                suffix_a,
                suffix_b,
            );
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&r);
                w.write_bytes(&a);
                w.write_bytes(&b);
            })
        }
        _ => RpcOutcome::fatal(&format!("未知のハッシュアルゴリズム識別子です: {alg}")),
    }
}

fn handle_hash_constants_and_debug(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const H256: Sha256 = Sha256::new();
    const H384: Sha384 = Sha384::new();
    const H512: Sha512 = Sha512::new();
    const H1: Sha1 = Sha1::new();
    const HRIP: Ripemd160 = Ripemd160::new();

    let sizes_ok = Sha256::BLOCK_SIZE == 64
        && Sha256::OUTPUT_SIZE == 32
        && Sha384::BLOCK_SIZE == 128
        && Sha384::OUTPUT_SIZE == 48
        && Sha512::BLOCK_SIZE == 128
        && Sha512::OUTPUT_SIZE == 64
        && Sha1::BLOCK_SIZE == 64
        && Sha1::OUTPUT_SIZE == 20
        && Ripemd160::BLOCK_SIZE == 64
        && Ripemd160::OUTPUT_SIZE == 20;

    let dbg_ok = format!("{H256:?}") == "Sha256([REDACTED])"
        && format!("{H384:?}") == "Sha384([REDACTED])"
        && format!("{H512:?}") == "Sha512([REDACTED])"
        && format!("{H1:?}") == "Sha1([REDACTED])"
        && format!("{HRIP:?}") == "Ripemd160([REDACTED])";

    let empty_ok = H256.finalize() == Sha256::hash(b"")
        && H384.finalize() == Sha384::hash(b"")
        && H512.finalize() == Sha512::hash(b"")
        && H1.finalize() == Sha1::hash(b"")
        && HRIP.finalize() == Ripemd160::hash(b"");

    RpcOutcome::ok_with(|w| {
        w.write_bool(sizes_ok && dbg_ok && empty_ok);
    })
}

fn handle_ripemd160_one_shot(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let digest = Ripemd160::hash(data);
    RpcOutcome::ok_with(|w| w.write_bytes(&digest))
}

fn handle_ripemd160_incremental(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let chunks = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let dirty = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let prefix = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let suffix_a = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let suffix_b = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut h = Ripemd160::new();
    for chunk in &chunks {
        h.update(chunk);
    }
    let d1 = h.finalize_reset();
    for chunk in &chunks {
        h.update(chunk);
    }
    let d2 = h.finalize();

    let (d_reset, d_a, d_b) = run_reset_and_clone_hash(
        Ripemd160::default,
        Ripemd160::update,
        Ripemd160::reset,
        Ripemd160::finalize,
        dirty,
        prefix,
        suffix_a,
        suffix_b,
    );

    let mut joined_a = prefix.to_vec();
    joined_a.extend_from_slice(suffix_a);
    let mut joined_b = prefix.to_vec();
    joined_b.extend_from_slice(suffix_b);

    let matches_all = d1 == d2
        && d_reset == Ripemd160::hash(&joined_a)
        && d_a == Ripemd160::hash(&joined_a)
        && d_b == Ripemd160::hash(&joined_b);

    RpcOutcome::ok_with(|w| {
        w.write_bool(matches_all);
        w.write_bytes(&d1);
    })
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
                return RpcOutcome::fatal("HMAC 検証エラー種別が AuthenticationFailed ではありません");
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
                return RpcOutcome::fatal("HKDF derive_key 失敗時に出力バッファがゼロ化されていません");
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

    let arr0_ok = matches!(HkdfSha256::derive_array::<0>(None, b"ikm", b"info"), Ok(a) if a.is_empty());

    let mut buf_short_prk = [0xAAu8; 16];
    let short_prk_err_ok = match HkdfSha256::expand(&[0u8; 31], b"info", &mut buf_short_prk) {
        Err(e) => e.kind() == CryptoErrorKind::InvalidKeyLength && buf_short_prk == [0u8; 16],
        Ok(()) => false,
    };

    let mut buf_over_max = vec![0xAAu8; HkdfSha256::MAX_OUTPUT_SIZE + 1];
    let over_max_err_ok = match HkdfSha256::derive_key(None, b"ikm", b"info", &mut buf_over_max) {
        Err(e) => {
            e.kind() == CryptoErrorKind::InvalidOutputLength
                && buf_over_max.iter().all(|b| *b == 0)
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
