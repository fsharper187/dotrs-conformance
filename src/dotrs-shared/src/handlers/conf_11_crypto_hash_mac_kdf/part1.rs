use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use dotrs::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, RandomNumberGenerator, Zeroize, Zeroizing, fixed_time_eq,
    zeroize_bytes,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `RandomNumberGenerator`・`CryptographicOperations`・`Zeroizing`・`CryptoError` のハンドラを登録します。
pub(super) fn register(reg: &mut HandlerRegistry) {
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
                return RpcOutcome::fatal(
                    "upper == 0 のエラー種別が InvalidParameter ではありません",
                );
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
