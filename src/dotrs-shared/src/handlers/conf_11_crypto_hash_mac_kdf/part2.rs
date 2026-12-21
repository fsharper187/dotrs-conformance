use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{Ripemd160, Sha1, Sha256, Sha384, Sha512};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `Hash` および `Ripemd160` のハンドラを登録します。
pub(super) fn register(reg: &mut HandlerRegistry) {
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
