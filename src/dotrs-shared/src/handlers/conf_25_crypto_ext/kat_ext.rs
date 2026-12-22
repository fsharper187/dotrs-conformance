use dotrs::System::Security::Cryptography::{
    Argon2Params, Argon2Quota, Argon2id, Blake2b, Keccak256,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `Keccak256` / `Blake2b` / `Argon2id`（`.NET 11` 標準外）の `dotrs` 側ハンドラを登録します。
pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.Keccak256.OneShot",
        handle_keccak256_one_shot,
    );
    reg.register(
        "System.Security.Cryptography.Keccak256.Incremental",
        handle_keccak256_incremental,
    );
    reg.register(
        "System.Security.Cryptography.Blake2b.Hash",
        handle_blake2b_hash,
    );
    reg.register(
        "System.Security.Cryptography.Blake2b.Incremental",
        handle_blake2b_incremental,
    );
    reg.register(
        "System.Security.Cryptography.Blake2b.Mac",
        handle_blake2b_mac,
    );
    reg.register(
        "System.Security.Cryptography.Blake2b.VerifyTag",
        handle_blake2b_verify_tag,
    );
    reg.register(
        "System.Security.Cryptography.Argon2id.Derive",
        handle_argon2id_derive,
    );
    reg.register(
        "System.Security.Cryptography.Argon2id.PhcEncode",
        handle_argon2id_phc_encode,
    );
    reg.register(
        "System.Security.Cryptography.Argon2id.PhcVerify",
        handle_argon2id_phc_verify,
    );
    reg.register(
        "System.Security.Cryptography.Argon2id.PhcRandomRoundTrip",
        handle_argon2id_phc_random_round_trip,
    );
}

fn handle_keccak256_one_shot(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let d = Keccak256::hash(data);
    RpcOutcome::ok_with(|w| w.write_bytes(&d))
}

fn handle_keccak256_incremental(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let chunks = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let mut h = Keccak256::new();
    for c in &chunks {
        h.update(c);
    }
    let d = h.finalize();
    RpcOutcome::ok_with(|w| w.write_bytes(&d))
}

fn handle_blake2b_hash(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let out_len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    match Blake2b::hash_with_output_len(data, out_len) {
        Ok(d) => RpcOutcome::ok_with(|w| w.write_bytes(&d)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_blake2b_incremental(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let out_len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunks = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let mut h = match Blake2b::create_keyed(key, out_len) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    for c in &chunks {
        h.update(c);
    }
    let d1 = h.finalize_reset();
    for c in &chunks {
        h.update(c);
    }
    let d2 = h.finalize();
    RpcOutcome::ok_with(|w| {
        w.write_bytes(&d1);
        w.write_bytes(&d2);
    })
}

fn handle_blake2b_mac(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let out_len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    match Blake2b::mac(key, data, out_len) {
        Ok(tag) => RpcOutcome::ok_with(|w| w.write_bytes(&tag)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_blake2b_verify_tag(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    match Blake2b::verify_tag(key, data, tag) {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_argon2id_derive(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let m_kib = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let t = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let out_len = match reader.read_u32() {
        Ok(v) => v as usize,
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
    let secret = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ad = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_custom = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_m = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_t = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_p = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_out = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let params = match Argon2Params::create(m_kib, t, p, out_len) {
        Ok(p) => p.with_secret(secret).with_associated_data(ad),
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let quota = if use_custom {
        Argon2Quota::new()
            .with_max_memory_kib(max_m)
            .with_max_time_cost(max_t)
            .with_max_parallelism(max_p)
            .with_max_output_len(max_out)
    } else {
        Argon2Quota::default()
    };
    match Argon2id::derive_key_with_quota(password, salt, &params, &quota) {
        Ok(tag) => RpcOutcome::ok_with(|w| w.write_bytes(tag.as_slice())),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_argon2id_phc_encode(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let m_kib = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let t = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let out_len = match reader.read_u32() {
        Ok(v) => v as usize,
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
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let params = match Argon2Params::create(m_kib, t, p, out_len) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match Argon2id::hash_password_phc_with_salt(password, salt, &params) {
        Ok(phc) => RpcOutcome::ok_with(|w| w.write_str(&phc)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_argon2id_phc_verify(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let password = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let phc = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_custom = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_m = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_t = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_p = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_out = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let quota = if use_custom {
        Argon2Quota::new()
            .with_max_memory_kib(max_m)
            .with_max_time_cost(max_t)
            .with_max_parallelism(max_p)
            .with_max_output_len(max_out)
    } else {
        Argon2Quota::default()
    };
    match Argon2id::verify_phc_with_quota(password, phc, &quota) {
        Ok(matched) => RpcOutcome::ok_with(|w| w.write_bool(matched)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_argon2id_phc_random_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let m_kib = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let t = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let out_len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let password = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let wrong_password = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let params = match Argon2Params::create(m_kib, t, p, out_len) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let phc = match Argon2id::hash_password_phc(password, &params) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let prefix_ok = phc.starts_with("$argon2id$v=19$")
        && phc.split('$').count() == 6
        && phc
            .split('$')
            .skip(4)
            .all(|part| !part.is_empty() && !part.contains('='));
    let ok_match = Argon2id::verify_phc(password, &phc) == Ok(true);
    let ok_mismatch = Argon2id::verify_phc(wrong_password, &phc) == Ok(false);
    RpcOutcome::ok_with(|w| {
        w.write_bool(ok_match);
        w.write_bool(ok_mismatch);
        w.write_bool(prefix_ok);
    })
}
