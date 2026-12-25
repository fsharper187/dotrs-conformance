use alloc::format;
use dotrs::System::Security::Cryptography::{
    Rsa, RsaEncryptionPadding, RsaHashAlgorithm, RsaSignaturePadding,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Security.Cryptography.Rsa.Encrypt", handle_encrypt);
    reg.register("System.Security.Cryptography.Rsa.Decrypt", handle_decrypt);
    reg.register(
        "System.Security.Cryptography.Rsa.EncryptOaepDeterministic",
        handle_encrypt_oaep_deterministic,
    );
    reg.register(
        "System.Security.Cryptography.Rsa.LiveGenerateSmoke",
        handle_live_generate_smoke,
    );
}

fn parse_enc_pad(code: u8) -> Result<RsaEncryptionPadding, RpcOutcome> {
    match code {
        0 => Ok(RsaEncryptionPadding::pkcs1()),
        1 => Ok(RsaEncryptionPadding::oaep_sha1()),
        2 => Ok(RsaEncryptionPadding::oaep_sha256()),
        3 => Ok(RsaEncryptionPadding::oaep_sha384()),
        4 => Ok(RsaEncryptionPadding::oaep_sha512()),
        5 => Ok(RsaEncryptionPadding::oaep_sha3_256()),
        6 => Ok(RsaEncryptionPadding::oaep_sha3_384()),
        7 => Ok(RsaEncryptionPadding::oaep_sha3_512()),
        _ => Err(RpcOutcome::fatal(&format!(
            "未知の RSA 暗号化パディング識別子です: {code}"
        ))),
    }
}

fn parse_oaep_hash(code: u8) -> Result<RsaHashAlgorithm, RpcOutcome> {
    match code {
        1 => Ok(RsaHashAlgorithm::Sha1),
        2 => Ok(RsaHashAlgorithm::Sha256),
        3 => Ok(RsaHashAlgorithm::Sha384),
        4 => Ok(RsaHashAlgorithm::Sha512),
        5 => Ok(RsaHashAlgorithm::Sha3_256),
        6 => Ok(RsaHashAlgorithm::Sha3_384),
        7 => Ok(RsaHashAlgorithm::Sha3_512),
        _ => Err(RpcOutcome::fatal(&format!(
            "未知の RSA-OAEP ハッシュ識別子です: {code}"
        ))),
    }
}

fn handle_encrypt(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let spki = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_code = match reader.read_u8() {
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

    let pad = match parse_enc_pad(pad_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rsa = match Rsa::from_spki_der(spki) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match rsa.encrypt(plaintext, pad) {
        Ok(ct) => RpcOutcome::ok_with(|w| w.write_bytes(&ct)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_decrypt(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key_der = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_private = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_code = match reader.read_u8() {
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

    let pad = match parse_enc_pad(pad_code) {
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
    match rsa.decrypt(ciphertext, pad) {
        Ok(pt) => RpcOutcome::ok_with(|w| w.write_bytes(&pt)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_encrypt_oaep_deterministic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let spki = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let plaintext = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let hash = match parse_oaep_hash(pad_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rsa = match Rsa::from_spki_der(spki) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match rsa.encrypt_oaep_with_seed(plaintext, hash, &[], seed) {
        Ok(ct) => RpcOutcome::ok_with(|w| w.write_bytes(&ct)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_live_generate_smoke(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let rsa = match Rsa::generate(2048) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let msg = b"dotrs-rsa-live-smoke";
    let v1 = rsa
        .sign_data(msg, RsaHashAlgorithm::Sha256, RsaSignaturePadding::pkcs1())
        .and_then(|s| {
            rsa.verify_data(
                msg,
                &s,
                RsaHashAlgorithm::Sha256,
                RsaSignaturePadding::pkcs1(),
            )
        })
        == Ok(true);
    let v2 = rsa
        .sign_data(msg, RsaHashAlgorithm::Sha256, RsaSignaturePadding::pss())
        .and_then(|s| {
            rsa.verify_data(
                msg,
                &s,
                RsaHashAlgorithm::Sha256,
                RsaSignaturePadding::pss(),
            )
        })
        == Ok(true);
    let d1 = rsa
        .encrypt(msg, RsaEncryptionPadding::oaep_sha256())
        .and_then(|c| rsa.decrypt(&c, RsaEncryptionPadding::oaep_sha256()))
        .as_deref()
        == Ok(msg.as_slice());
    let d2 = rsa
        .encrypt(msg, RsaEncryptionPadding::pkcs1())
        .and_then(|c| rsa.decrypt(&c, RsaEncryptionPadding::pkcs1()))
        .as_deref()
        == Ok(msg.as_slice());
    let ok = rsa.key_size_bits() == 2048 && v1 && v2 && d1 && d2;
    RpcOutcome::ok_with(|w| w.write_bool(ok))
}
