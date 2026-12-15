use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{
    Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, CryptoError, CryptoErrorKind, KeyAlgorithm,
    P256Signature, P256SigningKey, P256VerifyingKey, PrivateKey, PublicKey, decode_pem,
    encode_pem, p256_ecdh,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        handle_aes_gcm_encrypt_detached,
    );
    reg.register(
        "System.Security.Cryptography.AesGcm.DecryptDetached",
        handle_aes_gcm_decrypt_detached,
    );
    reg.register(
        "System.Security.Cryptography.ChaCha20Poly1305.EncryptDetached",
        handle_chacha_encrypt_detached,
    );
    reg.register(
        "System.Security.Cryptography.ChaCha20Poly1305.DecryptDetached",
        handle_chacha_decrypt_detached,
    );
    reg.register(
        "System.Security.Cryptography.P256.VerifySignature",
        handle_p256_verify_signature,
    );
    reg.register(
        "System.Security.Cryptography.P256.SignAndVerify",
        handle_p256_sign_and_verify,
    );
    reg.register("System.Security.Cryptography.P256.Ecdh", handle_p256_ecdh);
    reg.register(
        "System.Security.Cryptography.KeyFormat.ImportPrivateKey",
        handle_import_private_key,
    );
    reg.register(
        "System.Security.Cryptography.KeyFormat.ImportPublicKey",
        handle_import_public_key,
    );
    reg.register("System.Security.Cryptography.Pem.Encode", handle_pem_encode);
    reg.register("System.Security.Cryptography.Pem.Decode", handle_pem_decode);
}

pub(super) fn error_kind_name(kind: CryptoErrorKind) -> &'static str {
    match kind {
        CryptoErrorKind::AuthenticationFailed => "AuthenticationFailed",
        CryptoErrorKind::SignatureVerificationFailed => "SignatureVerificationFailed",
        CryptoErrorKind::InvalidKeyLength => "InvalidKeyLength",
        CryptoErrorKind::InvalidNonceLength => "InvalidNonceLength",
        CryptoErrorKind::InvalidTagLength => "InvalidTagLength",
        CryptoErrorKind::InvalidOutputLength => "InvalidOutputLength",
        CryptoErrorKind::InvalidParameter => "InvalidParameter",
        CryptoErrorKind::InvalidPrivateKey => "InvalidPrivateKey",
        CryptoErrorKind::InvalidPublicKey => "InvalidPublicKey",
        CryptoErrorKind::InvalidSignature => "InvalidSignature",
        CryptoErrorKind::InvalidPem => "InvalidPem",
        CryptoErrorKind::InvalidAsn1Der => "InvalidAsn1Der",
        CryptoErrorKind::UnsupportedAlgorithm => "UnsupportedAlgorithm",
        CryptoErrorKind::RandomGenerationFailed => "RandomGenerationFailed",
    }
}

pub(super) fn crypto_err_outcome(err: CryptoError) -> RpcOutcome {
    RpcOutcome::expected_error(error_kind_name(err.kind()))
}

pub(super) fn read_dotrs_ext_args<'a>(
    reader: &mut PayloadReader<'a>,
) -> Result<(&'a str, &'a [u8], &'a [u8], &'a [u8]), RpcOutcome> {
    let op = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return Err(RpcOutcome::fatal(&e)),
    };
    let b1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return Err(RpcOutcome::fatal(&e)),
    };
    let b2 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return Err(RpcOutcome::fatal(&e)),
    };
    let b3 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return Err(RpcOutcome::fatal(&e)),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return Err(RpcOutcome::fatal(&e));
    }
    Ok((op, b1, b2, b3))
}

fn alg_to_u8(alg: KeyAlgorithm) -> u8 {
    match alg {
        KeyAlgorithm::P256 => 1,
        KeyAlgorithm::Secp256k1 => 2,
        KeyAlgorithm::Ed25519 => 3,
        KeyAlgorithm::X25519 => 4,
    }
}

pub(super) fn public_key_raw_bytes(pk: &PublicKey) -> (u8, Vec<u8>) {
    let alg = alg_to_u8(pk.algorithm());
    let bytes = match pk {
        PublicKey::P256(vk) => vk.to_uncompressed_bytes().to_vec(),
        PublicKey::Secp256k1(vk) => vk.to_uncompressed_bytes().to_vec(),
        PublicKey::Ed25519(vk) => vk.to_bytes().to_vec(),
        PublicKey::X25519(pk_x) => pk_x.to_bytes().to_vec(),
    };
    (alg, bytes)
}

fn handle_aes_gcm_encrypt_detached(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let nonce = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let aad = match reader.read_bytes() {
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

    let Ok(nonce_arr) = <[u8; 12]>::try_from(nonce) else {
        return RpcOutcome::expected_error("InvalidNonceLength");
    };

    let mut buf = plaintext.to_vec();
    let tag_res = match alg_bits {
        128 => match Aes128Gcm::from_key_slice(key) {
            Ok(c) => c.encrypt_in_place_detached(&nonce_arr, aad, &mut buf),
            Err(e) => return crypto_err_outcome(e),
        },
        256 => match Aes256Gcm::from_key_slice(key) {
            Ok(c) => c.encrypt_in_place_detached(&nonce_arr, aad, &mut buf),
            Err(e) => return crypto_err_outcome(e),
        },
        _ => return RpcOutcome::expected_error("InvalidKeyLength"),
    };

    match tag_res {
        Ok(tag) => RpcOutcome::ok_with(|w| {
            w.write_bytes(&buf);
            w.write_bytes(&tag);
        }),
        Err(e) => crypto_err_outcome(e),
    }
}

fn handle_aes_gcm_decrypt_detached(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let nonce = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let aad = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ciphertext = match reader.read_bytes() {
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

    let Ok(nonce_arr) = <[u8; 12]>::try_from(nonce) else {
        return RpcOutcome::expected_error("InvalidNonceLength");
    };
    let Ok(tag_arr) = <[u8; 16]>::try_from(tag) else {
        return RpcOutcome::expected_error("InvalidTagLength");
    };

    let mut buf = ciphertext.to_vec();
    let res = match alg_bits {
        128 => match Aes128Gcm::from_key_slice(key) {
            Ok(c) => c.decrypt_in_place_detached(&nonce_arr, aad, &mut buf, &tag_arr),
            Err(e) => return crypto_err_outcome(e),
        },
        256 => match Aes256Gcm::from_key_slice(key) {
            Ok(c) => c.decrypt_in_place_detached(&nonce_arr, aad, &mut buf, &tag_arr),
            Err(e) => return crypto_err_outcome(e),
        },
        _ => return RpcOutcome::expected_error("InvalidKeyLength"),
    };

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bytes(&buf)),
        Err(e) => crypto_err_outcome(e),
    }
}

fn handle_chacha_encrypt_detached(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let nonce = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let aad = match reader.read_bytes() {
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

    let cipher = match ChaCha20Poly1305::from_key_slice(key) {
        Ok(c) => c,
        Err(e) => return crypto_err_outcome(e),
    };
    let Ok(nonce_arr) = <[u8; 12]>::try_from(nonce) else {
        return RpcOutcome::expected_error("InvalidNonceLength");
    };

    let mut buf = plaintext.to_vec();
    match cipher.encrypt_in_place_detached(&nonce_arr, aad, &mut buf) {
        Ok(tag) => RpcOutcome::ok_with(|w| {
            w.write_bytes(&buf);
            w.write_bytes(&tag);
        }),
        Err(e) => crypto_err_outcome(e),
    }
}

fn handle_chacha_decrypt_detached(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let nonce = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let aad = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ciphertext = match reader.read_bytes() {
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

    let cipher = match ChaCha20Poly1305::from_key_slice(key) {
        Ok(c) => c,
        Err(e) => return crypto_err_outcome(e),
    };
    let Ok(nonce_arr) = <[u8; 12]>::try_from(nonce) else {
        return RpcOutcome::expected_error("InvalidNonceLength");
    };
    let Ok(tag_arr) = <[u8; 16]>::try_from(tag) else {
        return RpcOutcome::expected_error("InvalidTagLength");
    };

    let mut buf = ciphertext.to_vec();
    match cipher.decrypt_in_place_detached(&nonce_arr, aad, &mut buf, &tag_arr) {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bytes(&buf)),
        Err(e) => crypto_err_outcome(e),
    }
}

fn handle_p256_verify_signature(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let public_sec1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let message = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let signature = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_der = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_prehashed = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let vk = match P256VerifyingKey::from_sec1_bytes(public_sec1) {
        Ok(v) => v,
        Err(e) => return crypto_err_outcome(e),
    };

    let res = match (is_prehashed, is_der) {
        (false, true) => vk.verify_der(message, signature),
        (true, true) => {
            let Ok(digest) = <[u8; 32]>::try_from(message) else {
                return RpcOutcome::expected_error("InvalidParameter");
            };
            vk.verify_prehashed_der(&digest, signature)
        }
        (false, false) => match P256Signature::from_slice(signature) {
            Ok(sig) => vk.verify(message, &sig),
            Err(e) => Err(e),
        },
        (true, false) => {
            let Ok(digest) = <[u8; 32]>::try_from(message) else {
                return RpcOutcome::expected_error("InvalidParameter");
            };
            match P256Signature::from_slice(signature) {
                Ok(sig) => vk.verify_prehashed(&digest, &sig),
                Err(e) => Err(e),
            }
        }
    };

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => crypto_err_outcome(e),
    }
}

fn handle_p256_sign_and_verify(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let secret_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let public_sec1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let message = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_der = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_prehashed = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sk = match P256SigningKey::from_slice(secret_bytes) {
        Ok(v) => v,
        Err(e) => return crypto_err_outcome(e),
    };
    let vk = sk.verifying_key();
    if vk.to_uncompressed_bytes().as_slice() != public_sec1 {
        return RpcOutcome::expected_error("InvalidPublicKey");
    }

    let (sig1_obj, sig2_obj) = if is_prehashed {
        let Ok(digest) = <[u8; 32]>::try_from(message) else {
            return RpcOutcome::expected_error("InvalidParameter");
        };
        (sk.sign_prehashed(&digest), sk.sign_prehashed(&digest))
    } else {
        (sk.sign(message), sk.sign(message))
    };

    let (v1, v2) = if is_prehashed {
        let Ok(digest) = <[u8; 32]>::try_from(message) else {
            return RpcOutcome::expected_error("InvalidParameter");
        };
        (
            vk.verify_prehashed(&digest, &sig1_obj),
            vk.verify_prehashed(&digest, &sig2_obj),
        )
    } else {
        (vk.verify(message, &sig1_obj), vk.verify(message, &sig2_obj))
    };

    if let Err(e) = v1.and(v2) {
        return crypto_err_outcome(e);
    }

    let (b1, b2) = if is_der {
        (sig1_obj.to_der(), sig2_obj.to_der())
    } else {
        (sig1_obj.to_bytes().to_vec(), sig2_obj.to_bytes().to_vec())
    };
    let deterministic = b1 == b2 && sig1_obj.is_low_s();

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&b1);
        w.write_bytes(&b2);
        w.write_bool(deterministic);
        w.write_bool(true);
    })
}

fn handle_p256_ecdh(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let secret_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let self_public_sec1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let peer_public_sec1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sk = match P256SigningKey::from_slice(secret_bytes) {
        Ok(v) => v,
        Err(e) => return crypto_err_outcome(e),
    };
    if sk.verifying_key().to_uncompressed_bytes().as_slice() != self_public_sec1 {
        return RpcOutcome::expected_error("InvalidPublicKey");
    }
    let peer = match P256VerifyingKey::from_sec1_bytes(peer_public_sec1) {
        Ok(v) => v,
        Err(e) => return crypto_err_outcome(e),
    };

    let shared1 = match p256_ecdh(&sk, &peer) {
        Ok(s) => s,
        Err(e) => return crypto_err_outcome(e),
    };
    let shared2 = match sk.diffie_hellman(&peer) {
        Ok(s) => s,
        Err(e) => return crypto_err_outcome(e),
    };
    if *shared1 != *shared2 {
        return RpcOutcome::expected_error("EcdhMismatch");
    }

    RpcOutcome::ok_with(|w| w.write_bytes(&*shared1))
}

fn handle_import_private_key(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let format = match reader.read_u8() {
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

    let key_res = match format {
        0 => match core::str::from_utf8(data) {
            Ok(pem) => PrivateKey::from_pem(pem),
            Err(_) => return RpcOutcome::expected_error("InvalidPem"),
        },
        1 => PrivateKey::from_pkcs8_der(data),
        2 => match core::str::from_utf8(data) {
            Ok(pem) => PrivateKey::from_pkcs8_pem(pem),
            Err(_) => return RpcOutcome::expected_error("InvalidPem"),
        },
        3 => PrivateKey::from_sec1_der(data),
        4 => match core::str::from_utf8(data) {
            Ok(pem) => PrivateKey::from_sec1_pem(pem),
            Err(_) => return RpcOutcome::expected_error("InvalidPem"),
        },
        _ => return RpcOutcome::expected_error("InvalidParameter"),
    };

    match key_res {
        Ok(k) => {
            let pk = k.public_key();
            let (alg, raw_pub) = public_key_raw_bytes(&pk);
            RpcOutcome::ok_with(|w| {
                w.write_u8(alg);
                w.write_bytes(&raw_pub);
            })
        }
        Err(e) => crypto_err_outcome(e),
    }
}

fn handle_import_public_key(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let is_pem = match reader.read_bool() {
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

    let pk_res = if is_pem {
        match core::str::from_utf8(data) {
            Ok(pem) => PublicKey::from_spki_pem(pem),
            Err(_) => return RpcOutcome::expected_error("InvalidPem"),
        }
    } else {
        PublicKey::from_spki_der(data)
    };

    match pk_res {
        Ok(pk) => {
            let (alg, raw_pub) = public_key_raw_bytes(&pk);
            RpcOutcome::ok_with(|w| {
                w.write_u8(alg);
                w.write_bytes(&raw_pub);
            })
        }
        Err(e) => crypto_err_outcome(e),
    }
}

fn handle_pem_encode(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let label = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let der = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let pem = encode_pem(label, der);
    RpcOutcome::ok_with(|w| w.write_str(&pem))
}

fn handle_pem_decode(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pem = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match decode_pem(pem) {
        Ok((label, der)) => RpcOutcome::ok_with(|w| {
            w.write_str(&label);
            w.write_bytes(&der);
        }),
        Err(e) => crypto_err_outcome(e),
    }
}
