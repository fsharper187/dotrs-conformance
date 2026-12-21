use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::helpers::{
    NS, expect_ok, verify_dotrs_3env_ok, verify_dotrs_bool_true, verify_dotrs_error_kind,
    verify_four_env_exact_expected, write_dotrs_ext_args,
};
use super::part1::{AES128_K_SAMPLE, AES256_K_SAMPLE, NONCE_SAMPLE, UTF8_PT};

const RFC8439_KEY: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];
const RFC8439_NONCE: [u8; 12] = [
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
];
const RFC8439_AAD: [u8; 12] = [
    0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
];
const RFC8439_PT: &[u8] =
    b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const RFC8439_CT: [u8; 114] = [
    0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
    0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
    0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
    0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
    0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
    0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
    0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
    0x61, 0x16,
];
const RFC8439_TAG: [u8; 16] = [
    0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
];

fn verify_dotrs_aead_concat(resp: &FourEnvResponses, expected_plain: &[u8]) -> Result<(), String> {
    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut r = PayloadReader::new(&w.payload);
    let ok = r.read_bool()?;
    let sealed = r.read_bytes()?;
    let plain = r.read_bytes()?;
    r.ensure_exhausted()?;
    if !ok {
        return Err(String::from("dotrs AEAD 連結往復アサーションが false です"));
    }
    if sealed.len() != expected_plain.len().saturating_add(16) {
        return Err(format!(
            "ciphertext||tag 長不一致: actual={}, expected={}",
            sealed.len(),
            expected_plain.len().saturating_add(16)
        ));
    }
    if plain != expected_plain {
        return Err(String::from("復号平文が期待値と一致しません"));
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    // --- AesGcm DotrsOnly ---
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes128gcm_dotrs_concat_and_traits",
        CompareMode::DotrsOnly,
        "Aes128Gcm 連結 encrypt/decrypt・定数・Clone・Debug 秘匿",
        |w| {
            write_dotrs_ext_args(
                w,
                "roundtrip_concat",
                &AES128_K_SAMPLE,
                &NONCE_SAMPLE,
                UTF8_PT,
            )
        },
        |r| {
            let pt = "AES-GCM / ChaCha20 適合テスト🔐日本語データの境界検証12345".as_bytes();
            verify_dotrs_aead_concat(r, pt)
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes256gcm_dotrs_concat_and_traits",
        CompareMode::DotrsOnly,
        "Aes256Gcm 連結 encrypt/decrypt・定数・Clone・Debug 秘匿",
        |w| {
            write_dotrs_ext_args(
                w,
                "roundtrip_concat",
                &AES256_K_SAMPLE,
                &NONCE_SAMPLE,
                UTF8_PT,
            )
        },
        |r| {
            let pt = "AES-GCM / ChaCha20 適合テスト🔐日本語データの境界検証12345".as_bytes();
            verify_dotrs_aead_concat(r, pt)
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes128gcm_tamper_buffer_zeroized",
        CompareMode::DotrsOnly,
        "Aes128Gcm 改ざん時 AuthenticationFailed ＋ 出力バッファ全ゼロ化確認",
        |w| {
            write_dotrs_ext_args(
                w,
                "tamper_zeroize",
                &AES128_K_SAMPLE,
                &NONCE_SAMPLE,
                b"sensitive-secret-data",
            )
        },
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes256gcm_tamper_buffer_zeroized",
        CompareMode::DotrsOnly,
        "Aes256Gcm 改ざん時 AuthenticationFailed ＋ 出力バッファ全ゼロ化確認",
        |w| {
            write_dotrs_ext_args(
                w,
                "tamper_zeroize",
                &AES256_K_SAMPLE,
                &NONCE_SAMPLE,
                b"sensitive-secret-256",
            )
        },
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes128gcm_decrypt_short_tag_15b",
        CompareMode::DotrsOnly,
        "Aes128Gcm 15B 未満タグ入力時 InvalidTagLength",
        |w| {
            write_dotrs_ext_args(
                w,
                "decrypt_short_tag",
                &AES128_K_SAMPLE,
                &NONCE_SAMPLE,
                &[0u8; 15],
            )
        },
        |r| verify_dotrs_error_kind(r, "InvalidTagLength"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes256gcm_decrypt_short_tag_0b",
        CompareMode::DotrsOnly,
        "Aes256Gcm 空入力時 InvalidTagLength",
        |w| write_dotrs_ext_args(w, "decrypt_short_tag", &AES256_K_SAMPLE, &NONCE_SAMPLE, &[]),
        |r| verify_dotrs_error_kind(r, "InvalidTagLength"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes128gcm_random_gen",
        CompareMode::DotrsOnly,
        "Aes128Gcm create_random / generate_key / generate_nonce",
        |w| write_dotrs_ext_args(w, "random_gen", &[16], &[], &[]),
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes256gcm_random_gen",
        CompareMode::DotrsOnly,
        "Aes256Gcm create_random / generate_key / generate_nonce",
        |w| write_dotrs_ext_args(w, "random_gen", &[32], &[], &[]),
        verify_dotrs_bool_true,
    );

    // --- ChaCha20Poly1305 ---
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.EncryptDetached",
        "chacha20poly1305_rfc8439_2_8_2_encrypt",
        CompareMode::Exact,
        "RFC 8439 §2.8.2 公式ベクタ暗号化 (114B PT, 12B AAD)",
        |w| {
            w.write_bytes(&RFC8439_KEY);
            w.write_bytes(&RFC8439_NONCE);
            w.write_bytes(&RFC8439_AAD);
            w.write_bytes(RFC8439_PT);
        },
        |resp| {
            let mut w = PayloadWriter::new();
            w.write_bytes(&RFC8439_CT);
            w.write_bytes(&RFC8439_TAG);
            verify_four_env_exact_expected(resp, w.as_bytes())
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.DecryptDetached",
        "chacha20poly1305_rfc8439_2_8_2_decrypt",
        CompareMode::Exact,
        "RFC 8439 §2.8.2 公式ベクタ復号一致",
        |w| {
            w.write_bytes(&RFC8439_KEY);
            w.write_bytes(&RFC8439_NONCE);
            w.write_bytes(&RFC8439_AAD);
            w.write_bytes(&RFC8439_CT);
            w.write_bytes(&RFC8439_TAG);
        },
        |resp| {
            let mut w = PayloadWriter::new();
            w.write_bytes(RFC8439_PT);
            verify_four_env_exact_expected(resp, w.as_bytes())
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.EncryptDetached",
        "chacha20poly1305_empty_pt_empty_aad",
        CompareMode::Exact,
        "ChaCha20-Poly1305 空平文・空 AAD",
        |w| {
            w.write_bytes(&AES256_K_SAMPLE);
            w.write_bytes(&NONCE_SAMPLE);
            w.write_bytes(&[]);
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.EncryptDetached",
        "chacha20poly1305_aad_only_empty_pt",
        CompareMode::Exact,
        "ChaCha20-Poly1305 AAD のみ・空平文",
        |w| {
            w.write_bytes(&AES256_K_SAMPLE);
            w.write_bytes(&NONCE_SAMPLE);
            w.write_bytes(b"aad-only-header");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.EncryptDetached",
        "chacha20poly1305_utf8_payload",
        CompareMode::Exact,
        "ChaCha20-Poly1305 マルチバイト UTF-8 平文",
        |w| {
            w.write_bytes(&AES256_K_SAMPLE);
            w.write_bytes(&NONCE_SAMPLE);
            w.write_bytes(b"utf8-aad");
            w.write_bytes(UTF8_PT);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.DecryptDetached",
        "chacha20poly1305_tampered_tag",
        CompareMode::Error,
        "ChaCha20-Poly1305 タグ 1bit 改ざん拒否",
        |w| {
            let mut bad_tag = RFC8439_TAG;
            if let Some(first) = bad_tag.get_mut(0) {
                *first ^= 0x01;
            }
            w.write_bytes(&RFC8439_KEY);
            w.write_bytes(&RFC8439_NONCE);
            w.write_bytes(&RFC8439_AAD);
            w.write_bytes(&RFC8439_CT);
            w.write_bytes(&bad_tag);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.DecryptDetached",
        "chacha20poly1305_tampered_ct",
        CompareMode::Error,
        "ChaCha20-Poly1305 暗号文 1bit 改ざん拒否",
        |w| {
            let mut bad_ct: Vec<u8> = RFC8439_CT.to_vec();
            if let Some(mid) = bad_ct.get_mut(50) {
                *mid ^= 0x04;
            }
            w.write_bytes(&RFC8439_KEY);
            w.write_bytes(&RFC8439_NONCE);
            w.write_bytes(&RFC8439_AAD);
            w.write_bytes(&bad_ct);
            w.write_bytes(&RFC8439_TAG);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.DecryptDetached",
        "chacha20poly1305_tampered_aad",
        CompareMode::Error,
        "ChaCha20-Poly1305 AAD 不一致拒否",
        |w| {
            let mut bad_aad = RFC8439_AAD;
            if let Some(last) = bad_aad.get_mut(11) {
                *last ^= 0x01;
            }
            w.write_bytes(&RFC8439_KEY);
            w.write_bytes(&RFC8439_NONCE);
            w.write_bytes(&bad_aad);
            w.write_bytes(&RFC8439_CT);
            w.write_bytes(&RFC8439_TAG);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.EncryptDetached",
        "chacha20poly1305_invalid_key_len_16",
        CompareMode::Error,
        "ChaCha20-Poly1305 不正鍵長 (16B)",
        |w| {
            w.write_bytes(&[0u8; 16]);
            w.write_bytes(&RFC8439_NONCE);
            w.write_bytes(&[]);
            w.write_bytes(b"hi");
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.EncryptDetached",
        "chacha20poly1305_invalid_nonce_len_11",
        CompareMode::Error,
        "ChaCha20-Poly1305 不正ナンス長 (11B)",
        |w| {
            w.write_bytes(&RFC8439_KEY);
            w.write_bytes(&[0u8; 11]);
            w.write_bytes(&[]);
            w.write_bytes(b"hi");
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.DotrsExt",
        "chacha20poly1305_dotrs_concat_and_traits",
        CompareMode::DotrsOnly,
        "ChaCha20Poly1305 連結 encrypt/decrypt・定数・Clone・Debug 秘匿",
        |w| write_dotrs_ext_args(w, "roundtrip_concat", &RFC8439_KEY, &RFC8439_NONCE, UTF8_PT),
        |r| {
            let pt = "AES-GCM / ChaCha20 適合テスト🔐日本語データの境界検証12345".as_bytes();
            verify_dotrs_aead_concat(r, pt)
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.DotrsExt",
        "chacha20poly1305_tamper_buffer_zeroized",
        CompareMode::DotrsOnly,
        "ChaCha20Poly1305 改ざん時 AuthenticationFailed ＋ 出力バッファ全ゼロ化確認",
        |w| {
            write_dotrs_ext_args(
                w,
                "tamper_zeroize",
                &RFC8439_KEY,
                &RFC8439_NONCE,
                RFC8439_PT,
            )
        },
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.DotrsExt",
        "chacha20poly1305_decrypt_short_tag_15b",
        CompareMode::DotrsOnly,
        "ChaCha20Poly1305 15B 未満タグ入力時 InvalidTagLength",
        |w| {
            write_dotrs_ext_args(
                w,
                "decrypt_short_tag",
                &RFC8439_KEY,
                &RFC8439_NONCE,
                &[0u8; 15],
            )
        },
        |r| verify_dotrs_error_kind(r, "InvalidTagLength"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.DotrsExt",
        "chacha20poly1305_random_gen",
        CompareMode::DotrsOnly,
        "ChaCha20Poly1305 create_random / generate_key / generate_nonce",
        |w| write_dotrs_ext_args(w, "random_gen", &[], &[], &[]),
        verify_dotrs_bool_true,
    );
}
