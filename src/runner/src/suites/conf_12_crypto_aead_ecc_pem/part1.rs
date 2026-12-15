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

const NIST_AES128_TC1_TAG: [u8; 16] = [
    0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61, 0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7, 0x45, 0x5a,
];
const NIST_AES128_TC2_CT: [u8; 16] = [
    0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78,
];
const NIST_AES128_TC2_TAG: [u8; 16] = [
    0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf,
];

const NIST_AES256_TC13_TAG: [u8; 16] = [
    0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b,
];
const NIST_AES256_TC14_CT: [u8; 16] = [
    0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
];
const NIST_AES256_TC14_TAG: [u8; 16] = [
    0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19,
];

fn verify_aes192_unsupported_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let _ = expect_ok("csharp", orig)?;
    verify_dotrs_error_kind(resp, "InvalidKeyLength")
}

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
    let aes128_k_sample: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];
    let aes256_k_sample: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let nonce_sample: [u8; 12] = [
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
    ];
    let utf8_pt = "AES-GCM / ChaCha20 適合テスト🔐日本語データの境界検証12345".as_bytes();

    // --- Aes128Gcm ---
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes128gcm_nist_tc1_empty_pt_empty_aad",
        CompareMode::Exact,
        "NIST SP 800-38D TC1 (128bit, 全ゼロ鍵/ナンス, 空PT, 空AAD)",
        |w| {
            w.write_u32(128);
            w.write_bytes(&[0u8; 16]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&[]);
        },
        |resp| {
            let mut w = PayloadWriter::new();
            w.write_bytes(&[]);
            w.write_bytes(&NIST_AES128_TC1_TAG);
            verify_four_env_exact_expected(resp, w.as_bytes())
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.DecryptDetached",
        "aes128gcm_nist_tc1_decrypt_ok",
        CompareMode::Exact,
        "NIST SP 800-38D TC1 復号",
        |w| {
            w.write_u32(128);
            w.write_bytes(&[0u8; 16]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&[]);
            w.write_bytes(&NIST_AES128_TC1_TAG);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes128gcm_nist_tc2_16b_zero",
        CompareMode::Exact,
        "NIST SP 800-38D TC2 (128bit, 16B ゼロPT, 空AAD)",
        |w| {
            w.write_u32(128);
            w.write_bytes(&[0u8; 16]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&[0u8; 16]);
        },
        |resp| {
            let mut w = PayloadWriter::new();
            w.write_bytes(&NIST_AES128_TC2_CT);
            w.write_bytes(&NIST_AES128_TC2_TAG);
            verify_four_env_exact_expected(resp, w.as_bytes())
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DecryptDetached",
        "aes128gcm_nist_tc2_decrypt_ok",
        CompareMode::Exact,
        "NIST SP 800-38D TC2 復号一致",
        |w| {
            w.write_u32(128);
            w.write_bytes(&[0u8; 16]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&NIST_AES128_TC2_CT);
            w.write_bytes(&NIST_AES128_TC2_TAG);
        },
        |resp| {
            let mut w = PayloadWriter::new();
            w.write_bytes(&[0u8; 16]);
            verify_four_env_exact_expected(resp, w.as_bytes())
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes128gcm_aad_only_empty_pt",
        CompareMode::Exact,
        "128bit AAD のみ・空平文",
        |w| {
            w.write_u32(128);
            w.write_bytes(&aes128_k_sample);
            w.write_bytes(&nonce_sample);
            w.write_bytes(b"header-only-aad-2026");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes128gcm_utf8_multiblock",
        CompareMode::Exact,
        "128bit マルチバイト UTF-8 平文・AAD 付き暗号化一致",
        |w| {
            w.write_u32(128);
            w.write_bytes(&aes128_k_sample);
            w.write_bytes(&nonce_sample);
            w.write_bytes(b"aad-v1");
            w.write_bytes(utf8_pt);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.DecryptDetached",
        "aes128gcm_nist_tc2_tampered_tag",
        CompareMode::Error,
        "128bit タグ 1bit 改ざん拒否",
        |w| {
            let mut bad_tag = NIST_AES128_TC2_TAG;
            if let Some(first) = bad_tag.get_mut(0) {
                *first ^= 0x01;
            }
            w.write_u32(128);
            w.write_bytes(&[0u8; 16]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&NIST_AES128_TC2_CT);
            w.write_bytes(&bad_tag);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.DecryptDetached",
        "aes128gcm_nist_tc2_tampered_ct",
        CompareMode::Error,
        "128bit 暗号文 1bit 改ざん拒否",
        |w| {
            let mut bad_ct = NIST_AES128_TC2_CT;
            if let Some(last) = bad_ct.get_mut(15) {
                *last ^= 0x80;
            }
            w.write_u32(128);
            w.write_bytes(&[0u8; 16]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&bad_ct);
            w.write_bytes(&NIST_AES128_TC2_TAG);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.DecryptDetached",
        "aes128gcm_nist_tc2_tampered_aad",
        CompareMode::Error,
        "128bit AAD 不一致拒否",
        |w| {
            w.write_u32(128);
            w.write_bytes(&[0u8; 16]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(b"x");
            w.write_bytes(&NIST_AES128_TC2_CT);
            w.write_bytes(&NIST_AES128_TC2_TAG);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes128gcm_invalid_key_len_15",
        CompareMode::Error,
        "128bit 不正鍵長 (15B)",
        |w| {
            w.write_u32(128);
            w.write_bytes(&[0u8; 15]);
            w.write_bytes(&nonce_sample);
            w.write_bytes(&[]);
            w.write_bytes(b"hi");
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes128gcm_invalid_nonce_len_11",
        CompareMode::Error,
        "128bit 不正ナンス長 (11B)",
        |w| {
            w.write_u32(128);
            w.write_bytes(&aes128_k_sample);
            w.write_bytes(&[0u8; 11]);
            w.write_bytes(&[]);
            w.write_bytes(b"hi");
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes192gcm_24byte_key_changed",
        CompareMode::Changed,
        "24 バイト鍵 (AES-192-GCM): .NET 11 受理 vs dotrs 非対応拒否",
        |w| {
            w.write_u32(192);
            w.write_bytes(&[0x55u8; 24]);
            w.write_bytes(&nonce_sample);
            w.write_bytes(b"aad");
            w.write_bytes(b"payload");
        },
        verify_aes192_unsupported_changed,
    );

    // --- Aes256Gcm ---
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes256gcm_nist_tc13_empty_pt_empty_aad",
        CompareMode::Exact,
        "NIST SP 800-38D TC13 (256bit, 全ゼロ鍵/ナンス, 空PT, 空AAD)",
        |w| {
            w.write_u32(256);
            w.write_bytes(&[0u8; 32]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&[]);
        },
        |resp| {
            let mut w = PayloadWriter::new();
            w.write_bytes(&[]);
            w.write_bytes(&NIST_AES256_TC13_TAG);
            verify_four_env_exact_expected(resp, w.as_bytes())
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes256gcm_nist_tc14_16b_zero",
        CompareMode::Exact,
        "NIST SP 800-38D TC14 (256bit, 16B ゼロPT, 空AAD)",
        |w| {
            w.write_u32(256);
            w.write_bytes(&[0u8; 32]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&[0u8; 16]);
        },
        |resp| {
            let mut w = PayloadWriter::new();
            w.write_bytes(&NIST_AES256_TC14_CT);
            w.write_bytes(&NIST_AES256_TC14_TAG);
            verify_four_env_exact_expected(resp, w.as_bytes())
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DecryptDetached",
        "aes256gcm_nist_tc14_decrypt_ok",
        CompareMode::Exact,
        "NIST SP 800-38D TC14 復号一致",
        |w| {
            w.write_u32(256);
            w.write_bytes(&[0u8; 32]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&NIST_AES256_TC14_CT);
            w.write_bytes(&NIST_AES256_TC14_TAG);
        },
        |resp| {
            let mut w = PayloadWriter::new();
            w.write_bytes(&[0u8; 16]);
            verify_four_env_exact_expected(resp, w.as_bytes())
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes256gcm_utf8_multiblock",
        CompareMode::Exact,
        "256bit マルチバイト UTF-8 平文・AAD 付き暗号化一致",
        |w| {
            w.write_u32(256);
            w.write_bytes(&aes256_k_sample);
            w.write_bytes(&nonce_sample);
            w.write_bytes(b"aad-256-test");
            w.write_bytes(utf8_pt);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.DecryptDetached",
        "aes256gcm_tampered_tag",
        CompareMode::Error,
        "256bit タグ 1bit 改ざん拒否",
        |w| {
            let mut bad_tag = NIST_AES256_TC14_TAG;
            if let Some(last) = bad_tag.get_mut(15) {
                *last ^= 0x01;
            }
            w.write_u32(256);
            w.write_bytes(&[0u8; 32]);
            w.write_bytes(&[0u8; 12]);
            w.write_bytes(&[]);
            w.write_bytes(&NIST_AES256_TC14_CT);
            w.write_bytes(&bad_tag);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes256gcm_invalid_key_len_33",
        CompareMode::Error,
        "256bit 不正鍵長 (33B)",
        |w| {
            w.write_u32(256);
            w.write_bytes(&[0u8; 33]);
            w.write_bytes(&nonce_sample);
            w.write_bytes(&[]);
            w.write_bytes(b"hi");
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.AesGcm.EncryptDetached",
        "aes256gcm_invalid_nonce_len_13",
        CompareMode::Error,
        "256bit 不正ナンス長 (13B)",
        |w| {
            w.write_u32(256);
            w.write_bytes(&aes256_k_sample);
            w.write_bytes(&[0u8; 13]);
            w.write_bytes(&[]);
            w.write_bytes(b"hi");
        },
    );

    // --- AesGcm DotrsOnly ---
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes128gcm_dotrs_concat_and_traits",
        CompareMode::DotrsOnly,
        "Aes128Gcm 連結 encrypt/decrypt・定数・Clone・Debug 秘匿",
        |w| write_dotrs_ext_args(w, "roundtrip_concat", &aes128_k_sample, &nonce_sample, utf8_pt),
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
        |w| write_dotrs_ext_args(w, "roundtrip_concat", &aes256_k_sample, &nonce_sample, utf8_pt),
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
        |w| write_dotrs_ext_args(w, "tamper_zeroize", &aes128_k_sample, &nonce_sample, b"sensitive-secret-data"),
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes256gcm_tamper_buffer_zeroized",
        CompareMode::DotrsOnly,
        "Aes256Gcm 改ざん時 AuthenticationFailed ＋ 出力バッファ全ゼロ化確認",
        |w| write_dotrs_ext_args(w, "tamper_zeroize", &aes256_k_sample, &nonce_sample, b"sensitive-secret-256"),
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes128gcm_decrypt_short_tag_15b",
        CompareMode::DotrsOnly,
        "Aes128Gcm 15B 未満タグ入力時 InvalidTagLength",
        |w| write_dotrs_ext_args(w, "decrypt_short_tag", &aes128_k_sample, &nonce_sample, &[0u8; 15]),
        |r| verify_dotrs_error_kind(r, "InvalidTagLength"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.AesGcm.DotrsExt",
        "aes256gcm_decrypt_short_tag_0b",
        CompareMode::DotrsOnly,
        "Aes256Gcm 空入力時 InvalidTagLength",
        |w| write_dotrs_ext_args(w, "decrypt_short_tag", &aes256_k_sample, &nonce_sample, &[]),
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
            w.write_bytes(&aes256_k_sample);
            w.write_bytes(&nonce_sample);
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
            w.write_bytes(&aes256_k_sample);
            w.write_bytes(&nonce_sample);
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
            w.write_bytes(&aes256_k_sample);
            w.write_bytes(&nonce_sample);
            w.write_bytes(b"utf8-aad");
            w.write_bytes(utf8_pt);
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
        |w| write_dotrs_ext_args(w, "roundtrip_concat", &RFC8439_KEY, &RFC8439_NONCE, utf8_pt),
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
        |w| write_dotrs_ext_args(w, "tamper_zeroize", &RFC8439_KEY, &RFC8439_NONCE, RFC8439_PT),
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.ChaCha20Poly1305.DotrsExt",
        "chacha20poly1305_decrypt_short_tag_15b",
        CompareMode::DotrsOnly,
        "ChaCha20Poly1305 15B 未満タグ入力時 InvalidTagLength",
        |w| write_dotrs_ext_args(w, "decrypt_short_tag", &RFC8439_KEY, &RFC8439_NONCE, &[0u8; 15]),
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
