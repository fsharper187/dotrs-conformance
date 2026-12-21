use alloc::string::String;
use dotrs_conformance_shared::PayloadWriter;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::helpers::{NS, expect_ok, verify_dotrs_error_kind, verify_four_env_exact_expected};

pub(super) const AES128_K_SAMPLE: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
];
pub(super) const AES256_K_SAMPLE: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
pub(super) const NONCE_SAMPLE: [u8; 12] = [
    0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
];
pub(super) const UTF8_PT: &[u8] =
    "AES-GCM / ChaCha20 適合テスト🔐日本語データの境界検証12345".as_bytes();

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

pub(super) fn register(reg: &mut SuiteRegistry) {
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
            w.write_bytes(&AES128_K_SAMPLE);
            w.write_bytes(&NONCE_SAMPLE);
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
            w.write_bytes(&AES128_K_SAMPLE);
            w.write_bytes(&NONCE_SAMPLE);
            w.write_bytes(b"aad-v1");
            w.write_bytes(UTF8_PT);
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
            w.write_bytes(&NONCE_SAMPLE);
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
            w.write_bytes(&AES128_K_SAMPLE);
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
            w.write_bytes(&NONCE_SAMPLE);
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
            w.write_bytes(&AES256_K_SAMPLE);
            w.write_bytes(&NONCE_SAMPLE);
            w.write_bytes(b"aad-256-test");
            w.write_bytes(UTF8_PT);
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
            w.write_bytes(&NONCE_SAMPLE);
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
            w.write_bytes(&AES256_K_SAMPLE);
            w.write_bytes(&[0u8; 13]);
            w.write_bytes(&[]);
            w.write_bytes(b"hi");
        },
    );
}
