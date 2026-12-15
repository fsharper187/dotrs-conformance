use crate::engine::{CompareMode, SuiteRegistry};

use super::helpers::{
    NS, OID_ED25519, OID_X25519, der_curve25519_pkcs8, der_curve25519_spki,
    verify_dotrs_bool_and_32b, verify_dotrs_bool_true, verify_dotrs_error_kind,
    verify_dotrs_ok_bytes_match, write_dotrs_ext_args,
};

// RFC 8032 §7.1 Test Vectors 1-3
const ED_TV1_SK: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const ED_TV1_PK: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const ED_TV1_SIG: [u8; 64] = [
    0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
    0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
    0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
    0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
];

const ED_TV2_SK: [u8; 32] = [
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
];
const ED_TV2_PK: [u8; 32] = [
    0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
    0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
];
const ED_TV2_SIG: [u8; 64] = [
    0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8, 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
    0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f, 0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
    0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e, 0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
    0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee, 0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
];

const ED_TV3_SK: [u8; 32] = [
    0xc5, 0xaa, 0x8d, 0xf4, 0x3f, 0x9f, 0x83, 0x7b, 0xed, 0xb7, 0x44, 0x2f, 0x31, 0xdc, 0xb7, 0xb1,
    0x66, 0xd3, 0x85, 0x35, 0x07, 0x6f, 0x09, 0x4b, 0x85, 0xce, 0x3a, 0x2e, 0x0b, 0x44, 0x58, 0xf7,
];
const ED_TV3_PK: [u8; 32] = [
    0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3, 0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0, 0x58,
    0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac, 0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90, 0x80, 0x25,
];
const ED_TV3_SIG: [u8; 64] = [
    0x62, 0x91, 0xd6, 0x57, 0xde, 0xec, 0x24, 0x02, 0x48, 0x27, 0xe6, 0x9c, 0x3a, 0xbe, 0x01, 0xa3,
    0x0c, 0xe5, 0x48, 0xa2, 0x84, 0x74, 0x3a, 0x44, 0x5e, 0x36, 0x80, 0xd7, 0xdb, 0x5a, 0xc3, 0xac,
    0x18, 0xff, 0x9b, 0x53, 0x8d, 0x16, 0xf2, 0x90, 0xae, 0x67, 0xf7, 0x60, 0x98, 0x4d, 0xc6, 0x59,
    0x4a, 0x7c, 0x15, 0xe9, 0x71, 0x6e, 0xd2, 0x8d, 0xc0, 0x27, 0xbe, 0xce, 0xea, 0x1e, 0xc4, 0x0a,
];

// RFC 7748 §6.1 Test Vector
const X25519_ALICE_SK: [u8; 32] = [
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
];
const X25519_ALICE_PK: [u8; 32] = [
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
];
const X25519_BOB_SK: [u8; 32] = [
    0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
    0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
];
const X25519_BOB_PK: [u8; 32] = [
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
    0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
];
const X25519_SHARED: [u8; 32] = [
    0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
    0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
];

pub(super) fn register(reg: &mut SuiteRegistry) {
    let ed_pkcs8_der = der_curve25519_pkcs8(OID_ED25519, &ED_TV1_SK, false, None);

    // --- Ed25519 (DotrsOnly) ---
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_rfc8032_tv1_empty",
        CompareMode::DotrsOnly,
        "RFC 8032 §7.1 Test 1 (空メッセージ)",
        |w| write_dotrs_ext_args(w, "sign_and_verify", &ED_TV1_SK, &[], &[]),
        |resp| verify_dotrs_ok_bytes_match(resp, true, &ED_TV1_PK, Some(&ED_TV1_SIG)),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_rfc8032_tv2_1byte",
        CompareMode::DotrsOnly,
        "RFC 8032 §7.1 Test 2 (0x72)",
        |w| write_dotrs_ext_args(w, "sign_and_verify", &ED_TV2_SK, &[0x72], &[]),
        |resp| verify_dotrs_ok_bytes_match(resp, true, &ED_TV2_PK, Some(&ED_TV2_SIG)),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_rfc8032_tv3_2bytes",
        CompareMode::DotrsOnly,
        "RFC 8032 §7.1 Test 3 (0xaf82)",
        |w| write_dotrs_ext_args(w, "sign_and_verify", &ED_TV3_SK, &[0xaf, 0x82], &[]),
        |resp| verify_dotrs_ok_bytes_match(resp, true, &ED_TV3_PK, Some(&ED_TV3_SIG)),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_rfc8410_pkcs8_pem_roundtrip",
        CompareMode::DotrsOnly,
        "RFC 8410 §10.3 Ed25519 PKCS#8 PEM 読込・再エンコード・署名往復",
        |w| {
            let pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n";
            write_dotrs_ext_args(w, "pkcs8_pem_roundtrip", pem, &[], &[])
        },
        verify_dotrs_bool_and_32b,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_rfc8410_spki_pem_roundtrip",
        CompareMode::DotrsOnly,
        "RFC 8410 §10.1 Ed25519 SPKI PEM 読込・再エンコード往復",
        |w| {
            let pem = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n";
            write_dotrs_ext_args(w, "spki_pem_roundtrip", pem, &[], &[])
        },
        verify_dotrs_bool_and_32b,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_random_gen",
        CompareMode::DotrsOnly,
        "Ed25519 create_random 鍵ペア・署名検証・PKCS#8 往復",
        |w| write_dotrs_ext_args(w, "random_gen", &[], &[], &[]),
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_err_non_canonical_s_ge_l",
        CompareMode::DotrsOnly,
        "Ed25519 非カノニカル署名 S=L 拒否 (SignatureVerificationFailed)",
        |w| {
            let mut bad_sig = ED_TV1_SIG;
            let order_l_le: [u8; 32] = [
                0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x10,
            ];
            for (dst, src) in bad_sig.iter_mut().skip(32).zip(order_l_le.iter()) {
                *dst = *src;
            }
            write_dotrs_ext_args(w, "verify_only", &ED_TV1_PK, &[], &bad_sig)
        },
        |r| verify_dotrs_error_kind(r, "SignatureVerificationFailed"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_err_low_order_pubkey_zero",
        CompareMode::DotrsOnly,
        "Ed25519 低位数点公開鍵 [0;32] 拒否 (InvalidPublicKey)",
        |w| write_dotrs_ext_args(w, "expect_err_vk", &[0u8; 32], &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPublicKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_err_low_order_pubkey_identity",
        CompareMode::DotrsOnly,
        "Ed25519 単位元公開鍵 [1,0,..] 拒否 (InvalidPublicKey)",
        |w| {
            let mut id = [0u8; 32];
            if let Some(first) = id.get_mut(0) {
                *first = 1;
            }
            write_dotrs_ext_args(w, "expect_err_vk", &id, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPublicKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_err_short_seed_31b",
        CompareMode::DotrsOnly,
        "Ed25519 不正シード長 31B 拒否 (InvalidPrivateKey)",
        |w| write_dotrs_ext_args(w, "expect_err_sk", &[0u8; 31], &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_err_short_sig_63b",
        CompareMode::DotrsOnly,
        "Ed25519 不正署名長 63B 拒否 (InvalidSignature)",
        |w| write_dotrs_ext_args(w, "expect_err_sig", &[0u8; 63], &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidSignature"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ed25519.DotrsExt",
        "ed25519_err_spki_with_null_param",
        CompareMode::DotrsOnly,
        "Ed25519 SPKI 不要 NULL パラメータ拒否 (InvalidAsn1Der)",
        |w| {
            let bad = der_curve25519_spki(OID_ED25519, &ED_TV1_PK, true, 0);
            write_dotrs_ext_args(w, "expect_err_spki_der", &bad, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidAsn1Der"),
    );

    // --- X25519 (DotrsOnly) ---
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_rfc7748_alice_pubkey_and_formats",
        CompareMode::DotrsOnly,
        "RFC 7748 §6.1 Alice 公開鍵導出・PKCS#8/SPKI 往復・Debug 秘匿",
        |w| write_dotrs_ext_args(w, "derive_and_formats", &X25519_ALICE_SK, &[], &[]),
        |resp| verify_dotrs_ok_bytes_match(resp, true, &X25519_ALICE_PK, None),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_rfc7748_bob_pubkey_and_formats",
        CompareMode::DotrsOnly,
        "RFC 7748 §6.1 Bob 公開鍵導出・PKCS#8/SPKI 往復",
        |w| write_dotrs_ext_args(w, "derive_and_formats", &X25519_BOB_SK, &[], &[]),
        |resp| verify_dotrs_ok_bytes_match(resp, true, &X25519_BOB_PK, None),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_rfc7748_shared_ab",
        CompareMode::DotrsOnly,
        "RFC 7748 §6.1 共有秘密一致 (Alice x BobPK) ＋ MSB マスク検証",
        |w| write_dotrs_ext_args(w, "diffie_hellman", &X25519_ALICE_SK, &X25519_BOB_PK, &[]),
        |resp| verify_dotrs_ok_bytes_match(resp, true, &X25519_SHARED, None),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_rfc7748_shared_ba",
        CompareMode::DotrsOnly,
        "RFC 7748 §6.1 共有秘密対称性 (Bob x AlicePK)",
        |w| write_dotrs_ext_args(w, "diffie_hellman", &X25519_BOB_SK, &X25519_ALICE_PK, &[]),
        |resp| verify_dotrs_ok_bytes_match(resp, true, &X25519_SHARED, None),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_rfc8410_pem_roundtrip",
        CompareMode::DotrsOnly,
        "RFC 8410 §10.2 X25519 PKCS#8 / SPKI PEM 読込一致",
        |w| {
            let p8 = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq\n-----END PRIVATE KEY-----\n";
            let spki = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VuAyEAhSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n-----END PUBLIC KEY-----\n";
            write_dotrs_ext_args(w, "pkcs8_and_spki_pem", p8, spki, &[])
        },
        |resp| verify_dotrs_ok_bytes_match(resp, true, &X25519_ALICE_PK, None),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_random_gen",
        CompareMode::DotrsOnly,
        "X25519 create_random ペア ECDH 対称性＋PKCS#8 往復",
        |w| write_dotrs_ext_args(w, "random_gen", &[], &[], &[]),
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_err_low_order_zero",
        CompareMode::DotrsOnly,
        "X25519 低位数点 [0;32] (全ゼロ共有秘密) 拒否 (InvalidPublicKey)",
        |w| write_dotrs_ext_args(w, "diffie_hellman_raw", &X25519_ALICE_SK, &[0u8; 32], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPublicKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_err_low_order_one",
        CompareMode::DotrsOnly,
        "X25519 低位数点 u=1 拒否 (InvalidPublicKey)",
        |w| {
            let mut one = [0u8; 32];
            if let Some(first) = one.get_mut(0) {
                *first = 1;
            }
            write_dotrs_ext_args(w, "diffie_hellman_raw", &X25519_ALICE_SK, &one, &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPublicKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_err_bad_lengths_and_asn1_null",
        CompareMode::DotrsOnly,
        "X25519 不要 NULL パラメータ PKCS#8 拒否 (InvalidAsn1Der)",
        |w| {
            let bad = der_curve25519_pkcs8(OID_X25519, &X25519_ALICE_SK, true, None);
            write_dotrs_ext_args(w, "expect_err_pkcs8_der", &bad, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidAsn1Der"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.X25519.DotrsExt",
        "x25519_err_wrong_alg_ed25519",
        CompareMode::DotrsOnly,
        "X25519 Ed25519 PKCS#8 拒否 (InvalidPrivateKey)",
        |w| write_dotrs_ext_args(w, "expect_err_pkcs8_der", &ed_pkcs8_der, &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );
}
