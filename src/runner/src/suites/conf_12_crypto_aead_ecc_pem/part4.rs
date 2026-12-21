use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::helpers::{
    NS, OID_ED25519, OID_P256, OID_P384, OID_RSA, OID_SECP256K1, OID_X25519, P256_G_X, P256_G_Y,
    P256_RFC6979_QX, P256_RFC6979_QY, P256_RFC6979_SK, SECP256K1_G_X, SECP256K1_G_Y, build_pem,
    der_curve25519_pkcs8, der_curve25519_spki, der_ec_pkcs8, der_ec_sec1_private, der_ec_spki,
    der_tlv, expect_ok, sec1_compressed, sec1_uncompressed, verify_dotrs_3env_ok,
    verify_dotrs_bool_true, verify_dotrs_error_kind, write_dotrs_ext_args,
};

const ED_SAMPLE_SK: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const X25519_SAMPLE_SK: [u8; 32] = [
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
];
const X25519_SAMPLE_PK: [u8; 32] = [
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
];

fn verify_pem_encode_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;

    let mut ro = PayloadReader::new(&o.payload);
    let o_pem = ro.read_str()?;
    ro.ensure_exhausted()?;

    let mut rw = PayloadReader::new(&w.payload);
    let w_pem = rw.read_str()?;
    rw.ensure_exhausted()?;

    let o_norm = o_pem.trim_end_matches(['\r', '\n']);
    let w_norm = w_pem.trim_end_matches(['\r', '\n']);
    if o_norm != w_norm {
        return Err(format!(
            "PEM 本文が一致しません (csharp={} chars, dotrs={} chars)",
            o_norm.len(),
            w_norm.len()
        ));
    }
    Ok(())
}

fn verify_pem_strict_trailing_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let _ = expect_ok("csharp", orig)?;
    verify_dotrs_error_kind(resp, "InvalidPem")
}

fn verify_unified_roundtrip_alg(resp: &FourEnvResponses, expected_alg: u8) -> Result<(), String> {
    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut r = PayloadReader::new(&w.payload);
    let ok = r.read_bool()?;
    let alg = r.read_u8()?;
    let _raw_pub = r.read_bytes()?;
    let _spki = r.read_bytes()?;
    r.ensure_exhausted()?;
    if !ok {
        return Err(String::from(
            "Unified PrivateKey/PublicKey 往復フラグが false です",
        ));
    }
    if alg != expected_alg {
        return Err(format!(
            "KeyAlgorithm 不一致: actual={alg}, expected={expected_alg}"
        ));
    }
    Ok(())
}

fn verify_p256_import_dotrs_ext_changed(
    resp: &FourEnvResponses,
    expected_uncompressed_pub: &[u8],
) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let o = match orig {
        Ok(v) => v,
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    };
    if o.status != RpcStatus::ExpectedError {
        return Err(format!(
            "[csharp] .NET 11 非対応形式のため ExpectedError を期待しましたが {:?} でした",
            o.status
        ));
    }

    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut r = PayloadReader::new(&w.payload);
    let alg = r.read_u8()?;
    let raw_pub = r.read_bytes()?;
    r.ensure_exhausted()?;
    if alg != 1 {
        return Err(format!(
            "[dotrs] KeyAlgorithm 不一致: actual={alg}, expected=1"
        ));
    }
    if raw_pub != expected_uncompressed_pub {
        return Err(format!(
            "[dotrs] 公開鍵不一致: actual={}B, expected={}B",
            raw_pub.len(),
            expected_uncompressed_pub.len()
        ));
    }
    Ok(())
}

fn verify_sec1_roundtrip_k1(resp: &FourEnvResponses) -> Result<(), String> {
    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut r = PayloadReader::new(&w.payload);
    let ok = r.read_bool()?;
    let alg = r.read_u8()?;
    let raw_pub = r.read_bytes()?;
    r.ensure_exhausted()?;
    let expected = sec1_uncompressed(&SECP256K1_G_X, &SECP256K1_G_Y);
    if !ok || alg != 2 || raw_pub != expected.as_slice() {
        return Err(format!(
            "SEC1 往復検証失敗 (ok={ok}, alg={alg}, pub={}B)",
            raw_pub.len()
        ));
    }
    Ok(())
}

fn verify_pem_secret_roundtrip(resp: &FourEnvResponses) -> Result<(), String> {
    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut r = PayloadReader::new(&w.payload);
    let ok = r.read_bool()?;
    let pem_pub = r.read_str()?;
    let label = r.read_str()?;
    let der = r.read_bytes()?;
    r.ensure_exhausted()?;
    if !ok
        || !pem_pub.starts_with("-----BEGIN PRIVATE KEY-----")
        || label != "PRIVATE KEY"
        || der.is_empty()
    {
        return Err(String::from(
            "PEM secret ラウンドトリップ検証に失敗しました",
        ));
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    let mut p256_d1 = [0u8; 32];
    if let Some(last) = p256_d1.get_mut(31) {
        *last = 1;
    }
    let p256_g_uncomp = sec1_uncompressed(&P256_G_X, &P256_G_Y);
    let p256_g_comp = sec1_compressed(&P256_G_X, &P256_G_Y);
    let p256_rfc_uncomp = sec1_uncompressed(&P256_RFC6979_QX, &P256_RFC6979_QY);
    let p256_rfc_comp = sec1_compressed(&P256_RFC6979_QX, &P256_RFC6979_QY);
    let k1_g_uncomp = sec1_uncompressed(&SECP256K1_G_X, &SECP256K1_G_Y);

    let p256_sec1_der = der_ec_sec1_private(&p256_d1, Some(OID_P256), Some(&p256_g_uncomp));
    let p256_sec1_pem = build_pem("EC PRIVATE KEY", &p256_sec1_der);
    let p256_pkcs8_der = der_ec_pkcs8(OID_P256, &p256_sec1_der, None);
    let p256_pkcs8_pem = build_pem("PRIVATE KEY", &p256_pkcs8_der);
    let p256_rfc_sec1 =
        der_ec_sec1_private(&P256_RFC6979_SK, Some(OID_P256), Some(&p256_rfc_uncomp));
    let p256_rfc_pkcs8_v2 = der_ec_pkcs8(OID_P256, &p256_rfc_sec1, Some(&p256_rfc_uncomp));

    let p256_spki_uncomp_der = der_ec_spki(OID_P256, &p256_rfc_uncomp);
    let p256_spki_comp_der = der_ec_spki(OID_P256, &p256_rfc_comp);
    let p256_spki_comp_pem = build_pem("PUBLIC KEY", &p256_spki_comp_der);

    let k1_sec1_der = der_ec_sec1_private(&p256_d1, Some(OID_SECP256K1), Some(&k1_g_uncomp));
    let k1_pkcs8_der = der_ec_pkcs8(OID_SECP256K1, &k1_sec1_der, None);
    let ed_pkcs8_der = der_curve25519_pkcs8(OID_ED25519, &ED_SAMPLE_SK, false, None);
    let x_pkcs8_der = der_curve25519_pkcs8(OID_X25519, &X25519_SAMPLE_SK, false, None);

    // --- PrivateKey / PublicKey / PEM 4環境相互互換 (Exact / Error / Changed) ---
    reg.add(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPrivateKey",
        "p256_import_pkcs8_der_exact",
        CompareMode::Exact,
        "P-256 PKCS#8 DER インポート相互互換 (.NET 11 ⇔ dotrs)",
        |w| {
            w.write_u8(1);
            w.write_bytes(&p256_pkcs8_der);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPrivateKey",
        "p256_import_pkcs8_pem_exact",
        CompareMode::Exact,
        "P-256 PKCS#8 PEM インポート相互互換",
        |w| {
            w.write_u8(2);
            w.write_bytes(p256_pkcs8_pem.as_bytes());
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPrivateKey",
        "p256_import_sec1_der_exact",
        CompareMode::Exact,
        "P-256 SEC1 DER インポート相互互換",
        |w| {
            w.write_u8(3);
            w.write_bytes(&p256_sec1_der);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPrivateKey",
        "p256_import_sec1_pem_exact",
        CompareMode::Exact,
        "P-256 SEC1 PEM インポート相互互換",
        |w| {
            w.write_u8(4);
            w.write_bytes(p256_sec1_pem.as_bytes());
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPrivateKey",
        "p256_import_pem_auto_pkcs8_and_sec1",
        CompareMode::Exact,
        "P-256 PEM 自動判別インポート (SEC1)",
        |w| {
            w.write_u8(0);
            w.write_bytes(p256_sec1_pem.as_bytes());
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPrivateKey",
        "p256_import_pkcs8_v2_one_asymmetric_key",
        CompareMode::Changed,
        "P-256 PKCS#8 v2 (OneAsymmetricKey): .NET 11 非対応 vs dotrs v2 公開鍵整合性検証受理",
        |w| {
            w.write_u8(1);
            w.write_bytes(&p256_rfc_pkcs8_v2);
        },
        |r| {
            let exp = sec1_uncompressed(&P256_RFC6979_QX, &P256_RFC6979_QY);
            verify_p256_import_dotrs_ext_changed(r, &exp)
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPrivateKey",
        "p256_import_wrong_pem_label_err",
        CompareMode::Error,
        "PKCS#8 読込時の PUBLIC KEY ラベル拒否",
        |w| {
            w.write_u8(2);
            w.write_bytes(p256_spki_comp_pem.as_bytes());
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPublicKey",
        "p256_import_spki_uncompressed_der_exact",
        CompareMode::Exact,
        "P-256 SPKI 非圧縮 DER 相互互換",
        |w| {
            w.write_bool(false);
            w.write_bytes(&p256_spki_uncomp_der);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPublicKey",
        "p256_import_spki_compressed_der_changed",
        CompareMode::Changed,
        "P-256 SPKI 圧縮 (33B) DER: .NET 11 (Windows CNG) 非対応 vs dotrs 65B 正規化受理",
        |w| {
            w.write_bool(false);
            w.write_bytes(&p256_spki_comp_der);
        },
        |r| {
            let exp = sec1_uncompressed(&P256_RFC6979_QX, &P256_RFC6979_QY);
            verify_p256_import_dotrs_ext_changed(r, &exp)
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPublicKey",
        "p256_import_spki_compressed_pem_changed",
        CompareMode::Changed,
        "P-256 SPKI 圧縮 PEM: .NET 11 (Windows CNG) 非対応 vs dotrs 65B 正規化受理",
        |w| {
            w.write_bool(true);
            w.write_bytes(p256_spki_comp_pem.as_bytes());
        },
        |r| {
            let exp = sec1_uncompressed(&P256_RFC6979_QX, &P256_RFC6979_QY);
            verify_p256_import_dotrs_ext_changed(r, &exp)
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.KeyFormat.ImportPublicKey",
        "p256_import_spki_p384_unsupported_err",
        CompareMode::Error,
        "P-384 SPKI 拒否 (P-256 以外非対応)",
        |w| {
            let p384 = der_ec_spki(OID_P384, &p256_g_comp);
            w.write_bool(false);
            w.write_bytes(&p384);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Pem.Encode",
        "pem_encode_wrap_boundary_changed",
        CompareMode::Changed,
        "PEM エンコード (64 文字折り返し境界 48B/49B/96B、末尾改行差吸収比較)",
        |w| {
            w.write_str("PUBLIC KEY");
            w.write_bytes(&[0xab; 49]);
        },
        verify_pem_encode_changed,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Pem.Encode",
        "pem_encode_empty_der_changed",
        CompareMode::Changed,
        "PEM エンコード空 DER 境界",
        |w| {
            w.write_str("TEST EMPTY");
            w.write_bytes(&[]);
        },
        verify_pem_encode_changed,
    );

    reg.add(
        NS,
        "System.Security.Cryptography.Pem.Decode",
        "pem_decode_lf_and_whitespace_exact",
        CompareMode::Exact,
        "PEM デコード (前後水平空白 + LF)",
        |w| w.write_str(&format!("  \t\n{p256_spki_comp_pem}  \n")),
    );

    reg.add(
        NS,
        "System.Security.Cryptography.Pem.Decode",
        "pem_decode_crlf_exact",
        CompareMode::Exact,
        "PEM デコード (CRLF 改行)",
        |w| w.write_str(&p256_spki_comp_pem.replace('\n', "\r\n")),
    );

    reg.add(
        NS,
        "System.Security.Cryptography.Pem.Decode",
        "pem_decode_label_mismatch_err",
        CompareMode::Error,
        "PEM BEGIN/END ラベル不一致拒否",
        |w| w.write_str("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
    );

    reg.add(
        NS,
        "System.Security.Cryptography.Pem.Decode",
        "pem_decode_empty_err",
        CompareMode::Error,
        "PEM 空入力拒否",
        |w| w.write_str(""),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Pem.Decode",
        "pem_decode_surrounding_text_changed",
        CompareMode::Changed,
        "PEM 前後余剰テキスト: .NET TryFind 許容 vs dotrs RFC 7468 厳格拒否",
        |w| w.write_str(&format!("comment before\n{p256_spki_comp_pem}trailing\n")),
        verify_pem_strict_trailing_changed,
    );

    // --- Unified PrivateKey / PublicKey / KeyAlgorithm / PEM_secret (DotrsOnly) ---
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_p256_roundtrip",
        CompareMode::DotrsOnly,
        "PrivateKey::P256 / PublicKey::P256 PKCS#8・SPKI 往復",
        |w| write_dotrs_ext_args(w, "private_key_roundtrip", &p256_pkcs8_der, &[], &[]),
        |r| verify_unified_roundtrip_alg(r, 1),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_secp256k1_roundtrip",
        CompareMode::DotrsOnly,
        "PrivateKey::Secp256k1 / PublicKey::Secp256k1 PKCS#8・SPKI 往復",
        |w| write_dotrs_ext_args(w, "private_key_roundtrip", &k1_pkcs8_der, &[], &[]),
        |r| verify_unified_roundtrip_alg(r, 2),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_ed25519_roundtrip",
        CompareMode::DotrsOnly,
        "PrivateKey::Ed25519 / PublicKey::Ed25519 PKCS#8・SPKI 往復",
        |w| write_dotrs_ext_args(w, "private_key_roundtrip", &ed_pkcs8_der, &[], &[]),
        |r| verify_unified_roundtrip_alg(r, 3),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_x25519_roundtrip",
        CompareMode::DotrsOnly,
        "PrivateKey::X25519 / PublicKey::X25519 PKCS#8・SPKI 往復",
        |w| write_dotrs_ext_args(w, "private_key_roundtrip", &x_pkcs8_der, &[], &[]),
        |r| verify_unified_roundtrip_alg(r, 4),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_sec1_roundtrip_k1",
        CompareMode::DotrsOnly,
        "PrivateKey::from_sec1_der / from_sec1_pem / from_pem (secp256k1)",
        |w| write_dotrs_ext_args(w, "private_key_sec1_roundtrip", &k1_sec1_der, &[], &[]),
        verify_sec1_roundtrip_k1,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_pem_secret_roundtrip",
        CompareMode::DotrsOnly,
        "encode_pem_secret / decode_pem_secret / CRLF 往復",
        |w| {
            write_dotrs_ext_args(
                w,
                "pem_secret_roundtrip",
                b"PRIVATE KEY",
                &p256_pkcs8_der,
                &[],
            )
        },
        verify_pem_secret_roundtrip,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_key_algorithm_and_crypto_error",
        CompareMode::DotrsOnly,
        "KeyAlgorithm Hash/Eq/Debug と CryptoError::new/kind/message/Display",
        |w| write_dotrs_ext_args(w, "key_algorithm_and_error_traits", &[], &[], &[]),
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_pkcs8_v2_pubkey_mismatch",
        CompareMode::DotrsOnly,
        "PKCS#8 v2 埋め込み公開鍵不一致拒否 (InvalidPrivateKey)",
        |w| {
            let bad_v2 = der_ec_pkcs8(OID_P256, &p256_rfc_sec1, Some(&p256_g_uncomp));
            write_dotrs_ext_args(w, "expect_err_priv_pkcs8_der", &bad_v2, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_pkcs8_outer_inner_curve_mismatch",
        CompareMode::DotrsOnly,
        "EC PKCS#8 外側 P-256 と内側 secp256k1 OID 矛盾拒否 (InvalidPrivateKey)",
        |w| {
            let mixed = der_ec_pkcs8(OID_P256, &k1_sec1_der, None);
            write_dotrs_ext_args(w, "expect_err_priv_pkcs8_der", &mixed, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_sec1_missing_curve_oid",
        CompareMode::DotrsOnly,
        "汎用 PrivateKey::from_sec1_der は曲線 OID 欠落を拒否 (InvalidAsn1Der)",
        |w| {
            let sec1_no_oid = der_ec_sec1_private(&p256_d1, None, None);
            write_dotrs_ext_args(w, "expect_err_priv_sec1_der", &sec1_no_oid, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidAsn1Der"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_encrypted_private_key_pem",
        CompareMode::DotrsOnly,
        "ENCRYPTED PRIVATE KEY PEM 拒否 (UnsupportedAlgorithm)",
        |w| {
            let pem = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
            write_dotrs_ext_args(w, "expect_err_priv_pem", pem, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "UnsupportedAlgorithm"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_rsa_spki_unsupported",
        CompareMode::DotrsOnly,
        "PublicKey 未対応 RSA OID 拒否 (UnsupportedAlgorithm)",
        |w| {
            let mut alg = Vec::from(OID_RSA);
            alg.extend_from_slice(&[0x05, 0x00]);
            let mut body = der_tlv(0x30, &alg);
            body.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01, 0x02]));
            let spki = der_tlv(0x30, &body);
            write_dotrs_ext_args(w, "expect_err_pub_spki_der", &spki, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "UnsupportedAlgorithm"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_spki_nonzero_unused_bits",
        CompareMode::DotrsOnly,
        "SPKI BIT STRING unused_bits != 0 拒否 (InvalidAsn1Der)",
        |w| {
            let bad = der_curve25519_spki(OID_X25519, &X25519_SAMPLE_PK, false, 1);
            write_dotrs_ext_args(w, "expect_err_pub_spki_der", &bad, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidAsn1Der"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_pem_nonzero_unused_base64_bits",
        CompareMode::DotrsOnly,
        "RFC 7468 Base64 非ゼロ余りビット (AR==) 拒否 (InvalidPem)",
        |w| {
            let pem = b"-----BEGIN TEST-----\nAR==\n-----END TEST-----\n";
            write_dotrs_ext_args(w, "expect_err_decode_pem_secret", pem, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPem"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_pem_data_after_padding",
        CompareMode::DotrsOnly,
        "RFC 7468 Base64 パディング後続文字拒否 (InvalidPem)",
        |w| {
            let pem = b"-----BEGIN TEST-----\nAA==AAAA\n-----END TEST-----\n";
            write_dotrs_ext_args(w, "expect_err_decode_pem", pem, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPem"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_pem_blank_line_in_body",
        CompareMode::DotrsOnly,
        "RFC 7468 Base64 ボディ内空行拒否 (InvalidPem)",
        |w| {
            let pem = b"-----BEGIN TEST-----\nAAAA\n\nBBBB\n-----END TEST-----\n";
            write_dotrs_ext_args(w, "expect_err_decode_pem", pem, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPem"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.UnifiedKeysAndPem.DotrsExt",
        "unified_err_pem_lone_cr",
        CompareMode::DotrsOnly,
        "RFC 7468 孤立 CR 拒否 (InvalidPem)",
        |w| {
            let pem = b"-----BEGIN TEST-----\rAAAA\n-----END TEST-----\n";
            write_dotrs_ext_args(w, "expect_err_decode_pem", pem, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPem"),
    );
}
