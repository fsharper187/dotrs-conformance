use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::helpers::{
    NS, OID_P256, OID_P384, OID_RSA, OID_SECP256K1, P256_G_X, P256_G_Y, P256_ORDER_N,
    P256_RFC6979_QX, P256_RFC6979_QY, P256_RFC6979_R, P256_RFC6979_S_HIGH, P256_RFC6979_S_LOW,
    P256_RFC6979_SK, SECP256K1_G_X, SECP256K1_G_Y, SECP256K1_ORDER_N, concat_64, der_ec_pkcs8,
    der_ec_sec1_private, der_ec_spki, der_ecdsa_sig, expect_ok, sec1_compressed, sec1_uncompressed,
    sha256, verify_dotrs_3env_ok, verify_dotrs_bool_and_32b, verify_dotrs_bool_true,
    verify_dotrs_error_kind, verify_dotrs_ok_bytes_match, write_dotrs_ext_args,
};

fn p256_scalar_1() -> [u8; 32] {
    let mut d = [0u8; 32];
    if let Some(last) = d.get_mut(31) {
        *last = 1;
    }
    d
}

fn p256_scalar_2() -> [u8; 32] {
    let mut d = [0u8; 32];
    if let Some(last) = d.get_mut(31) {
        *last = 2;
    }
    d
}

fn verify_p256_sign_changed(
    resp: &FourEnvResponses,
    expected_dotrs_sig: &[u8],
) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    let mut r_orig = PayloadReader::new(&o.payload);
    let _o_s1 = r_orig.read_bytes()?;
    let _o_s2 = r_orig.read_bytes()?;
    let _o_det = r_orig.read_bool()?;
    let o_ver = r_orig.read_bool()?;
    r_orig.ensure_exhausted()?;
    if !o_ver {
        return Err(String::from("[csharp] 自己署名検証に失敗しました"));
    }

    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut rw = PayloadReader::new(&w.payload);
    let w_s1 = rw.read_bytes()?;
    let w_s2 = rw.read_bytes()?;
    let w_det = rw.read_bool()?;
    let w_ver = rw.read_bool()?;
    rw.ensure_exhausted()?;

    if !w_det || !w_ver {
        return Err(String::from(
            "[dotrs] RFC 6979 決定論的署名または自己検証が false です",
        ));
    }
    if w_s1 != expected_dotrs_sig || w_s2 != expected_dotrs_sig {
        return Err(format!(
            "[dotrs] RFC 6979 期待署名と不一致です (actual={}B, expected={}B)",
            w_s1.len(),
            expected_dotrs_sig.len()
        ));
    }
    Ok(())
}

fn verify_secp256k1_sign_res(resp: &FourEnvResponses) -> Result<(), String> {
    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut r = PayloadReader::new(&w.payload);
    let ok = r.read_bool()?;
    let raw64 = r.read_bytes()?;
    let der = r.read_bytes()?;
    r.ensure_exhausted()?;
    if !ok {
        return Err(String::from(
            "secp256k1 署名・BIP-62 検証フラグが false です",
        ));
    }
    if raw64.len() != 64 || der.len() < 8 || der.len() > 73 {
        return Err(format!(
            "secp256k1 署名長が不正です (raw={}B, der={}B)",
            raw64.len(),
            der.len()
        ));
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    let p256_rfc_pub = sec1_uncompressed(&P256_RFC6979_QX, &P256_RFC6979_QY);
    let p256_g_uncomp = sec1_uncompressed(&P256_G_X, &P256_G_Y);
    let p256_g_comp = sec1_compressed(&P256_G_X, &P256_G_Y);
    let p256_sample_digest = sha256(b"sample");
    let p256_sig_low_raw = concat_64(&P256_RFC6979_R, &P256_RFC6979_S_LOW);
    let p256_sig_high_raw = concat_64(&P256_RFC6979_R, &P256_RFC6979_S_HIGH);
    let p256_sig_low_der = der_ecdsa_sig(&P256_RFC6979_R, &P256_RFC6979_S_LOW);
    let p256_sig_high_der = der_ecdsa_sig(&P256_RFC6979_R, &P256_RFC6979_S_HIGH);

    // --- P256 4環境比較 (Exact / Error / Changed) ---
    reg.add(
        NS,
        "System.Security.Cryptography.P256.VerifySignature",
        "p256_verify_rfc6979_low_s_raw64",
        CompareMode::Exact,
        "RFC 6979 A.2.5 P-256 Low-S Raw 64B 署名検証",
        |w| {
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(b"sample");
            w.write_bytes(&p256_sig_low_raw);
            w.write_bool(false);
            w.write_bool(false);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.VerifySignature",
        "p256_verify_rfc6979_high_s_raw64",
        CompareMode::Exact,
        "RFC 6979 A.2.5 P-256 High-S Raw 64B 相互運用受理",
        |w| {
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(b"sample");
            w.write_bytes(&p256_sig_high_raw);
            w.write_bool(false);
            w.write_bool(false);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.VerifySignature",
        "p256_verify_rfc6979_low_s_der",
        CompareMode::Exact,
        "RFC 6979 A.2.5 P-256 Low-S DER 署名検証",
        |w| {
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(b"sample");
            w.write_bytes(&p256_sig_low_der);
            w.write_bool(true);
            w.write_bool(false);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.VerifySignature",
        "p256_verify_rfc6979_high_s_der",
        CompareMode::Exact,
        "RFC 6979 A.2.5 P-256 High-S DER 相互運用受理",
        |w| {
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(b"sample");
            w.write_bytes(&p256_sig_high_der);
            w.write_bool(true);
            w.write_bool(false);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.VerifySignature",
        "p256_verify_prehashed_raw64",
        CompareMode::Exact,
        "RFC 6979 P-256 事前ハッシュ Raw 64B 検証",
        |w| {
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(&p256_sample_digest);
            w.write_bytes(&p256_sig_low_raw);
            w.write_bool(false);
            w.write_bool(true);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.VerifySignature",
        "p256_verify_prehashed_der",
        CompareMode::Exact,
        "RFC 6979 P-256 事前ハッシュ DER 検証",
        |w| {
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(&p256_sample_digest);
            w.write_bytes(&p256_sig_low_der);
            w.write_bool(true);
            w.write_bool(true);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.VerifySignature",
        "p256_verify_tampered_message_err",
        CompareMode::Error,
        "P-256 メッセージ改ざん拒否",
        |w| {
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(b"Sample");
            w.write_bytes(&p256_sig_low_raw);
            w.write_bool(false);
            w.write_bool(false);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.VerifySignature",
        "p256_verify_tampered_sig_der_err",
        CompareMode::Error,
        "P-256 DER 署名改ざん拒否",
        |w| {
            let mut bad_der = p256_sig_low_der.clone();
            if let Some(last) = bad_der.last_mut() {
                *last ^= 0x01;
            }
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(b"sample");
            w.write_bytes(&bad_der);
            w.write_bool(true);
            w.write_bool(false);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.VerifySignature",
        "p256_verify_off_curve_point_err",
        CompareMode::Error,
        "P-256 曲線外公開鍵点拒否",
        |w| {
            let mut bad_pub = p256_g_uncomp.clone();
            if let Some(last) = bad_pub.last_mut() {
                *last ^= 0x01;
            }
            w.write_bytes(&bad_pub);
            w.write_bytes(b"sample");
            w.write_bytes(&p256_sig_low_raw);
            w.write_bool(false);
            w.write_bool(false);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.SignAndVerify",
        "p256_sign_rfc6979_raw64_changed",
        CompareMode::Changed,
        "P-256 Raw 64B 署名：.NET 乱数ノンス vs dotrs RFC 6979 決定論的 Low-S",
        |w| {
            w.write_bytes(&P256_RFC6979_SK);
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(b"sample");
            w.write_bool(false);
            w.write_bool(false);
        },
        |resp| {
            let expected = concat_64(&P256_RFC6979_R, &P256_RFC6979_S_LOW);
            verify_p256_sign_changed(resp, &expected)
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.SignAndVerify",
        "p256_sign_rfc6979_der_changed",
        CompareMode::Changed,
        "P-256 DER 署名：.NET 乱数ノンス vs dotrs RFC 6979 決定論的 Low-S",
        |w| {
            w.write_bytes(&P256_RFC6979_SK);
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(b"sample");
            w.write_bool(true);
            w.write_bool(false);
        },
        |resp| {
            let expected = der_ecdsa_sig(&P256_RFC6979_R, &P256_RFC6979_S_LOW);
            verify_p256_sign_changed(resp, &expected)
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.Ecdh",
        "p256_ecdh_shared_secret_ab",
        CompareMode::Exact,
        "P-256 ECDH 共有秘密一致 (d=1 x Q_rfc6979 = Q_rfc6979.x)",
        |w| {
            w.write_bytes(&p256_scalar_1());
            w.write_bytes(&p256_g_uncomp);
            w.write_bytes(&p256_rfc_pub);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.Ecdh",
        "p256_ecdh_shared_secret_ba",
        CompareMode::Exact,
        "P-256 ECDH 共有秘密対称性 (d_rfc6979 x G = Q_rfc6979.x)",
        |w| {
            w.write_bytes(&P256_RFC6979_SK);
            w.write_bytes(&p256_rfc_pub);
            w.write_bytes(&p256_g_uncomp);
        },
    );

    reg.add(
        NS,
        "System.Security.Cryptography.P256.Ecdh",
        "p256_ecdh_invalid_peer_point_err",
        CompareMode::Error,
        "P-256 ECDH 不正公開鍵拒否",
        |w| {
            let mut bad_pub = p256_rfc_pub.clone();
            if let Some(last) = bad_pub.last_mut() {
                *last ^= 0x01;
            }
            w.write_bytes(&p256_scalar_1());
            w.write_bytes(&p256_g_uncomp);
            w.write_bytes(&bad_pub);
        },
    );

    // --- P256 DotrsOnly ---
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_d1_pubkey_and_formats",
        CompareMode::DotrsOnly,
        "P-256 d=1 公開鍵 G 導出・圧縮/非圧縮 SEC1・PKCS#8/SEC1/SPKI 往復・Debug 秘匿",
        |w| write_dotrs_ext_args(w, "key_derivation_and_formats", &p256_scalar_1(), &[], &[]),
        |resp| {
            let exp_c = sec1_compressed(&P256_G_X, &P256_G_Y);
            let exp_u = sec1_uncompressed(&P256_G_X, &P256_G_Y);
            verify_dotrs_ok_bytes_match(resp, true, &exp_c, Some(&exp_u))
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_rfc6979_sig_methods",
        CompareMode::DotrsOnly,
        "P256Signature 全メソッド + High-S 受理/正規化 + verify_der/prehashed",
        |w| {
            write_dotrs_ext_args(
                w,
                "rfc6979_and_sig_methods",
                &P256_RFC6979_SK,
                b"sample",
                &p256_sig_high_raw,
            )
        },
        |resp| {
            let exp_raw = concat_64(&P256_RFC6979_R, &P256_RFC6979_S_LOW);
            let exp_der = der_ecdsa_sig(&P256_RFC6979_R, &P256_RFC6979_S_LOW);
            verify_dotrs_ok_bytes_match(resp, true, &exp_raw, Some(&exp_der))
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_ecdh_and_random",
        CompareMode::DotrsOnly,
        "P-256 ECDH 対称性 (d=1 と d=2 の 2G.x) ＋ create_random 鍵ペア確認",
        |w| {
            write_dotrs_ext_args(
                w,
                "ecdh_symmetry_and_random",
                &p256_scalar_1(),
                &P256_RFC6979_SK,
                &[],
            )
        },
        |resp| verify_dotrs_ok_bytes_match(resp, true, &P256_RFC6979_QX, None),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_zero_secret",
        CompareMode::DotrsOnly,
        "P-256 ゼロ秘密鍵拒否 (InvalidPrivateKey)",
        |w| write_dotrs_ext_args(w, "expect_err_sk", &[0u8; 32], &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_order_n_secret",
        CompareMode::DotrsOnly,
        "P-256 群位数 n 秘密鍵拒否 (InvalidPrivateKey)",
        |w| write_dotrs_ext_args(w, "expect_err_sk", &P256_ORDER_N, &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_short_secret_31b",
        CompareMode::DotrsOnly,
        "P-256 不正長 31B 秘密鍵拒否 (InvalidPrivateKey)",
        |w| write_dotrs_ext_args(w, "expect_err_sk", &[1u8; 31], &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_infinity_pubkey",
        CompareMode::DotrsOnly,
        "P-256 無限遠点 0x00 公開鍵拒否 (InvalidPublicKey)",
        |w| write_dotrs_ext_args(w, "expect_err_vk", &[0x00], &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPublicKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_x_ge_p_compressed",
        CompareMode::DotrsOnly,
        "P-256 座標 x=p 圧縮公開鍵拒否 (InvalidPublicKey)",
        |w| {
            let p_bytes: [u8; 32] = [
                0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff,
            ];
            let mut bad = vec![0x02];
            bad.extend_from_slice(&p_bytes);
            write_dotrs_ext_args(w, "expect_err_vk", &bad, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPublicKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_sig_r_zero",
        CompareMode::DotrsOnly,
        "P256Signature r=0 拒否 (InvalidSignature)",
        |w| {
            let mut bad = [0u8; 64];
            if let Some(last) = bad.get_mut(63) {
                *last = 1;
            }
            write_dotrs_ext_args(w, "expect_err_sig_slice", &bad, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidSignature"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_sig_s_ge_n",
        CompareMode::DotrsOnly,
        "P256Signature s=n 拒否 (InvalidSignature)",
        |w| {
            let bad = concat_64(&P256_RFC6979_R, &P256_ORDER_N);
            write_dotrs_ext_args(w, "expect_err_sig_slice", &bad, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidSignature"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_sig_der_leading_zero",
        CompareMode::DotrsOnly,
        "P256Signature DER 冗長先頭ゼロ拒否 (InvalidSignature)",
        |w| {
            // SEQUENCE { INTEGER 00 01, INTEGER 01 }
            let bad_der = [0x30u8, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
            write_dotrs_ext_args(w, "expect_err_sig_der", &bad_der, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidSignature"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_sig_der_trailing",
        CompareMode::DotrsOnly,
        "P256Signature DER 末尾余剰バイト拒否 (InvalidSignature)",
        |w| {
            let mut bad_der = p256_sig_low_der.clone();
            bad_der.push(0x00);
            write_dotrs_ext_args(w, "expect_err_sig_der", &bad_der, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidSignature"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_sec1_without_oid_accepted",
        CompareMode::DotrsOnly,
        "P256SigningKey::from_sec1_der は曲線 OID [0] 省略 SEC1 を P-256 として受理",
        |w| {
            let sec1_no_oid = der_ec_sec1_private(&p256_scalar_1(), None, Some(&p256_g_uncomp));
            write_dotrs_ext_args(w, "expect_err_sec1_der", &sec1_no_oid, &[], &[])
        },
        verify_dotrs_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_sec1_wrong_curve_k1",
        CompareMode::DotrsOnly,
        "P256SigningKey secp256k1 曲線 OID 拒否 (InvalidPrivateKey)",
        |w| {
            let sec1_k1 = der_ec_sec1_private(&p256_scalar_1(), Some(OID_SECP256K1), None);
            write_dotrs_ext_args(w, "expect_err_sec1_der", &sec1_k1, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.P256.DotrsExt",
        "p256_dotrs_err_spki_unsupported_p384",
        CompareMode::DotrsOnly,
        "P256VerifyingKey P-384 OID 拒否 (UnsupportedAlgorithm)",
        |w| {
            let spki_p384 = der_ec_spki(OID_P384, &p256_g_comp);
            write_dotrs_ext_args(w, "expect_err_spki_der", &spki_p384, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "UnsupportedAlgorithm"),
    );

    // --- Secp256k1 (DotrsOnly) ---
    let k1_g_comp = sec1_compressed(&SECP256K1_G_X, &SECP256K1_G_Y);
    let k1_g_uncomp = sec1_uncompressed(&SECP256K1_G_X, &SECP256K1_G_Y);

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_d1_pubkey_and_formats",
        CompareMode::DotrsOnly,
        "secp256k1 d=1 公開鍵 G 導出・圧縮/非圧縮 SEC1・PKCS#8/SEC1/SPKI 往復・Debug 秘匿",
        |w| write_dotrs_ext_args(w, "key_derivation_and_formats", &p256_scalar_1(), &[], &[]),
        |resp| {
            let exp_c = sec1_compressed(&SECP256K1_G_X, &SECP256K1_G_Y);
            let exp_u = sec1_uncompressed(&SECP256K1_G_X, &SECP256K1_G_Y);
            verify_dotrs_ok_bytes_match(resp, true, &exp_c, Some(&exp_u))
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_rfc6979_bip62_low_s_and_high_s_reject",
        CompareMode::DotrsOnly,
        "secp256k1 RFC 6979 署名・BIP-62 High-S 検証拒否・normalize_s 回復・改ざん拒否",
        |w| {
            write_dotrs_ext_args(
                w,
                "sign_bip62_and_high_s_reject",
                &p256_scalar_1(),
                "secp256k1-tx-message-utf8-テスト".as_bytes(),
                &SECP256K1_ORDER_N,
            )
        },
        verify_secp256k1_sign_res,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_ecdh_symmetry_and_random",
        CompareMode::DotrsOnly,
        "secp256k1 ECDH 共有秘密対称性 (d=1, d=2) ＋ create_random 確認",
        |w| {
            write_dotrs_ext_args(
                w,
                "ecdh_symmetry_and_random",
                &p256_scalar_1(),
                &p256_scalar_2(),
                &[],
            )
        },
        verify_dotrs_bool_and_32b,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_err_zero_secret",
        CompareMode::DotrsOnly,
        "secp256k1 ゼロ秘密鍵拒否 (InvalidPrivateKey)",
        |w| write_dotrs_ext_args(w, "expect_err_sk", &[0u8; 32], &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_err_order_n_secret",
        CompareMode::DotrsOnly,
        "secp256k1 群位数 n 秘密鍵拒否 (InvalidPrivateKey)",
        |w| write_dotrs_ext_args(w, "expect_err_sk", &SECP256K1_ORDER_N, &[], &[]),
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_err_off_curve_point",
        CompareMode::DotrsOnly,
        "secp256k1 曲線外点拒否 (InvalidPublicKey)",
        |w| {
            let mut bad = k1_g_uncomp.clone();
            if let Some(last) = bad.last_mut() {
                *last ^= 0x01;
            }
            write_dotrs_ext_args(w, "expect_err_vk", &bad, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPublicKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_err_x_ge_p_compressed",
        CompareMode::DotrsOnly,
        "secp256k1 座標 x=p 範囲外点拒否 (InvalidPublicKey)",
        |w| {
            let k1_p: [u8; 32] = [
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
                0xff, 0xff, 0xfc, 0x2f,
            ];
            let mut bad = vec![0x02];
            bad.extend_from_slice(&k1_p);
            write_dotrs_ext_args(w, "expect_err_vk", &bad, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPublicKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_err_sig_der_bip66_non_minimal",
        CompareMode::DotrsOnly,
        "secp256k1 BIP-66 不定長 DER 拒否 (InvalidSignature)",
        |w| {
            let bad_der = [0x30u8, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00];
            write_dotrs_ext_args(w, "expect_err_sig_der", &bad_der, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidSignature"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_err_pkcs8_wrong_curve_p256",
        CompareMode::DotrsOnly,
        "secp256k1 P-256 PKCS#8 拒否 (InvalidPrivateKey)",
        |w| {
            let inner = der_ec_sec1_private(&p256_scalar_1(), Some(OID_P256), None);
            let p8 = der_ec_pkcs8(OID_P256, &inner, None);
            write_dotrs_ext_args(w, "expect_err_pkcs8_der", &p8, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "InvalidPrivateKey"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Secp256k1.DotrsExt",
        "secp256k1_err_spki_rsa_oid",
        CompareMode::DotrsOnly,
        "secp256k1 未対応 RSA OID 拒否 (UnsupportedAlgorithm)",
        |w| {
            let mut alg = Vec::from(OID_RSA);
            alg.extend_from_slice(&[0x05, 0x00]);
            let mut body = super::helpers::der_tlv(0x30, &alg);
            let mut bs = vec![0x00];
            bs.extend_from_slice(&k1_g_comp);
            body.extend_from_slice(&super::helpers::der_tlv(0x03, &bs));
            let spki = super::helpers::der_tlv(0x30, &body);
            write_dotrs_ext_args(w, "expect_err_spki_der", &spki, &[], &[])
        },
        |r| verify_dotrs_error_kind(r, "UnsupportedAlgorithm"),
    );
}
