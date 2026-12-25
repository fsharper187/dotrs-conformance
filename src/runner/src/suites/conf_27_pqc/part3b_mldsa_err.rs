use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{MLDsa, MLDsaAlgorithm, MLKem, MLKemAlgorithm};

use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    NS, OID_MLDSA_65, build_pkcs8_v2_mismatched_pub, build_pkcs8_with_null_param,
    build_spki_with_null_param, build_tlv, seq_bytes,
};

const DERIVE_ID: &str = "System.Security.Cryptography.MLDsa.DeriveAndExport";
const IMPORT_ID: &str = "System.Security.Cryptography.MLDsa.ImportAndInspect";
const SIGN_DATA_ID: &str = "System.Security.Cryptography.MLDsa.SignData";
const VERIFY_DATA_ID: &str = "System.Security.Cryptography.MLDsa.VerifyData";
const SIGN_PH_ID: &str = "System.Security.Cryptography.MLDsa.SignPreHash";
const VERIFY_PH_ID: &str = "System.Security.Cryptography.MLDsa.VerifyPreHash";
const SIGN_MU_ID: &str = "System.Security.Cryptography.MLDsa.SignMu";
const VERIFY_MU_ID: &str = "System.Security.Cryptography.MLDsa.VerifyMu";

pub(super) fn register(reg: &mut SuiteRegistry) {
    let algs = [
        (0u8, "mldsa44", MLDsaAlgorithm::MLDsa44),
        (1u8, "mldsa65", MLDsaAlgorithm::MLDsa65),
        (2u8, "mldsa87", MLDsaAlgorithm::MLDsa87),
    ];
    let msg = b"dotrs-hash-ml-dsa-cross-payload";
    let seed65 = seq_bytes(38, 32);
    let Ok(dsa65) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa65, &seed65) else {
        return;
    };
    let pk65 = dsa65.export_public_key();
    let spki65 = dsa65.to_spki_der();
    let Ok(sk65) = dsa65.export_secret_key() else {
        return;
    };
    let sk65_vec = sk65.to_vec();
    let Ok(p8_65) = dsa65.to_pkcs8_der() else {
        return;
    };

    // 1. context 256B 超過拒否 (4 件)
    let ctx256 = vec![0x42u8; 256];
    let s_e1 = seed65.clone();
    let c256_1 = ctx256.clone();
    reg.add(
        NS,
        SIGN_DATA_ID,
        "mldsa65_err_sign_ctx_256b",
        CompareMode::Error,
        "ML-DSA SignData context 256B 超過拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes(&s_e1);
            w.write_bytes(msg);
            w.write_bytes(&c256_1);
        },
    );
    let spki_e1 = spki65.clone();
    let c256_2 = ctx256.clone();
    reg.add(
        NS,
        VERIFY_DATA_ID,
        "mldsa65_err_verify_ctx_256b",
        CompareMode::Error,
        "ML-DSA VerifyData context 256B 超過拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(1);
            w.write_bytes(&spki_e1);
            w.write_bytes(msg);
            w.write_bytes(&c256_2);
            w.write_bytes(&vec![0u8; 3309]);
        },
    );
    let s_e2 = seed65.clone();
    let c256_3 = ctx256.clone();
    reg.add(
        NS,
        SIGN_PH_ID,
        "mldsa65_err_sign_prehash_ctx_256b",
        CompareMode::Error,
        "ML-DSA-65 SignPreHash (SHA-384) context 256B 超過拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes(&s_e2);
            w.write_str("2.16.840.1.101.3.4.2.2");
            w.write_bytes(&[0u8; 48]);
            w.write_bytes(&c256_3);
        },
    );
    let spki_e2 = spki65.clone();
    reg.add(
        NS,
        VERIFY_PH_ID,
        "mldsa65_err_verify_prehash_ctx_256b",
        CompareMode::Error,
        "ML-DSA-65 VerifyPreHash (SHA-384) context 256B 超過拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(1);
            w.write_bytes(&spki_e2);
            w.write_str("2.16.840.1.101.3.4.2.2");
            w.write_bytes(&[0u8; 48]);
            w.write_bytes(&ctx256);
            w.write_bytes(&vec![0u8; 3309]);
        },
    );

    // 2. PreHash ダイジェスト長不一致（各アルゴリズムで許可されたハッシュを使用）& 未知 OID (8 件)
    let seed44 = seq_bytes(1, 32);
    let seed87 = seq_bytes(69, 32);
    let spki44 = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa44, &seed44)
        .map(|d| d.to_spki_der())
        .unwrap_or_default();
    let spki87 = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa87, &seed87)
        .map(|d| d.to_spki_der())
        .unwrap_or_default();

    for (alg_code, s_in, oid, hlen, tag) in [
        (
            0u8,
            seed44.clone(),
            "2.16.840.1.101.3.4.2.1",
            31usize,
            "mldsa44_sha256_31b",
        ),
        (
            0,
            seed44,
            "2.16.840.1.101.3.4.2.11",
            33,
            "mldsa44_shake128_33b",
        ),
        (
            1,
            seed65.clone(),
            "2.16.840.1.101.3.4.2.2",
            47,
            "mldsa65_sha384_47b",
        ),
        (
            1,
            seed65.clone(),
            "2.16.840.1.101.3.4.2.12",
            32,
            "mldsa65_shake256_32b",
        ),
        (1, seed65.clone(), "1.2.3.4.5.6", 48, "mldsa65_unknown_oid"),
    ] {
        reg.add(
            NS,
            SIGN_PH_ID,
            format!("err_sign_prehash_{tag}"),
            CompareMode::Error,
            format!("ML-DSA SignPreHash 不正入力 ({tag}) 拒否"),
            move |w| {
                w.write_u8(alg_code);
                w.write_u8(0);
                w.write_bytes(&s_in);
                w.write_str(oid);
                w.write_bytes(&vec![0u8; hlen]);
                w.write_bytes(&[]);
            },
        );
    }
    for (alg_code, spki_in, oid, hlen, sig_len, tag) in [
        (
            0u8,
            spki44,
            "2.16.840.1.101.3.4.2.1",
            31usize,
            2420usize,
            "mldsa44_sha256_31b",
        ),
        (
            1,
            spki65.clone(),
            "2.16.840.1.101.3.4.2.2",
            47,
            3309,
            "mldsa65_sha384_47b",
        ),
        (
            2,
            spki87,
            "2.16.840.1.101.3.4.2.3",
            63,
            4627,
            "mldsa87_sha512_63b",
        ),
    ] {
        reg.add(
            NS,
            VERIFY_PH_ID,
            format!("err_verify_prehash_{tag}"),
            CompareMode::Error,
            format!("ML-DSA VerifyPreHash ダイジェスト長不一致 ({tag}) 拒否"),
            move |w| {
                w.write_u8(alg_code);
                w.write_u8(1);
                w.write_bytes(&spki_in);
                w.write_str(oid);
                w.write_bytes(&vec![0u8; hlen]);
                w.write_bytes(&[]);
                w.write_bytes(&vec![0u8; sig_len]);
            },
        );
    }

    // 3. 外部 mu 長さ異常 (63B) (2 件)
    let s_mu = seed65.clone();
    reg.add(
        NS,
        SIGN_MU_ID,
        "mldsa65_err_sign_mu_63b",
        CompareMode::Error,
        "ML-DSA SignMu 長さ 63B 不正拒否",
        move |w| {
            w.write_u8(1);
            w.write_bytes(&s_mu);
            w.write_bytes(&[0u8; 63]);
            w.write_option(None::<&[u8]>, |lw, b| lw.write_bytes(b));
        },
    );
    let spki_mu = spki65;
    reg.add(
        NS,
        VERIFY_MU_ID,
        "mldsa65_err_verify_mu_63b",
        CompareMode::Error,
        "ML-DSA VerifyMu 長さ 63B 不正拒否",
        move |w| {
            w.write_u8(1);
            w.write_bytes(&spki_mu);
            w.write_bytes(&[0u8; 63]);
            w.write_bytes(&vec![0u8; 3309]);
        },
    );

    // 4. シード長 / 公開鍵長 / 秘密鍵長不正 (7 件)
    for &slen in &[0usize, 31, 33] {
        reg.add(
            NS,
            DERIVE_ID,
            format!("mldsa_err_seed_len_{slen}"),
            CompareMode::Error,
            format!("ML-DSA 不正シード長 {slen}B 拒否"),
            move |w| {
                w.write_u8(0);
                w.write_bytes(&vec![0u8; slen]);
                w.write_u8(0);
            },
        );
    }
    for (alg_code, fmt, bad_len, tag) in [
        (0u8, 0u8, 1311usize, "44_pk_minus1"),
        (1, 0, 1953, "65_pk_plus1"),
        (0, 1, 2559, "44_sk_minus1"),
        (2, 1, 4897, "87_sk_plus1"),
    ] {
        reg.add(
            NS,
            IMPORT_ID,
            format!("mldsa_err_{tag}"),
            CompareMode::Error,
            format!("ML-DSA 不正鍵長 ({tag}) 拒否"),
            move |w| {
                w.write_u8(alg_code);
                w.write_bool(true);
                w.write_u8(fmt);
                w.write_u8(0);
                w.write_bytes(&vec![0u8; bad_len]);
            },
        );
    }

    // 5. 全 3 セットの秘密鍵破損拒否 (s1/s2 範囲違反, tr 破損, t0 破損, PKCS#8 both 不一致) (12 件)
    for &(alg_code, label, alg_enum) in &algs {
        let s = if alg_code == 0 {
            seq_bytes(1, 32)
        } else {
            seq_bytes(alg_code.wrapping_mul(31).wrapping_add(7), 32)
        };
        let Ok(d) = MLDsa::import_private_seed(alg_enum, &s) else {
            continue;
        };
        let Ok(sk) = d.export_secret_key() else {
            continue;
        };
        let Ok(p8_b) = d.to_pkcs8_both_der() else {
            continue;
        };
        let mut bad_s1 = sk.to_vec();
        if let Some(slot) = bad_s1.get_mut(128) {
            *slot = 0xFF;
        }
        let mut bad_tr = sk.to_vec();
        if let Some(slot) = bad_tr.get_mut(70) {
            *slot ^= 0x01;
        }
        let mut bad_t0 = sk.to_vec();
        let last_sk = bad_t0.len().saturating_sub(1);
        if let Some(slot) = bad_t0.get_mut(last_sk) {
            *slot ^= 0x01;
        }
        let mut bad_both = p8_b.to_vec();
        let last_b = bad_both.len().saturating_sub(1);
        if let Some(slot) = bad_both.get_mut(last_b) {
            *slot ^= 0x01;
        }

        for (fmt, payload, suffix, desc) in [
            (
                1u8,
                bad_s1,
                "err_sk_s1_out_of_range",
                "秘密鍵 s1/s2 範囲違反拒否",
            ),
            (
                1,
                bad_tr,
                "err_sk_tr_mismatch",
                "秘密鍵 tr ハッシュ不整合拒否",
            ),
            (
                1,
                bad_t0,
                "err_sk_t0_mismatch",
                "秘密鍵 t0 再導出不整合拒否",
            ),
            (
                4,
                bad_both,
                "err_pkcs8_both_mismatch",
                "PKCS#8 both 不一致拒否",
            ),
        ] {
            reg.add(
                NS,
                IMPORT_ID,
                format!("{label}_{suffix}"),
                CompareMode::Error,
                format!("{label} {desc}"),
                move |w| {
                    w.write_u8(alg_code);
                    w.write_bool(true);
                    w.write_u8(fmt);
                    w.write_u8(0);
                    w.write_bytes(&payload);
                },
            );
        }
    }

    // 6. 公開鍵のみでの署名/秘密エクスポート・拡張鍵のみでのシード出力・ASN.1 NULL/異種 OID/PEM (12 件)
    let pk65_s = pk65.clone();
    reg.add(
        NS,
        SIGN_DATA_ID,
        "mldsa65_err_pub_only_sign",
        CompareMode::Error,
        "ML-DSA-65 公開鍵のみでの SignData 拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(3);
            w.write_bytes(&pk65_s);
            w.write_bytes(msg);
            w.write_bytes(&[]);
        },
    );
    let pk65_ph = pk65.clone();
    reg.add(
        NS,
        SIGN_PH_ID,
        "mldsa65_err_pub_only_sign_prehash",
        CompareMode::Error,
        "ML-DSA-65 公開鍵のみでの SignPreHash (SHA-384) 拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(3);
            w.write_bytes(&pk65_ph);
            w.write_str("2.16.840.1.101.3.4.2.2");
            w.write_bytes(&[0u8; 48]);
            w.write_bytes(&[]);
        },
    );
    for (fmt, key_bytes, action, suffix, desc) in [
        (
            0u8,
            pk65.clone(),
            1u8,
            "pub_only_export_sk",
            "公開鍵のみ秘密鍵出力拒否",
        ),
        (
            0,
            pk65.clone(),
            2,
            "pub_only_export_seed",
            "公開鍵のみシード出力拒否",
        ),
        (
            1,
            sk65_vec,
            2,
            "expanded_only_export_seed",
            "拡張鍵のみシード出力拒否",
        ),
    ] {
        reg.add(
            NS,
            IMPORT_ID,
            format!("mldsa65_err_{suffix}"),
            CompareMode::Error,
            format!("ML-DSA-65 {desc}"),
            move |w| {
                w.write_u8(1);
                w.write_bool(true);
                w.write_u8(fmt);
                w.write_u8(action);
                w.write_bytes(&key_bytes);
            },
        );
    }

    let spki_null = build_spki_with_null_param(OID_MLDSA_65, &pk65);
    let inner_seed = build_tlv(0x80, &seed65);
    let p8_null = build_pkcs8_with_null_param(OID_MLDSA_65, &inner_seed);
    let mut wrong_pk = pk65;
    if let Some(b) = wrong_pk.get_mut(0) {
        *b ^= 0x01;
    }
    let p8_v2_bad = build_pkcs8_v2_mismatched_pub(OID_MLDSA_65, &inner_seed, &wrong_pk);
    let mut trailing = p8_65.to_vec();
    trailing.push(0x00);
    let (kem_spki, kem_p8) = match MLKem::import_private_seed(MLKemAlgorithm::MLKem512, &[9u8; 64])
    {
        Ok(k) => (
            k.to_spki_der(),
            k.to_pkcs8_der().map(|z| z.to_vec()).unwrap_or_default(),
        ),
        Err(_) => (Vec::new(), Vec::new()),
    };

    for (fmt, payload, suffix, desc) in [
        (
            2u8,
            spki_null,
            "spki_null_param",
            "SPKI NULL パラメータ拒否",
        ),
        (4, p8_null, "pkcs8_null_param", "PKCS#8 NULL パラメータ拒否"),
        (
            4,
            p8_v2_bad,
            "pkcs8_v2_pub_mismatch",
            "PKCS#8 v2 公開鍵不一致拒否",
        ),
        (
            4,
            trailing,
            "pkcs8_trailing_byte",
            "PKCS#8 DER 末尾余剰バイト拒否",
        ),
        (
            2,
            kem_spki,
            "cross_oid_mlkem_spki",
            "異種 OID (ML-KEM-512 SPKI) 拒否",
        ),
        (
            4,
            kem_p8,
            "cross_oid_mlkem_pkcs8",
            "異種 OID (ML-KEM-512 PKCS#8) 拒否",
        ),
        (
            6,
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\nEXTRA\n".to_vec(),
            "pem_trailing_junk",
            "PEM 末尾余剰文字拒否",
        ),
    ] {
        reg.add(
            NS,
            IMPORT_ID,
            format!("mldsa_err_{suffix}"),
            CompareMode::Error,
            format!("ML-DSA {desc}"),
            move |w| {
                w.write_u8(1);
                w.write_bool(false);
                w.write_u8(fmt);
                w.write_u8(0);
                w.write_bytes(&payload);
            },
        );
    }
}
