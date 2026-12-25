use alloc::format;
use alloc::string::String;
use dotrs::System::Security::Cryptography::{MLDsa, MLDsaAlgorithm, PqcPreHashAlgorithm};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};

use super::{
    NS, expect_dotrs_3env_identical, expect_err_outcome, expect_ok_outcome, read_single_bool,
    seq_bytes, verify_all_bool_false, verify_all_bool_true,
};

const SIGN_DATA_ID: &str = "System.Security.Cryptography.MLDsa.SignData";
const VERIFY_DATA_ID: &str = "System.Security.Cryptography.MLDsa.VerifyData";
const SIGN_PH_ID: &str = "System.Security.Cryptography.MLDsa.SignPreHash";
const SIGN_PH_DET_ID: &str = "System.Security.Cryptography.MLDsa.SignPreHashDeterministic";
const VERIFY_PH_ID: &str = "System.Security.Cryptography.MLDsa.VerifyPreHash";

/// `.NET 11` (Windows CNG) がセキュリティカテゴリ強度未満として拒否する PreHash 検証組:
/// C# は `ExpectedError` または `Ok(false)` を返し、`dotrs` 3 環境は `Ok(true)` で完全一致する。
fn verify_prehash_strength_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o_out = orig
        .as_ref()
        .map_err(|e| format!("[csharp] 通信エラー: {e}"))?;
    match o_out.status {
        dotrs_conformance_shared::RpcStatus::ExpectedError => {}
        dotrs_conformance_shared::RpcStatus::Ok => {
            let ok = read_single_bool("csharp", o_out)?;
            if ok {
                return Err(String::from(
                    "[csharp] カテゴリ強度未満 PreHash 検証が想定外に true を返しました",
                ));
            }
        }
        dotrs_conformance_shared::RpcStatus::Fatal => {
            return Err(String::from("[csharp] Fatal 応答"));
        }
    }
    let _ = expect_dotrs_3env_identical(resp)?;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let ok = read_single_bool(env, expect_ok_outcome(env, res)?)?;
        if !ok {
            return Err(format!("[{env}] dotrs PreHash 検証が false を返しました"));
        }
    }
    Ok(())
}

/// `.NET 11` が未対応の決定論 `SignPreHash` に対し、`dotrs` 3 環境が規定長かつ 1B 完全一致で署名成功することを検証します。
fn verify_prehash_sign_strength_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    expect_err_outcome("csharp", orig)?;
    let raw = expect_dotrs_3env_identical(resp)?;
    let mut r = dotrs_conformance_shared::PayloadReader::new(raw);
    let sig = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if sig.len() != 3309 && sig.len() != 4627 {
        return Err(format!("[dotrs] 想定外の署名長です: {}B", sig.len()));
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    let algs = [
        (0u8, "mldsa44", MLDsaAlgorithm::MLDsa44, 32usize),
        (1u8, "mldsa65", MLDsaAlgorithm::MLDsa65, 48usize),
        (2u8, "mldsa87", MLDsaAlgorithm::MLDsa87, 64usize),
    ];
    let msg = b"dotrs-hash-ml-dsa-cross-payload";
    let ctx = b"ph-ctx-v13";

    // 1. 全 3 セット × 全 8 プリハッシュ OID 検証
    //    - .NET 11 強度適合 16 組（44: 全 8 種 / 65: >=48B 5 種 / 87: 64B 3 種）: 双方向 4 環境 Exact (32 件)
    //    - .NET 11 強度未満 8 組（65: 32B 3 種 / 87: 32B・48B 5 種）: スキップなし Changed 厳格検証 (16 件)
    for &(alg_code, label, alg_enum, min_digest_bytes) in &algs {
        let seed = if alg_code == 0 {
            seq_bytes(1, 32)
        } else {
            seq_bytes(alg_code.wrapping_mul(31).wrapping_add(7), 32)
        };
        let Ok(dsa) = MLDsa::import_private_seed(alg_enum, &seed) else {
            continue;
        };
        let spki = dsa.to_spki_der();

        for ph in PqcPreHashAlgorithm::ALL {
            let oid = ph.oid_str();
            let digest = ph.hash_message(msg).to_vec();
            let ph_label = ph.name().to_ascii_lowercase().replace('-', "_");

            if ph.output_size_in_bytes() >= min_digest_bytes {
                // .NET 11 SignPreHash → 4 環境 VerifyPreHash (16 件 Exact)
                let s_p = seed.clone();
                let spki_c = spki.clone();
                let d_p = digest.clone();
                let d_v = digest.clone();
                reg.add_cross_orig_to_dotrs(
                    NS,
                    VERIFY_PH_ID,
                    format!("{label}_prehash_dotnet_to_4env_{ph_label}"),
                    CompareMode::Exact,
                    format!("{label} HashML-DSA ({}) .NET 11 → 4環境検証", ph.name()),
                    SIGN_PH_ID,
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_u8(0);
                        w.write_bytes(&s_p);
                        w.write_str(oid);
                        w.write_bytes(&d_p);
                        w.write_bytes(ctx);
                    },
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_u8(1);
                        w.write_bytes(&spki_c);
                        w.write_str(oid);
                        w.write_bytes(&d_v);
                        w.write_bytes(ctx);
                    },
                    None,
                    Some(verify_all_bool_true),
                );

                // dotrs 決定論 SignPreHash → 4 環境 VerifyPreHash (16 件 Exact)
                let s_d = seed.clone();
                let spki_c2 = spki.clone();
                let d_p2 = digest.clone();
                let d_v2 = digest;
                reg.add_cross_dotrs_to_orig(
                    NS,
                    VERIFY_PH_ID,
                    format!("{label}_prehash_dotrs_to_4env_{ph_label}"),
                    CompareMode::Exact,
                    format!(
                        "{label} HashML-DSA ({}) dotrs 決定論 → 4環境検証",
                        ph.name()
                    ),
                    SIGN_PH_DET_ID,
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_bytes(&s_d);
                        w.write_str(oid);
                        w.write_bytes(&d_p2);
                        w.write_bytes(ctx);
                        w.write_bytes(&[0u8; 32]);
                    },
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_u8(1);
                        w.write_bytes(&spki_c2);
                        w.write_str(oid);
                        w.write_bytes(&d_v2);
                        w.write_bytes(ctx);
                    },
                    ProduceDeterminism::ByteIdentical,
                    None,
                    Some(verify_all_bool_true),
                );
            } else {
                // .NET 11 がセキュリティカテゴリ強度下限未満で拒否する組もスキップせず Changed で検証
                let s_d = seed.clone();
                let d_p = digest.clone();
                let spki_c = spki.clone();
                let d_v = digest.clone();
                let s_sign = seed.clone();
                let d_sign = digest;
                reg.add_with_verifier(
                    NS,
                    SIGN_PH_DET_ID,
                    format!("{label}_prehash_strength_diff_sign_{ph_label}"),
                    CompareMode::Changed,
                    format!(
                        "{label} HashML-DSA ({}) .NET 11 未対応 vs dotrs 3環境決定論署名 1B 完全一致",
                        ph.name()
                    ),
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_bytes(&s_sign);
                        w.write_str(oid);
                        w.write_bytes(&d_sign);
                        w.write_bytes(ctx);
                        w.write_bytes(&[0u8; 32]);
                    },
                    verify_prehash_sign_strength_diff,
                );
                reg.add_cross_dotrs_to_orig(
                    NS,
                    VERIFY_PH_ID,
                    format!("{label}_prehash_strength_diff_verify_{ph_label}"),
                    CompareMode::Changed,
                    format!(
                        "{label} HashML-DSA ({}) .NET 11 強度下限拒否 vs dotrs 3環境 true 一致",
                        ph.name()
                    ),
                    SIGN_PH_DET_ID,
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_bytes(&s_d);
                        w.write_str(oid);
                        w.write_bytes(&d_p);
                        w.write_bytes(ctx);
                        w.write_bytes(&[0u8; 32]);
                    },
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_u8(1);
                        w.write_bytes(&spki_c);
                        w.write_str(oid);
                        w.write_bytes(&d_v);
                        w.write_bytes(ctx);
                    },
                    ProduceDeterminism::ByteIdentical,
                    None,
                    Some(verify_prehash_strength_diff),
                );
            }
        }
    }

    // 2. ドメイン分離 (Pure 0x00 vs PreHash 0x01) & 異種 PreHash OID & Context 不一致 false (4 件 Exact, SHA-384 / SHA3-384 使用)
    let seed65 = seq_bytes(38, 32);
    let Ok(dsa65) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa65, &seed65) else {
        return;
    };
    let spki65 = dsa65.to_spki_der();
    let sha384_d = PqcPreHashAlgorithm::Sha384.hash_message(msg).to_vec();
    let sha3_384_d = PqcPreHashAlgorithm::Sha3_384.hash_message(msg).to_vec();

    // Pure 署名を PreHash (SHA-384) で検証 -> false
    let s1 = seed65.clone();
    let spki_c1 = spki65.clone();
    let d1 = sha384_d.clone();
    reg.add_cross_orig_to_dotrs(
        NS,
        VERIFY_PH_ID,
        "mldsa65_domain_sep_pure_as_prehash_false",
        CompareMode::Exact,
        "Pure 署名を PreHash (SHA-384) で検証するとドメイン分離不一致で false",
        SIGN_DATA_ID,
        move |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes(&s1);
            w.write_bytes(&d1);
            w.write_bytes(ctx);
        },
        move |w| {
            w.write_u8(1);
            w.write_u8(1);
            w.write_bytes(&spki_c1);
            w.write_str("2.16.840.1.101.3.4.2.2");
            w.write_bytes(&sha384_d);
            w.write_bytes(ctx);
        },
        None,
        Some(verify_all_bool_false),
    );

    // PreHash (SHA-384) 署名を Pure で検証 -> false
    let sha384_d2 = PqcPreHashAlgorithm::Sha384.hash_message(msg).to_vec();
    let sha384_d3 = sha384_d2.clone();
    let s2 = seed65.clone();
    let spki_c2 = spki65.clone();
    reg.add_cross_orig_to_dotrs(
        NS,
        VERIFY_DATA_ID,
        "mldsa65_domain_sep_prehash_as_pure_false",
        CompareMode::Exact,
        "PreHash (SHA-384) 署名を Pure で検証するとドメイン分離不一致で false",
        SIGN_PH_ID,
        move |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes(&s2);
            w.write_str("2.16.840.1.101.3.4.2.2");
            w.write_bytes(&sha384_d2);
            w.write_bytes(ctx);
        },
        move |w| {
            w.write_u8(1);
            w.write_u8(1);
            w.write_bytes(&spki_c2);
            w.write_bytes(&sha384_d3);
            w.write_bytes(ctx);
        },
        None,
        Some(verify_all_bool_false),
    );

    // SHA-384 PreHash 署名を SHA3-384 OID で検証 -> false
    let sha384_d4 = PqcPreHashAlgorithm::Sha384.hash_message(msg).to_vec();
    let s3 = seed65.clone();
    let spki_c3 = spki65.clone();
    reg.add_cross_orig_to_dotrs(
        NS,
        VERIFY_PH_ID,
        "mldsa65_prehash_wrong_oid_false",
        CompareMode::Exact,
        "SHA-384 PreHash 署名を SHA3-384 OID で検証すると false",
        SIGN_PH_ID,
        move |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes(&s3);
            w.write_str("2.16.840.1.101.3.4.2.2");
            w.write_bytes(&sha384_d4);
            w.write_bytes(ctx);
        },
        move |w| {
            w.write_u8(1);
            w.write_u8(1);
            w.write_bytes(&spki_c3);
            w.write_str("2.16.840.1.101.3.4.2.9");
            w.write_bytes(&sha3_384_d);
            w.write_bytes(ctx);
        },
        None,
        Some(verify_all_bool_false),
    );

    // Context 違い PreHash (SHA-384) -> false
    let sha384_d5 = PqcPreHashAlgorithm::Sha384.hash_message(msg).to_vec();
    let sha384_d6 = sha384_d5.clone();
    reg.add_cross_orig_to_dotrs(
        NS,
        VERIFY_PH_ID,
        "mldsa65_prehash_wrong_ctx_false",
        CompareMode::Exact,
        "HashML-DSA (SHA-384) Context 不一致で false",
        SIGN_PH_ID,
        move |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes(&seed65);
            w.write_str("2.16.840.1.101.3.4.2.2");
            w.write_bytes(&sha384_d5);
            w.write_bytes(ctx);
        },
        move |w| {
            w.write_u8(1);
            w.write_u8(1);
            w.write_bytes(&spki65);
            w.write_str("2.16.840.1.101.3.4.2.2");
            w.write_bytes(&sha384_d6);
            w.write_bytes(b"other-ctx");
        },
        None,
        Some(verify_all_bool_false),
    );
}
