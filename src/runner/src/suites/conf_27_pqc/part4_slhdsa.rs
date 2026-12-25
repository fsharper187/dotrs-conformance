use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{
    MLDsa, MLDsaAlgorithm, MLKem, MLKemAlgorithm, PqcPreHashAlgorithm, SlhDsa, SlhDsaAlgorithm,
};
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    NS, OID_SLH_SHA2_128F, build_pkcs8_v2_mismatched_pub, build_pkcs8_with_null_param,
    build_spki_with_null_param, expect_slh_ok_payload, hex_bytes, make_pattern, seq_bytes,
    verify_changed_all_err,
};

const KEY_RT_ID: &str = "System.Security.Cryptography.SlhDsa.KeyRoundTrip";
const IMPORT_ID: &str = "System.Security.Cryptography.SlhDsa.ImportAndInspect";
const SIGN_DET_ID: &str = "System.Security.Cryptography.SlhDsa.SignDeterministicSuite";
const PREHASH_ID: &str = "System.Security.Cryptography.SlhDsa.SignAndVerifyPreHash";
const SIGN_DATA_ID: &str = "System.Security.Cryptography.SlhDsa.SignData";
const VERIFY_DATA_ID: &str = "System.Security.Cryptography.SlhDsa.VerifyData";
const SIGN_INT_ID: &str = "System.Security.Cryptography.SlhDsa.SignInternal";
const LIVE_ID: &str = "System.Security.Cryptography.SlhDsa.LiveHedgedSmoke";

const RFC9909_PEM_128S: &str = "-----BEGIN PRIVATE KEY-----\n\
MFICAQAwCwYJYIZIAWUDBAMUBECiJjvKRYYINlIxYASVI9YhZ3+tkNUetgZ6Mn4N\n\
HmSlASuBCex3fKpOHwJMz8+Ul9mRgFCSgPQlavKwevgCibSU\n\
-----END PRIVATE KEY-----\n";

fn concat_hex3(a: &str, b: &str, c: &str) -> Vec<u8> {
    let mut out = hex_bytes(a);
    out.extend_from_slice(&hex_bytes(b));
    out.extend_from_slice(&hex_bytes(c));
    out
}

fn verify_key_rt(
    resp: &FourEnvResponses,
    exp_pk_len: usize,
    exp_sk_len: usize,
    expected_pk: Option<&[u8]>,
) -> Result<(), String> {
    let raw = expect_slh_ok_payload(resp)?;
    let mut r = PayloadReader::new(raw);
    let pk = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    let sk = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    let spki = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    let pkcs8 = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    let rt_ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if !rt_ok
        || pk.len() != exp_pk_len
        || sk.len() != exp_sk_len
        || spki.is_empty()
        || pkcs8.is_empty()
    {
        return Err(format!(
            "SLH-DSA KeyRoundTrip 検証失敗 (rt={rt_ok}, pk={}B, sk={}B)",
            pk.len(),
            sk.len()
        ));
    }
    if let Some(exp) = expected_pk
        && pk != exp
    {
        return Err(String::from("SLH-DSA NIST ACVP KeyGen pk KAT 不一致"));
    }
    Ok(())
}

fn verify_det_suite(resp: &FourEnvResponses, exp_sig_len: usize) -> Result<(), String> {
    let raw = expect_slh_ok_payload(resp)?;
    let mut r = PayloadReader::new(raw);
    let sig_len = r.read_u32().map_err(|e| format!("[dotrs] {e}"))? as usize;
    let sig_hash = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    let mask = r.read_u8().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if sig_len != exp_sig_len || sig_hash.len() != 32 || mask != 0x3F {
        return Err(format!(
            "SLH-DSA 決定論/改ざん拒否一括検証失敗 (sig_len={sig_len}, exp={exp_sig_len}, mask=0x{mask:02X})"
        ));
    }
    Ok(())
}

fn verify_prehash_result(
    resp: &FourEnvResponses,
    exp_sig_len: usize,
    exp_verified: bool,
) -> Result<(), String> {
    let raw = expect_slh_ok_payload(resp)?;
    let mut r = PayloadReader::new(raw);
    let sig_len = r.read_u32().map_err(|e| format!("[dotrs] {e}"))? as usize;
    let sig_hash = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    let verified = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if sig_len != exp_sig_len || sig_hash.len() != 32 || verified != exp_verified {
        return Err(format!(
            "SLH-DSA PreHash 検証不一致 (sig_len={sig_len}, verified={verified}, exp={exp_verified})"
        ));
    }
    Ok(())
}

fn verify_slh_live_smoke(
    resp: &FourEnvResponses,
    exp_pk_len: usize,
    exp_sig_len: usize,
) -> Result<(), String> {
    let raw = expect_slh_ok_payload(resp)?;
    let mut r = PayloadReader::new(raw);
    let ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    let pk_len = r.read_u32().map_err(|e| format!("[dotrs] {e}"))? as usize;
    let sig_len = r.read_u32().map_err(|e| format!("[dotrs] {e}"))? as usize;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if !ok || pk_len != exp_pk_len || sig_len != exp_sig_len {
        return Err(format!(
            "SLH-DSA LiveHedgedSmoke 失敗 (ok={ok}, pk={pk_len}, sig={sig_len})"
        ));
    }
    Ok(())
}

fn verify_rfc9909_pem(resp: &FourEnvResponses) -> Result<(), String> {
    let raw = expect_slh_ok_payload(resp)?;
    let mut r = PayloadReader::new(raw);
    let pem = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if pem != RFC9909_PEM_128S.as_bytes() {
        return Err(String::from("RFC 9909 PKCS#8 PEM 再出力が 1B 一致しません"));
    }
    Ok(())
}

fn verify_slh_bool_false(resp: &FourEnvResponses) -> Result<(), String> {
    let raw = expect_slh_ok_payload(resp)?;
    let mut r = PayloadReader::new(raw);
    let ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if ok {
        return Err(String::from("SLH-DSA 不正署名検証が true を返しました"));
    }
    Ok(())
}

fn verify_slh_internal_ok(resp: &FourEnvResponses) -> Result<(), String> {
    let raw = expect_slh_ok_payload(resp)?;
    let mut r = PayloadReader::new(raw);
    let h = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    let ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if h.len() != 32 || !ok {
        return Err(String::from("SLH-DSA sign_internal 検証失敗"));
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    let all_12: [(u8, &str, usize, usize, usize, usize); 12] = [
        (0, "sha2_128s", 48, 32, 64, 7856),
        (1, "sha2_128f", 48, 32, 64, 17088),
        (2, "sha2_192s", 72, 48, 96, 16224),
        (3, "sha2_192f", 72, 48, 96, 35664),
        (4, "sha2_256s", 96, 64, 128, 29792),
        (5, "sha2_256f", 96, 64, 128, 49856),
        (6, "shake_128s", 48, 32, 64, 7856),
        (7, "shake_128f", 48, 32, 64, 17088),
        (8, "shake_192s", 72, 48, 96, 16224),
        (9, "shake_192f", 72, 48, 96, 35664),
        (10, "shake_256s", 96, 64, 128, 29792),
        (11, "shake_256f", 96, 64, 128, 49856),
    ];

    // 1. 全 12 パラメータセット鍵導出 + SPKI/RFC 9909 PKCS#8 DER・PEM 往復 + ACVP KAT 5 種 (12 件)
    for &(code, label, seed_len, pk_len, sk_len, _) in &all_12 {
        let seed = match code {
            0 => concat_hex3(
                "1010A04FBDBBE331EF54E52B4E58BCB0",
                "0A7334AC5998AF386CD155D989D6246C",
                "50DB57E8F03F02B7C670E4611F07C8CF",
            ),
            1 => concat_hex3(
                "E5A7E79DC46B94BDE6CBFFC93ECAD53C",
                "2598A43798E5E2B37CE6554EE2E0B94A",
                "0FE9F62E3BFE273BA8E205BF8B4D8E24",
            ),
            3 => concat_hex3(
                "B27AE7A63B7A295414C67ED07A71DE294CA8B787AB3E7296",
                "FAEF2A73B959DDD85927461B7D55139CDB371FB2392BED80",
                "0DF84829BDDE95A709996F8C9A2A8CF7AF25B8380426CF4A",
            ),
            5 => concat_hex3(
                "C4711BDE138615EA3FB84B813EEF63B512F375956FAC116688F9533128232564",
                "4BA9E6CD1B3EE36C195B76BD61BFAEE3A40D9FCE630ADB99A08306984C59B3F9",
                "B3D367C8B4DF405782060F5B302FE1074A715540A5A44EE0AF79A71CE176E7A0",
            ),
            7 => concat_hex3(
                "F90D489F34B126B49FA16C118464C33A",
                "59BB92C38104A17EC8A779A284F1C881",
                "4DA13165D75C1AB54DE5EF827CD52E57",
            ),
            _ => seq_bytes(code.wrapping_mul(17).wrapping_add(3), seed_len),
        };
        let verifier: fn(&FourEnvResponses) -> Result<(), String> = match code {
            0 => |r| {
                let exp =
                    hex_bytes("50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056");
                verify_key_rt(r, 32, 64, Some(&exp))
            },
            1 => |r| {
                let exp =
                    hex_bytes("0FE9F62E3BFE273BA8E205BF8B4D8E2487BDF348EE063567C9E4F05FBD7BD7A6");
                verify_key_rt(r, 32, 64, Some(&exp))
            },
            2 => |r| verify_key_rt(r, 48, 96, None),
            3 => |r| {
                let exp = hex_bytes(
                    "0DF84829BDDE95A709996F8C9A2A8CF7AF25B8380426CF4A292B3C5F632B9AF915571CBB3C53CC0CE904336242234715",
                );
                verify_key_rt(r, 48, 96, Some(&exp))
            },
            4 => |r| verify_key_rt(r, 64, 128, None),
            5 => |r| {
                let exp = hex_bytes(
                    "B3D367C8B4DF405782060F5B302FE1074A715540A5A44EE0AF79A71CE176E7A0768D3AE1DA73026E447A987DE208FF5561EB27100F23D72C9826D1BC8F33E971",
                );
                verify_key_rt(r, 64, 128, Some(&exp))
            },
            6 => |r| verify_key_rt(r, 32, 64, None),
            7 => |r| {
                let exp =
                    hex_bytes("4DA13165D75C1AB54DE5EF827CD52E57E638B304AFE165140D9FD0934B110563");
                verify_key_rt(r, 32, 64, Some(&exp))
            },
            8 | 9 => |r| verify_key_rt(r, 48, 96, None),
            _ => |r| verify_key_rt(r, 64, 128, None),
        };
        let _ = (pk_len, sk_len);
        reg.add_with_verifier(
            NS,
            KEY_RT_ID,
            format!("slhdsa_{label}_key_roundtrip"),
            CompareMode::Changed,
            format!("SLH-DSA-{label} 鍵導出・DER/PEM往復 (ACVP KAT含む)"),
            move |w| {
                w.write_u8(code);
                w.write_bytes(&seed);
            },
            verifier,
        );
    }

    // 2. IETF RFC 9909 公式 SLH-DSA-SHA2-128s PKCS#8 PEM 1B 往復 (1 件)
    reg.add_with_verifier(
        NS,
        IMPORT_ID,
        "slhdsa_sha2_128s_rfc9909_pem_roundtrip",
        CompareMode::Changed,
        "SLH-DSA-SHA2-128s RFC 9909 PKCS#8 PEM 完全往復",
        move |w| {
            w.write_u8(0);
            w.write_bool(true);
            w.write_u8(6);
            w.write_u8(3);
            w.write_bytes(RFC9909_PEM_128S.as_bytes());
        },
        verify_rfc9909_pem,
    );

    // 3. 全 12 パラメータセット決定論署名＋正常検証＋5 種改ざん/Context 不一致拒否一括 (12 件)
    for &(code, label, seed_len, _, _, sig_len) in &all_12 {
        let seed = seq_bytes(code.wrapping_mul(19).wrapping_add(5), seed_len);
        let verifier: fn(&FourEnvResponses) -> Result<(), String> = match sig_len {
            7856 => |r| verify_det_suite(r, 7856),
            17088 => |r| verify_det_suite(r, 17088),
            16224 => |r| verify_det_suite(r, 16224),
            35664 => |r| verify_det_suite(r, 35664),
            29792 => |r| verify_det_suite(r, 29792),
            _ => |r| verify_det_suite(r, 49856),
        };
        reg.add_with_verifier(
            NS,
            SIGN_DET_ID,
            format!("slhdsa_{label}_det_sign_and_tamper_suite"),
            CompareMode::Changed,
            format!("SLH-DSA-{label} 決定論署名・正常検証・5種改ざん/ctx不一致拒否"),
            move |w| {
                w.write_u8(code);
                w.write_bytes(&seed);
                w.write_bytes(b"dotrs-slhdsa-det-msg");
                w.write_bytes(b"slh-ctx");
                w.write_option(None::<&[u8]>, |lw, b| lw.write_bytes(b));
            },
            verifier,
        );
    }

    register_slhdsa_fast_coverage(reg);
    register_slhdsa_strict_errors(reg);
}

fn register_slhdsa_fast_coverage(reg: &mut SuiteRegistry) {
    // 4. Fast 系境界網羅（0B / 長文 2048B / Context 0B・1B・255B / 明示 opt_rand / sign_internal）
    let s128f = seq_bytes(0x21, 48);
    let long_msg = make_pattern(2048, 0x55);
    let ctx255 = vec![0x33u8; 255];
    for (name, msg, ctx, opt_r) in [
        ("sha2_128f_empty_ctx0", Vec::new(), Vec::new(), None),
        ("sha2_128f_short_ctx1", b"a".to_vec(), b"z".to_vec(), None),
        ("sha2_128f_long_2048_ctx255", long_msg, ctx255, None),
        (
            "sha2_128f_explicit_optrand",
            b"explicit-rand".to_vec(),
            b"r".to_vec(),
            Some(seq_bytes(0x90, 16)),
        ),
    ] {
        let s = s128f.clone();
        reg.add_with_verifier(
            NS,
            SIGN_DET_ID,
            format!("slhdsa_{name}"),
            CompareMode::Changed,
            format!("SLH-DSA {name} 境界検証"),
            move |w| {
                w.write_u8(1);
                w.write_bytes(&s);
                w.write_bytes(&msg);
                w.write_bytes(&ctx);
                w.write_option(opt_r.as_deref(), |lw, b| lw.write_bytes(b));
            },
            |r| verify_det_suite(r, 17088),
        );
    }

    // sign_internal (SHA2-128f & SHAKE-128f)
    for (code, label) in [(1u8, "sha2_128f"), (7u8, "shake_128f")] {
        let s = seq_bytes(code.wrapping_add(0x41), 48);
        let addrnd = seq_bytes(0x77, 16);
        reg.add_with_verifier(
            NS,
            SIGN_INT_ID,
            format!("slhdsa_{label}_sign_internal"),
            CompareMode::Changed,
            format!("SLH-DSA-{label} sign_internal 3環境一致"),
            move |w| {
                w.write_u8(code);
                w.write_bytes(&s);
                w.write_bytes(b"\x00\x00internal-m-prime");
                w.write_bytes(&addrnd);
            },
            verify_slh_internal_ok,
        );
    }

    // 5. HashSLH-DSA PreHash 全 8 OID (SHA2-128f 全 8 種 + SHAKE-128f 全 8 種 + 192f/256f 代表 = 18 件)
    let ph_msg = b"hash-slh-dsa-payload";
    let ph_ctx = b"ph-slh";
    for (code, label, sig_len) in [
        (1u8, "sha2_128f", 17088usize),
        (7u8, "shake_128f", 17088usize),
    ] {
        let s = seq_bytes(code.wrapping_add(0x11), 48);
        for ph in PqcPreHashAlgorithm::ALL {
            let sc = s.clone();
            let oid = ph.oid_str();
            let digest = ph.hash_message(ph_msg).to_vec();
            let ph_name = ph.name().to_ascii_lowercase().replace('-', "_");
            let _ = sig_len;
            reg.add_with_verifier(
                NS,
                PREHASH_ID,
                format!("slhdsa_{label}_prehash_{ph_name}"),
                CompareMode::Changed,
                format!("HashSLH-DSA-{label} ({}) 3環境一致", ph.name()),
                move |w| {
                    w.write_u8(code);
                    w.write_bytes(&sc);
                    w.write_str(oid);
                    w.write_bytes(&digest);
                    w.write_bytes(ph_ctx);
                    w.write_str(oid);
                    w.write_bool(false);
                },
                |r| verify_prehash_result(r, 17088, true),
            );
        }
    }
    for (code, label, seed_len, verifier) in [
        (
            3u8,
            "sha2_192f",
            72usize,
            (|r| verify_prehash_result(r, 35664, true))
                as fn(&FourEnvResponses) -> Result<(), String>,
        ),
        (5u8, "sha2_256f", 96usize, |r| {
            verify_prehash_result(r, 49856, true)
        }),
    ] {
        let s = seq_bytes(code.wrapping_add(0x22), seed_len);
        let digest = PqcPreHashAlgorithm::Sha3_256.hash_message(ph_msg).to_vec();
        reg.add_with_verifier(
            NS,
            PREHASH_ID,
            format!("slhdsa_{label}_prehash_sha3_256"),
            CompareMode::Changed,
            format!("HashSLH-DSA-{label} (SHA3-256) 3環境一致"),
            move |w| {
                w.write_u8(code);
                w.write_bytes(&s);
                w.write_str("2.16.840.1.101.3.4.2.8");
                w.write_bytes(&digest);
                w.write_bytes(ph_ctx);
                w.write_str("2.16.840.1.101.3.4.2.8");
                w.write_bool(false);
            },
            verifier,
        );
    }

    // ドメイン分離 (PreHash -> Pure) & 異種 PreHash OID -> false (2 件)
    let d256 = PqcPreHashAlgorithm::Sha256.hash_message(ph_msg).to_vec();
    let s_d1 = s128f.clone();
    let d1 = d256.clone();
    reg.add_with_verifier(
        NS,
        PREHASH_ID,
        "slhdsa_sha2_128f_prehash_as_pure_false",
        CompareMode::Changed,
        "HashSLH-DSA 署名を Pure 検証 -> false",
        move |w| {
            w.write_u8(1);
            w.write_bytes(&s_d1);
            w.write_str("2.16.840.1.101.3.4.2.1");
            w.write_bytes(&d1);
            w.write_bytes(ph_ctx);
            w.write_str("2.16.840.1.101.3.4.2.1");
            w.write_bool(true);
        },
        |r| verify_prehash_result(r, 17088, false),
    );
    let s_d2 = s128f;
    reg.add_with_verifier(
        NS,
        PREHASH_ID,
        "slhdsa_sha2_128f_prehash_wrong_oid_false",
        CompareMode::Changed,
        "HashSLH-DSA SHA-256 署名を SHA3-256 OID 検証 -> false",
        move |w| {
            w.write_u8(1);
            w.write_bytes(&s_d2);
            w.write_str("2.16.840.1.101.3.4.2.1");
            w.write_bytes(&d256);
            w.write_bytes(ph_ctx);
            w.write_str("2.16.840.1.101.3.4.2.8");
            w.write_bool(false);
        },
        |r| verify_prehash_result(r, 17088, false),
    );

    // 6. Fast 系全 6 種ライブ鍵生成 + Hedged / Context / PreHash スモーク (6 件)
    for (code, label, verifier) in [
        (
            1u8,
            "sha2_128f",
            (|r| verify_slh_live_smoke(r, 32, 17088))
                as fn(&FourEnvResponses) -> Result<(), String>,
        ),
        (3u8, "sha2_192f", |r| verify_slh_live_smoke(r, 48, 35664)),
        (5u8, "sha2_256f", |r| verify_slh_live_smoke(r, 64, 49856)),
        (7u8, "shake_128f", |r| verify_slh_live_smoke(r, 32, 17088)),
        (9u8, "shake_192f", |r| verify_slh_live_smoke(r, 48, 35664)),
        (11u8, "shake_256f", |r| verify_slh_live_smoke(r, 64, 49856)),
    ] {
        reg.add_with_verifier(
            NS,
            LIVE_ID,
            format!("slhdsa_{label}_live_hedged_smoke"),
            CompareMode::Changed,
            format!("SLH-DSA-{label} ライブ鍵生成＋Hedged/Context/PreHash 往復"),
            move |w| w.write_u8(code),
            verifier,
        );
    }
}

fn register_slhdsa_strict_errors(reg: &mut SuiteRegistry) {
    // 1. Fast 系全 6 種 + 128s の PK.root 1bit 改ざん秘密鍵インポート拒否 (7 件)
    for (code, label, alg_enum, seed_len) in [
        (0u8, "sha2_128s", SlhDsaAlgorithm::SlhDsaSha2_128s, 48usize),
        (1, "sha2_128f", SlhDsaAlgorithm::SlhDsaSha2_128f, 48),
        (3, "sha2_192f", SlhDsaAlgorithm::SlhDsaSha2_192f, 72),
        (5, "sha2_256f", SlhDsaAlgorithm::SlhDsaSha2_256f, 96),
        (7, "shake_128f", SlhDsaAlgorithm::SlhDsaShake128f, 48),
        (9, "shake_192f", SlhDsaAlgorithm::SlhDsaShake192f, 72),
        (11, "shake_256f", SlhDsaAlgorithm::SlhDsaShake256f, 96),
    ] {
        let seed = seq_bytes(code.wrapping_add(0x31), seed_len);
        let Ok(key) = SlhDsa::import_private_seed(alg_enum, &seed) else {
            continue;
        };
        let Ok(sk) = key.export_secret_key() else {
            continue;
        };
        let mut bad_sk = sk.to_vec();
        let last = bad_sk.len().saturating_sub(1);
        if let Some(s) = bad_sk.get_mut(last) {
            *s ^= 0x01;
        }
        reg.add_with_verifier(
            NS,
            IMPORT_ID,
            format!("slhdsa_{label}_err_corrupted_pk_root"),
            CompareMode::Changed,
            format!("SLH-DSA-{label} 秘密鍵 PK.root 1bit破損拒否"),
            move |w| {
                w.write_u8(code);
                w.write_bool(true);
                w.write_u8(2);
                w.write_u8(0);
                w.write_bytes(&bad_sk);
            },
            verify_changed_all_err,
        );
    }

    // 2. 代表鍵 SHA2-128f による context 256B / 不正長 / 公開鍵署名 / NULL DER / 異種 OID / 不正 PEM
    let seed = seq_bytes(0x51, 48);
    let Ok(key128f) = SlhDsa::import_private_seed(SlhDsaAlgorithm::SlhDsaSha2_128f, &seed) else {
        return;
    };
    let pk = key128f.export_public_key();
    let Ok(sk) = key128f.export_secret_key() else {
        return;
    };
    let sk_vec = sk.to_vec();
    let ctx256 = vec![0x11u8; 256];

    let sk_c1 = sk_vec.clone();
    let c256_1 = ctx256.clone();
    reg.add_with_verifier(
        NS,
        SIGN_DATA_ID,
        "slhdsa_err_sign_ctx_256b",
        CompareMode::Changed,
        "SLH-DSA SignData context 256B 超過拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(1);
            w.write_bytes(&sk_c1);
            w.write_bytes(b"msg");
            w.write_bytes(&c256_1);
        },
        verify_changed_all_err,
    );
    let pk_c1 = pk.clone();
    reg.add_with_verifier(
        NS,
        VERIFY_DATA_ID,
        "slhdsa_err_verify_ctx_256b",
        CompareMode::Changed,
        "SLH-DSA VerifyData context 256B 超過拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes(&pk_c1);
            w.write_bytes(b"msg");
            w.write_bytes(&ctx256);
            w.write_bytes(&vec![0u8; 17088]);
        },
        verify_changed_all_err,
    );
    let pk_c2 = pk.clone();
    reg.add_with_verifier(
        NS,
        SIGN_DATA_ID,
        "slhdsa_err_pub_only_sign",
        CompareMode::Changed,
        "SLH-DSA 公開鍵のみでの SignData 拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes(&pk_c2);
            w.write_bytes(b"msg");
            w.write_bytes(&[]);
        },
        verify_changed_all_err,
    );
    let pk_c3 = pk.clone();
    reg.add_with_verifier(
        NS,
        VERIFY_DATA_ID,
        "slhdsa_verify_short_sig_false",
        CompareMode::Changed,
        "SLH-DSA 短すぎる署名検証 false",
        move |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes(&pk_c3);
            w.write_bytes(b"msg");
            w.write_bytes(&[]);
            w.write_bytes(&vec![0u8; 17087]);
        },
        verify_slh_bool_false,
    );

    // 不正 PreHash 長 & 不正 addrnd 長
    let s_ph_err = seed.clone();
    reg.add_with_verifier(
        NS,
        PREHASH_ID,
        "slhdsa_err_prehash_bad_len",
        CompareMode::Changed,
        "SLH-DSA PreHash ダイジェスト長不一致拒否",
        move |w| {
            w.write_u8(1);
            w.write_bytes(&s_ph_err);
            w.write_str("2.16.840.1.101.3.4.2.1");
            w.write_bytes(&[0u8; 31]);
            w.write_bytes(&[]);
            w.write_str("2.16.840.1.101.3.4.2.1");
            w.write_bool(false);
        },
        verify_changed_all_err,
    );
    let s_ar_err = seed;
    reg.add_with_verifier(
        NS,
        SIGN_INT_ID,
        "slhdsa_err_addrnd_bad_len",
        CompareMode::Changed,
        "SLH-DSA sign_internal addrnd 長不一致拒否",
        move |w| {
            w.write_u8(1);
            w.write_bytes(&s_ar_err);
            w.write_bytes(b"\x00\x00msg");
            w.write_bytes(&[0u8; 15]);
        },
        verify_changed_all_err,
    );

    // 不正シード長 / 公開鍵長 / 秘密鍵長
    for (fmt, payload, suffix, desc) in [
        (0u8, vec![0u8; 47], "err_seed_47b", "不正シード長 47B 拒否"),
        (1, vec![0u8; 31], "err_pk_31b", "不正公開鍵長 31B 拒否"),
        (2, vec![0u8; 63], "err_sk_63b", "不正秘密鍵長 63B 拒否"),
    ] {
        reg.add_with_verifier(
            NS,
            IMPORT_ID,
            format!("slhdsa_{suffix}"),
            CompareMode::Changed,
            format!("SLH-DSA {desc}"),
            move |w| {
                w.write_u8(1);
                w.write_bool(true);
                w.write_u8(fmt);
                w.write_u8(0);
                w.write_bytes(&payload);
            },
            verify_changed_all_err,
        );
    }

    // NULL パラメータ SPKI / PKCS#8・PKCS#8 v2 不一致・異種 OID (ML-KEM / ML-DSA)・不正 PEM ラベル
    let spki_null = build_spki_with_null_param(OID_SLH_SHA2_128F, &pk);
    let p8_null = build_pkcs8_with_null_param(OID_SLH_SHA2_128F, &sk_vec);
    let mut wrong_pk = pk;
    if let Some(b) = wrong_pk.get_mut(0) {
        *b ^= 0x01;
    }
    let p8_v2_bad = build_pkcs8_v2_mismatched_pub(OID_SLH_SHA2_128F, &sk_vec, &wrong_pk);
    let kem_spki = MLKem::import_private_seed(MLKemAlgorithm::MLKem512, &[1u8; 64])
        .map(|k| k.to_spki_der())
        .unwrap_or_default();
    let dsa_p8 = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa44, &[1u8; 32])
        .and_then(|d| d.to_pkcs8_der().map(|z| z.to_vec()))
        .unwrap_or_default();

    for (fmt, payload, suffix, desc) in [
        (
            3u8,
            spki_null,
            "err_spki_null_param",
            "SPKI NULL パラメータ拒否",
        ),
        (
            5,
            p8_null,
            "err_pkcs8_null_param",
            "PKCS#8 NULL パラメータ拒否",
        ),
        (
            5,
            p8_v2_bad,
            "err_pkcs8_v2_pub_mismatch",
            "PKCS#8 v2 公開鍵不一致拒否",
        ),
        (
            3,
            kem_spki,
            "err_cross_oid_mlkem_spki",
            "異種 OID (ML-KEM SPKI) 拒否",
        ),
        (
            5,
            dsa_p8,
            "err_cross_oid_mldsa_pkcs8",
            "異種 OID (ML-DSA PKCS#8) 拒否",
        ),
        (
            7,
            b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n".to_vec(),
            "err_bad_pem_label",
            "不正 PEM ラベル拒否",
        ),
    ] {
        reg.add_with_verifier(
            NS,
            IMPORT_ID,
            format!("slhdsa_{suffix}"),
            CompareMode::Changed,
            format!("SLH-DSA {desc}"),
            move |w| {
                w.write_u8(1);
                w.write_bool(false);
                w.write_u8(fmt);
                w.write_u8(0);
                w.write_bytes(&payload);
            },
            verify_changed_all_err,
        );
    }
}
