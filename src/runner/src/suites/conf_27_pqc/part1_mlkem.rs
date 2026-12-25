use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{
    MLDsa, MLDsaAlgorithm, MLKem, MLKemAlgorithm, Sha3_256,
};
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};

use super::{
    NS, OID_MLKEM_768, build_pkcs8_v2_mismatched_pub, build_pkcs8_with_null_param,
    build_spki_with_null_param, build_tlv, expect_ok_outcome, hex_bytes, read_single_bytes,
    seq_bytes,
};

const CAP_ID: &str = "System.Security.Cryptography.Pqc.Capabilities";
const DERIVE_ID: &str = "System.Security.Cryptography.MLKem.DeriveAndExport";
const IMPORT_ID: &str = "System.Security.Cryptography.MLKem.ImportAndInspect";
const PROD_BOTH_ID: &str = "System.Security.Cryptography.MLKem.ProducePkcs8Both";
const PROD_ENC_ID: &str = "System.Security.Cryptography.MLKem.ProduceEncapsulate";
const PROD_ENC_DET_ID: &str = "System.Security.Cryptography.MLKem.ProduceEncapsulateDeterministic";
const DECAPS_CMP_ID: &str = "System.Security.Cryptography.MLKem.DecapsulateAndCompare";
const DECAPS_RAW_ID: &str = "System.Security.Cryptography.MLKem.DecapsulateRaw";
const LIVE_ID: &str = "System.Security.Cryptography.MLKem.LiveSmoke";

fn verify_pqc_capabilities(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] Capabilities 応答欠落"))?;
    let o_out = expect_ok_outcome("csharp", orig)?;
    let mut or = PayloadReader::new(&o_out.payload);
    for _ in 0..12 {
        let _ = or.read_bool().map_err(|e| format!("[csharp] {e}"))?;
    }
    or.ensure_exhausted().map_err(|e| format!("[csharp] {e}"))?;

    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_outcome(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        for idx in 0..12 {
            let flag = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
            if !flag {
                return Err(format!("[{env}] PQC capability[{idx}] が false でした"));
            }
        }
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    }
    Ok(())
}

fn verify_mlkem512_ek_kat(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o = read_single_bytes("csharp", expect_ok_outcome("csharp", orig)?)?;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let b = read_single_bytes(env, expect_ok_outcome(env, res)?)?;
        if b != o {
            return Err(format!("[{env}] csharp との ek 不一致"));
        }
    }
    let exp_head = hex_bytes("91AB1051A3CB98E66D481B6A48603A9266694846BFF31B283111860278AFA9DB");
    let exp_tail = hex_bytes("A009D8D2A84E02BC566A363EFF4A4475");
    let exp_h_ek = hex_bytes("3329395D74E475730F9D0B434E66847A599C5EACF3414D87829D531DC0557F57");
    let h_ek = Sha3_256::hash(&o);
    if o.len() != 800
        || o.get(..32) != Some(exp_head.as_slice())
        || o.get(o.len().saturating_sub(16)..) != Some(exp_tail.as_slice())
        || h_ek.as_slice() != exp_h_ek.as_slice()
    {
        return Err(String::from("ML-KEM-512 FIPS 203 / .NET 11 ek KAT 不一致"));
    }
    Ok(())
}

fn verify_decaps_match(resp: &FourEnvResponses) -> Result<(), String> {
    verify_decaps_expect(resp, true)
}

fn verify_implicit_reject(resp: &FourEnvResponses) -> Result<(), String> {
    verify_decaps_expect(resp, false)
}

fn verify_decaps_expect(resp: &FourEnvResponses, expected_eq: bool) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let mut base_ss: Option<Vec<u8>> = None;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_outcome(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let ss = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        let eq = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if ss.len() != 32 {
            return Err(format!(
                "[{env}] 共有秘密長が 32B ではありません: {}",
                ss.len()
            ));
        }
        if eq != expected_eq {
            return Err(format!(
                "[{env}] 共有秘密一致判定が期待値と異なります: actual={eq}, expected={expected_eq}"
            ));
        }
        match base_ss {
            None => base_ss = Some(ss.to_vec()),
            Some(ref b) if b.as_slice() != ss => {
                return Err(format!("[{env}] 4 環境間でデカプセル化 32B 鍵が不一致"));
            }
            _ => {}
        }
    }
    Ok(())
}

fn verify_live_smoke(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let mut base: Option<(u32, u32, u32)> = None;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_outcome(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let ek_len = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let ct_len = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let ss_len = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !ok || ss_len != 32 {
            return Err(format!("[{env}] ML-KEM LiveSmoke 失敗"));
        }
        match base {
            None => base = Some((ek_len, ct_len, ss_len)),
            Some(b) if b != (ek_len, ct_len, ss_len) => {
                return Err(format!("[{env}] サイズ不一致"));
            }
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    // 1. Capabilities 動的プローブ (1 件)
    reg.add_with_verifier(
        NS,
        CAP_ID,
        "pqc_capabilities_probe",
        CompareMode::OsSpecific,
        "ホスト .NET 11 の MLKem / MLDsa (Mu・PreHash 8種) / SlhDsa IsSupported 動的プローブ",
        |_| {},
        verify_pqc_capabilities,
    );

    let algs = [
        (0u8, "mlkem512", MLKemAlgorithm::MLKem512),
        (1u8, "mlkem768", MLKemAlgorithm::MLKem768),
        (2u8, "mlkem1024", MLKemAlgorithm::MLKem1024),
    ];
    let export_fmts = [
        (0u8, "ek"),
        (1u8, "dk"),
        (2u8, "private_seed"),
        (3u8, "spki_der"),
        (4u8, "spki_pem"),
        (5u8, "pkcs8_seed_der"),
        (6u8, "pkcs8_seed_pem"),
        (7u8, "pkcs8_expanded_der"),
        (8u8, "pkcs8_expanded_pem"),
    ];

    // 2. 全 3 セット × 9 鍵形式 1 バイト完全一致 (27 件)
    for &(alg_code, label, _) in &algs {
        let seed = if alg_code == 0 {
            seq_bytes(1, 64)
        } else {
            seq_bytes(alg_code.wrapping_mul(17).wrapping_add(5), 64)
        };
        for &(fmt, fmt_name) in &export_fmts {
            let s = seed.clone();
            if alg_code == 0 && fmt == 0 {
                reg.add_with_verifier(
                    NS,
                    DERIVE_ID,
                    format!("{label}_export_{fmt_name}_kat"),
                    CompareMode::Exact,
                    format!("{label} シード導出 {fmt_name} 4環境完全一致＋FIPS 203 KAT"),
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_bytes(&s);
                        w.write_u8(fmt);
                    },
                    verify_mlkem512_ek_kat,
                );
            } else {
                reg.add(
                    NS,
                    DERIVE_ID,
                    format!("{label}_export_{fmt_name}"),
                    CompareMode::Exact,
                    format!("{label} シード導出 {fmt_name} 4環境 1B 完全一致"),
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_bytes(&s);
                        w.write_u8(fmt);
                    },
                );
            }
        }
    }

    register_mlkem_cross_and_errors(reg, &algs);
}

fn register_mlkem_cross_and_errors(
    reg: &mut SuiteRegistry,
    algs: &[(u8, &str, MLKemAlgorithm); 3],
) {
    for &(alg_code, label, alg_enum) in algs {
        let seed = seq_bytes(alg_code.wrapping_mul(23).wrapping_add(1), 64);
        let Ok(kem) = MLKem::import_private_seed(alg_enum, &seed) else {
            continue;
        };
        let ek = kem.export_encapsulation_key();
        let Ok(dk) = kem.export_decapsulation_key() else {
            continue;
        };
        let dk_vec = dk.to_vec();
        let Ok(p8_both_der) = kem.to_pkcs8_both_der() else {
            continue;
        };
        let p8_both_vec = p8_both_der.to_vec();

        // 3. .NET 11 出力 → 4 環境インポート (raw ek/dk, SPKI DER/PEM, PKCS#8 seed/expanded) (18 件)
        for &(prod_fmt, imp_fmt, action, imp_label) in &[
            (0u8, 0u8, 0u8, "import_raw_ek"),
            (1, 1, 3, "import_raw_dk_to_expanded_pkcs8"),
            (3, 2, 0, "import_spki_der"),
            (4, 6, 0, "import_from_pem_spki"),
            (5, 4, 2, "import_pkcs8_seed_keep_seed"),
            (8, 6, 1, "import_from_pem_pkcs8_expanded"),
        ] {
            let s = seed.clone();
            reg.add_cross_orig_to_dotrs(
                NS,
                IMPORT_ID,
                format!("{label}_{imp_label}"),
                CompareMode::Exact,
                format!("{label} .NET 11 出力→4環境インポート検証 ({imp_label})"),
                DERIVE_ID,
                move |w| {
                    w.write_u8(alg_code);
                    w.write_bytes(&s);
                    w.write_u8(prod_fmt);
                },
                move |w| {
                    w.write_u8(alg_code);
                    w.write_bool(true);
                    w.write_u8(imp_fmt);
                    w.write_u8(action);
                },
                None,
                None,
            );
        }

        // 4. dotrs 生成 PKCS#8 `both` → 4 環境インポート・シード保持確認 (3 件)
        let s_both = seed.clone();
        reg.add_cross_dotrs_to_orig(
            NS,
            IMPORT_ID,
            format!("{label}_import_pkcs8_both_choice"),
            CompareMode::Exact,
            format!("{label} dotrs PKCS#8 both 形式→4環境インポート・シード保持一致"),
            PROD_BOTH_ID,
            move |w| {
                w.write_u8(alg_code);
                w.write_bytes(&s_both);
            },
            move |w| {
                w.write_u8(alg_code);
                w.write_bool(true);
                w.write_u8(4);
                w.write_u8(2);
            },
            ProduceDeterminism::ByteIdentical,
            None,
            None,
        );

        // 5. .NET 11 Encapsulate → 4 環境 Decapsulate (seed / raw_dk / pkcs8_both × 3 = 9 件)
        for (k_fmt, k_bytes, k_label) in [
            (0u8, seed.clone(), "by_seed"),
            (1u8, dk_vec.clone(), "by_raw_dk"),
            (2u8, p8_both_vec.clone(), "by_pkcs8_both"),
        ] {
            let ek_p = ek.clone();
            reg.add_cross_orig_to_dotrs(
                NS,
                DECAPS_CMP_ID,
                format!("{label}_dotnet_encaps_to_4env_{k_label}"),
                CompareMode::Exact,
                format!("{label} .NET 11 Encapsulate → 4環境 Decapsulate ({k_label})"),
                PROD_ENC_ID,
                move |w| {
                    w.write_u8(alg_code);
                    w.write_bytes(&ek_p);
                },
                move |w| {
                    w.write_u8(alg_code);
                    w.write_u8(k_fmt);
                    w.write_bytes(&k_bytes);
                },
                None,
                Some(verify_decaps_match),
            );
        }

        // 6. dotrs 決定論 Encapsulate → 4 環境 Decapsulate (2 乱数 × 3 = 6 件)
        for (m_seed, m_label) in [(0x42u8, "m1"), (0xBDu8, "m2")] {
            let m = seq_bytes(m_seed, 32);
            let ek_p = ek.clone();
            let s_c = seed.clone();
            reg.add_cross_dotrs_to_orig(
                NS,
                DECAPS_CMP_ID,
                format!("{label}_dotrs_det_encaps_to_4env_{m_label}"),
                CompareMode::Exact,
                format!("{label} dotrs encapsulate_deterministic ({m_label}) → 4環境 Decapsulate"),
                PROD_ENC_DET_ID,
                move |w| {
                    w.write_u8(alg_code);
                    w.write_bytes(&ek_p);
                    w.write_bytes(&m);
                    w.write_u8(0);
                },
                move |w| {
                    w.write_u8(alg_code);
                    w.write_u8(0);
                    w.write_bytes(&s_c);
                },
                ProduceDeterminism::ByteIdentical,
                None,
                Some(verify_decaps_match),
            );
        }

        // 7. 暗号文改ざん時の暗黙拒否 K_bar = Shake256_32(z || c) 4 環境 1B 完全一致 (9 件)
        for (tamper_mode, t_label) in [(1u8, "head"), (2u8, "mid"), (3u8, "tail")] {
            let m = seq_bytes(0x77, 32);
            let ek_p = ek.clone();
            let s_c = seed.clone();
            reg.add_cross_dotrs_to_orig(
                NS,
                DECAPS_CMP_ID,
                format!("{label}_implicit_reject_tamper_{t_label}"),
                CompareMode::Exact,
                format!("{label} 暗号文 {t_label} 1bit改ざん時の暗黙拒否 K_bar 4環境一致"),
                PROD_ENC_DET_ID,
                move |w| {
                    w.write_u8(alg_code);
                    w.write_bytes(&ek_p);
                    w.write_bytes(&m);
                    w.write_u8(tamper_mode);
                },
                move |w| {
                    w.write_u8(alg_code);
                    w.write_u8(0);
                    w.write_bytes(&s_c);
                },
                ProduceDeterminism::ByteIdentical,
                None,
                Some(verify_implicit_reject),
            );
        }

        // 8. ライブ CSPRNG GenerateKey + Encapsulate + Decapsulate スモーク (3 件)
        reg.add_with_verifier(
            NS,
            LIVE_ID,
            format!("{label}_live_keygen_encaps_decaps"),
            CompareMode::Exact,
            format!("{label} ライブ鍵生成＋Encapsulate/Decapsulate 往復"),
            move |w| w.write_u8(alg_code),
            verify_live_smoke,
        );

        // 9. 各アルゴリズムの §7.3 H(ek) 破損秘密鍵 & PKCS#8 both 不一致拒否 (6 件)
        let mut bad_dk = dk_vec;
        let h_pos = bad_dk.len().saturating_sub(40);
        if let Some(slot) = bad_dk.get_mut(h_pos) {
            *slot ^= 0x80;
        }
        reg.add(
            NS,
            IMPORT_ID,
            format!("{label}_err_dk_corrupted_h_ek"),
            CompareMode::Error,
            format!("{label} FIPS 203 §7.3 H(ek) 1bit破損秘密鍵拒否"),
            move |w| {
                w.write_u8(alg_code);
                w.write_bool(true);
                w.write_u8(1);
                w.write_u8(0);
                w.write_bytes(&bad_dk);
            },
        );

        let mut bad_both = p8_both_vec;
        let last_b = bad_both.len().saturating_sub(1);
        if let Some(slot) = bad_both.get_mut(last_b) {
            *slot ^= 0x01;
        }
        reg.add(
            NS,
            IMPORT_ID,
            format!("{label}_err_pkcs8_both_mismatch"),
            CompareMode::Error,
            format!("{label} PKCS#8 both seed/expandedKey 不整合拒否"),
            move |w| {
                w.write_u8(alg_code);
                w.write_bool(true);
                w.write_u8(4);
                w.write_u8(0);
                w.write_bytes(&bad_both);
            },
        );
    }

    // .NET 11.0.1 実機 Encapsulate 暗号文 KAT クロス復号 (1 件)
    let kat_seed = seq_bytes(1, 64);
    let kat_ct = hex_bytes(
        "DC6F0AF20EF240822FFAD9B47FA982FF174E2F8454B9931BD02DB091572D460FA110E19341AADDF53F42D9B20DA0C74451E7988F4565F7F4CDA3F4CB26A97105AAA8A0CB69A4474BAB54EF187532E3DD4D2D0ADA45B1B408F537211E994D439ADB18C484CDBF8AF319FFF9EE43949CB1FBBFA347CC4167681F6A944C2357B79A8D935341F9010E80171AC150F8A42E071132B298BCAF4E39FB0944326AB6EED2A1A954244E664F23D1E04B029678F562188A8B301DD594F857EBC93D3E371027F05FA059C35DF71E7CE927E0817E431A0C71918B1E99FFEEEA1F147B3353F3751F555C3D1D079DE96AFC62173F0D3A3E31E35B07D1C1A53CF25D01795CF1976DD011B46394245141FCED6BC415989524FCA650574BDE7B26CD619C1538D75BAA85FA708F22A1EBF6EBD517392C6E1AED86D988EA3FFD8326F3C1D94CF050162C2AA05C0525BEF29451068CD0F6EC806069ACD85CB4DD99EE25BFEEC386B94DB91C9DA505655792FB0E387915B82E052A05C3B4BC3DA3F7A1D887DCC367C2860C60AD0BB5129DD2A2502D1BDA1EB322F327A3276AAB135E3FDB483C05A36F25D1591DBE75B079476947E1A4C9E0854338FCF1C79E0530B029007205AE56F87014BE0CDB339C6696ED7CB6F4A77E9B75A900472B0C5D8FCA2DF7AFC599A7B47BEB9EE1AA4F0B89D8B6AD58A923172DFF29528F098F9BCDECDF58EA8B337FE58D1D5CF797ECF6FE2083837D64F4072CE26834A7898B267204A65A7E244B42F19F664B315B81BC28898F2207B9DB1E6F3785A6EEC939B8B79E31775A0A0264474B728AE7FC4DBBC70AFE7B72245E63C8E45C09A9FA0CC5C77B924A19081E79E39D11C8C6DBA1588226B57B98B1D29AEB63DB8D8496831E17F6A6E305AB48A0606F1C740E190EBE67D65FC18A7EF528056BFCCDFE39D523C709E2292229AA4A2C698824890EF8F6E7688150037537B8226669A262D25ADED0B8DA76D9010A5DDED283A8D6E7220646AF070A51D8A75E64EF208BBC76937ADC74A6407D5E4AE2A29A157769EF5BF5857EBFB5A1B8043A905EC192D8A360A4A15D0A027221B1CB232FCB",
    );
    let kat_ss = hex_bytes("8AA03389268E209F283F4DBE57602595CC639FFBDEFE24152E343B436CE1D00D");
    reg.add_with_verifier(
        NS,
        DECAPS_CMP_ID,
        "mlkem512_dotnet11_official_ct_kat",
        CompareMode::Exact,
        "ML-KEM-512 .NET 11.0.1 実機暗号文 KAT の 4環境復号完全一致",
        move |w| {
            w.write_u8(0);
            w.write_u8(0);
            w.write_bytes(&kat_seed);
            w.write_bytes(&kat_ct);
            w.write_bytes(&kat_ss);
        },
        verify_decaps_match,
    );

    register_mlkem_strict_errors(reg);
}

fn register_mlkem_strict_errors(reg: &mut SuiteRegistry) {
    let seed768 = seq_bytes(0x33, 64);
    let Ok(kem768) = MLKem::import_private_seed(MLKemAlgorithm::MLKem768, &seed768) else {
        return;
    };
    let ek768 = kem768.export_encapsulation_key();
    let Ok(dk768) = kem768.export_decapsulation_key() else {
        return;
    };
    let dk768_vec = dk768.to_vec();
    let Ok((ct768, _)) = kem768.encapsulate_deterministic(&[0x11u8; 32]) else {
        return;
    };
    let Ok(p8_768) = kem768.to_pkcs8_der() else {
        return;
    };

    for &slen in &[0usize, 63, 65] {
        reg.add(
            NS,
            DERIVE_ID,
            format!("mlkem_err_seed_len_{slen}"),
            CompareMode::Error,
            format!("ML-KEM 不正秘密シード長 {slen}B 拒否"),
            move |w| {
                w.write_u8(0);
                w.write_bytes(&vec![0xAAu8; slen]);
                w.write_u8(0);
            },
        );
    }

    for (alg_code, bad_ek_len, tag) in [
        (0u8, 0usize, "512_ek_empty"),
        (0, 799, "512_ek_minus1"),
        (1, 1185, "768_ek_plus1"),
        (2, 1567, "1024_ek_minus1"),
    ] {
        reg.add(
            NS,
            IMPORT_ID,
            format!("mlkem_err_{tag}"),
            CompareMode::Error,
            format!("ML-KEM 不正公開鍵長 ({tag}) 拒否"),
            move |w| {
                w.write_u8(alg_code);
                w.write_bool(true);
                w.write_u8(0);
                w.write_u8(0);
                w.write_bytes(&vec![0u8; bad_ek_len]);
            },
        );
    }
    for (alg_code, bad_dk_len, tag) in [
        (0u8, 0usize, "512_dk_empty"),
        (1, 2399, "768_dk_minus1"),
        (2, 3169, "1024_dk_plus1"),
    ] {
        reg.add(
            NS,
            IMPORT_ID,
            format!("mlkem_err_{tag}"),
            CompareMode::Error,
            format!("ML-KEM 不正秘密鍵長 ({tag}) 拒否"),
            move |w| {
                w.write_u8(alg_code);
                w.write_bool(true);
                w.write_u8(1);
                w.write_u8(0);
                w.write_bytes(&vec![0u8; bad_dk_len]);
            },
        );
    }
    for (bad_ct_len, tag) in [
        (0usize, "ct_empty"),
        (1087, "ct_minus1"),
        (1089, "ct_plus1"),
    ] {
        let s = seed768.clone();
        reg.add(
            NS,
            DECAPS_RAW_ID,
            format!("mlkem768_err_{tag}"),
            CompareMode::Error,
            format!("ML-KEM-768 不正暗号文長 ({tag}) 拒否"),
            move |w| {
                w.write_u8(1);
                w.write_u8(0);
                w.write_bytes(&s);
                w.write_bytes(&vec![0u8; bad_ct_len]);
            },
        );
    }

    // §7.2 モジュラス違反公開鍵 (3329 = 0xD01, 4095 = 0xFFF, SPKI 経由)
    let mut ek_3329 = ek768.clone();
    if let Some(b0) = ek_3329.get_mut(0) {
        *b0 = 0x01;
    }
    if let Some(b1) = ek_3329.get_mut(1) {
        *b1 = (*b1 & 0xF0) | 0x0D;
    }
    let ek_3329_spki = {
        let alg_seq = build_tlv(0x30, &build_tlv(0x06, OID_MLKEM_768));
        let mut bs = Vec::with_capacity(ek_3329.len().saturating_add(1));
        bs.push(0x00);
        bs.extend_from_slice(&ek_3329);
        let bs_tlv = build_tlv(0x03, &bs);
        let mut v = alg_seq;
        v.extend_from_slice(&bs_tlv);
        build_tlv(0x30, &v)
    };
    let mut ek_4095 = ek768.clone();
    let tail_pos = ek_4095.len().saturating_sub(36);
    if let Some(b0) = ek_4095.get_mut(tail_pos) {
        *b0 = 0xFF;
    }
    if let Some(b1) = ek_4095.get_mut(tail_pos.saturating_add(1)) {
        *b1 |= 0x0F;
    }
    for (fmt, payload, name, desc) in [
        (
            0u8,
            ek_3329,
            "err_ek_coeff_3329",
            "§7.2 係数 3329 公開鍵拒否",
        ),
        (0, ek_4095, "err_ek_coeff_4095", "§7.2 係数 4095 公開鍵拒否"),
        (
            2,
            ek_3329_spki,
            "err_spki_coeff_3329",
            "SPKI 内 §7.2 係数 3329 拒否",
        ),
    ] {
        reg.add(
            NS,
            IMPORT_ID,
            format!("mlkem768_{name}"),
            CompareMode::Error,
            format!("ML-KEM-768 {desc}"),
            move |w| {
                w.write_u8(1);
                w.write_bool(true);
                w.write_u8(fmt);
                w.write_u8(0);
                w.write_bytes(&payload);
            },
        );
    }

    let ek_pub = ek768.clone();
    reg.add(
        NS,
        DECAPS_RAW_ID,
        "mlkem768_err_pub_only_decapsulate",
        CompareMode::Error,
        "ML-KEM-768 公開鍵のみでの Decapsulate 拒否",
        move |w| {
            w.write_u8(1);
            w.write_u8(3);
            w.write_bytes(&ek_pub);
            w.write_bytes(&ct768);
        },
    );
    for (action, act_name) in [(1u8, "export_dk"), (2, "export_seed"), (3, "export_pkcs8")] {
        let ek_c = ek768.clone();
        reg.add(
            NS,
            IMPORT_ID,
            format!("mlkem768_err_pub_only_{act_name}"),
            CompareMode::Error,
            format!("ML-KEM-768 公開鍵のみでの {act_name} 拒否"),
            move |w| {
                w.write_u8(1);
                w.write_bool(true);
                w.write_u8(0);
                w.write_u8(action);
                w.write_bytes(&ek_c);
            },
        );
    }
    reg.add(
        NS,
        IMPORT_ID,
        "mlkem768_err_expanded_only_export_seed",
        CompareMode::Error,
        "ML-KEM-768 拡張秘密鍵インポート後の ExportPrivateSeed 拒否",
        move |w| {
            w.write_u8(1);
            w.write_bool(true);
            w.write_u8(1);
            w.write_u8(2);
            w.write_bytes(&dk768_vec);
        },
    );

    let spki_null = build_spki_with_null_param(OID_MLKEM_768, &ek768);
    let inner_seed_choice = build_tlv(0x80, &seed768);
    let pkcs8_null = build_pkcs8_with_null_param(OID_MLKEM_768, &inner_seed_choice);
    let mut wrong_ek = ek768;
    if let Some(b) = wrong_ek.get_mut(0) {
        *b ^= 0x01;
    }
    let pkcs8_v2_bad = build_pkcs8_v2_mismatched_pub(OID_MLKEM_768, &inner_seed_choice, &wrong_ek);
    let mut trailing_der = p8_768.to_vec();
    trailing_der.push(0x00);

    let (mldsa_spki, mldsa_p8) =
        match MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa44, &[7u8; 32]) {
            Ok(d) => (
                d.to_spki_der(),
                d.to_pkcs8_der().map(|z| z.to_vec()).unwrap_or_default(),
            ),
            Err(_) => (Vec::new(), Vec::new()),
        };

    for (fmt, payload, name, desc) in [
        (
            2u8,
            spki_null,
            "err_spki_null_param",
            "SPKI NULL (05 00) パラメータ拒否",
        ),
        (
            4,
            pkcs8_null,
            "err_pkcs8_null_param",
            "PKCS#8 NULL (05 00) パラメータ拒否",
        ),
        (
            4,
            pkcs8_v2_bad,
            "err_pkcs8_v2_pub_mismatch",
            "PKCS#8 v2 公開鍵不一致拒否",
        ),
        (
            4,
            trailing_der,
            "err_pkcs8_trailing_byte",
            "PKCS#8 DER 末尾余剰バイト拒否",
        ),
        (
            2,
            mldsa_spki,
            "err_cross_oid_mldsa_spki",
            "異種 OID (ML-DSA-44 SPKI) 拒否",
        ),
        (
            4,
            mldsa_p8,
            "err_cross_oid_mldsa_pkcs8",
            "異種 OID (ML-DSA-44 PKCS#8) 拒否",
        ),
        (
            6,
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec(),
            "err_bad_pem_label",
            "不正 PEM ラベル拒否",
        ),
    ] {
        reg.add(
            NS,
            IMPORT_ID,
            format!("mlkem_{name}"),
            CompareMode::Error,
            format!("ML-KEM {desc}"),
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
