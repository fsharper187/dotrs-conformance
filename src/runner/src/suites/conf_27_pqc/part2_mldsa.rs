use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{MLDsa, MLDsaAlgorithm, PqcPreHashAlgorithm, Shake256};
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};

use super::{
    NS, expect_dotrs_3env_identical, expect_err_outcome, expect_ok_outcome, hex_bytes,
    make_pattern, read_single_bytes, seq_bytes, verify_all_bool_false, verify_all_bool_true,
};

const DERIVE_ID: &str = "System.Security.Cryptography.MLDsa.DeriveAndExport";
const IMPORT_ID: &str = "System.Security.Cryptography.MLDsa.ImportAndInspect";
const PROD_BOTH_ID: &str = "System.Security.Cryptography.MLDsa.ProducePkcs8Both";
const SIGN_DATA_ID: &str = "System.Security.Cryptography.MLDsa.SignData";
const SIGN_DET_ID: &str = "System.Security.Cryptography.MLDsa.SignDeterministic";
const SIGN_INT_ID: &str = "System.Security.Cryptography.MLDsa.SignInternal";
const VERIFY_DATA_ID: &str = "System.Security.Cryptography.MLDsa.VerifyData";
const SIGN_MU_ID: &str = "System.Security.Cryptography.MLDsa.SignMu";
const PROD_MU_MSG_ID: &str = "System.Security.Cryptography.MLDsa.ProduceMuSignatureForMsg";
const VERIFY_MU_ID: &str = "System.Security.Cryptography.MLDsa.VerifyMu";
const LIVE_ID: &str = "System.Security.Cryptography.MLDsa.LiveSmoke";

fn verify_mldsa44_pk_kat(resp: &FourEnvResponses) -> Result<(), String> {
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
            return Err(format!("[{env}] csharp との pk 不一致"));
        }
    }
    let exp_head = hex_bytes("510C9BFD1DD7374F4E8AE71DD58281106A93412ED8FA357F74BBB4661ECB1921");
    let exp_tail = hex_bytes("0B4FD76F59CD29AC8975ADA5C7135CF6");
    if o.len() != 1312
        || o.get(..32) != Some(exp_head.as_slice())
        || o.get(o.len().saturating_sub(16)..) != Some(exp_tail.as_slice())
    {
        return Err(String::from("ML-DSA-44 FIPS 204 / .NET 11 pk KAT 不一致"));
    }
    Ok(())
}

fn verify_dotrs_sig_eq_expected(resp: &FourEnvResponses, expected: &[u8]) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    expect_err_outcome("csharp", orig)?;
    let raw = expect_dotrs_3env_identical(resp)?;
    let mut r = PayloadReader::new(raw);
    let sig = r.read_bytes().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if sig != expected {
        return Err(format!(
            "dotrs 決定論署名不一致 (actual={}B, expected={}B)",
            sig.len(),
            expected.len()
        ));
    }
    Ok(())
}

fn verify_changed_mu_bool_true(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    expect_err_outcome("csharp", orig)?;
    let raw = expect_dotrs_3env_identical(resp)?;
    let mut r = PayloadReader::new(raw);
    let ok = r.read_bool().map_err(|e| format!("[dotrs] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[dotrs] {e}"))?;
    if !ok {
        return Err(String::from("[dotrs] VerifyMu が false を返しました"));
    }
    Ok(())
}

fn verify_live_smoke(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let mut base: Option<(u32, u32)> = None;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_outcome(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let pk_len = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let sig_len = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !ok {
            return Err(format!("[{env}] ML-DSA LiveSmoke 検証失敗"));
        }
        match base {
            None => base = Some((pk_len, sig_len)),
            Some(b) if b != (pk_len, sig_len) => {
                return Err(format!("[{env}] サイズ不一致"));
            }
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    let algs = [
        (
            0u8,
            "mldsa44",
            MLDsaAlgorithm::MLDsa44,
            32usize,
            32usize,
            80usize,
            4usize,
        ),
        (
            1u8,
            "mldsa65",
            MLDsaAlgorithm::MLDsa65,
            48usize,
            32usize,
            55usize,
            6usize,
        ),
        (
            2u8,
            "mldsa87",
            MLDsaAlgorithm::MLDsa87,
            64usize,
            32usize,
            75usize,
            8usize,
        ),
    ];
    let export_fmts = [
        (0u8, "pk"),
        (1u8, "sk"),
        (2u8, "private_seed"),
        (3u8, "spki_der"),
        (4u8, "spki_pem"),
        (5u8, "pkcs8_seed_der"),
        (6u8, "pkcs8_seed_pem"),
        (7u8, "pkcs8_expanded_der"),
        (8u8, "pkcs8_expanded_pem"),
    ];

    // 1. 全 3 セット × 9 鍵形式 1B 完全一致 (27 件)
    for &(alg_code, label, _, _, _, _, _) in &algs {
        let seed = if alg_code == 0 {
            seq_bytes(1, 32)
        } else {
            seq_bytes(alg_code.wrapping_mul(31).wrapping_add(7), 32)
        };
        for &(fmt, fmt_name) in &export_fmts {
            let s = seed.clone();
            if alg_code == 0 && fmt == 0 {
                reg.add_with_verifier(
                    NS,
                    DERIVE_ID,
                    format!("{label}_export_{fmt_name}_kat"),
                    CompareMode::Exact,
                    format!("{label} シード導出 {fmt_name} 4環境完全一致＋FIPS 204 KAT"),
                    move |w| {
                        w.write_u8(alg_code);
                        w.write_bytes(&s);
                        w.write_u8(fmt);
                    },
                    verify_mldsa44_pk_kat,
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

    register_mldsa_import_sign_verify(reg, &algs);
}

fn register_mldsa_import_sign_verify(
    reg: &mut SuiteRegistry,
    algs: &[(u8, &str, MLDsaAlgorithm, usize, usize, usize, usize); 3],
) {
    for &(alg_code, label, alg_enum, c_tilde_len, _seed_len, omega, k_dim) in algs {
        let seed = if alg_code == 0 {
            seq_bytes(1, 32)
        } else {
            seq_bytes(alg_code.wrapping_mul(31).wrapping_add(7), 32)
        };
        let Ok(dsa) = MLDsa::import_private_seed(alg_enum, &seed) else {
            continue;
        };
        let pk = dsa.export_public_key();
        let spki = dsa.to_spki_der();

        // 2. .NET 11 出力 → 4 環境インポート (5 × 3 = 15 件, both 含む)
        for &(prod_fmt, imp_fmt, action, imp_label) in &[
            (0u8, 0u8, 0u8, "import_raw_pk"),
            (1, 1, 3, "import_raw_sk_to_expanded_pkcs8"),
            (4, 6, 0, "import_from_pem_spki"),
            (5, 4, 2, "import_pkcs8_seed_keep_seed"),
        ] {
            let s = seed.clone();
            reg.add_cross_orig_to_dotrs(
                NS,
                IMPORT_ID,
                format!("{label}_{imp_label}"),
                CompareMode::Exact,
                format!("{label} .NET 11 出力→4環境インポート ({imp_label})"),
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
        let s_both = seed.clone();
        reg.add_cross_dotrs_to_orig(
            NS,
            IMPORT_ID,
            format!("{label}_import_pkcs8_both_choice"),
            CompareMode::Exact,
            format!("{label} dotrs PKCS#8 both → 4環境インポート・シード保持一致"),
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

        // 3. 決定論署名・internal・外部 mu (Changed + 3環境一致 + 期待署名厳格検証) (3 × 3 = 9 件)
        let msg = b"dotrs-mldsa-deterministic-kat";
        let ctx = b"ctx-pqc";
        let zero_rnd = [0u8; 32];
        let nz_rnd = [0xABu8; 32];
        if let Ok(exp_det) = dsa.sign_deterministic(msg, &[], &zero_rnd) {
            let s = seed.clone();
            reg.add_with_verifier(
                NS,
                SIGN_DET_ID,
                format!("{label}_det_zero_rnd_kat"),
                CompareMode::Changed,
                format!("{label} 決定論署名 (rnd=0) 3環境一致"),
                move |w| {
                    w.write_u8(alg_code);
                    w.write_bytes(&s);
                    w.write_bytes(msg);
                    w.write_bytes(&[]);
                    w.write_bytes(&zero_rnd);
                },
                match alg_code {
                    0 => verify_mldsa44_det_zero,
                    1 => verify_mldsa65_det_zero,
                    _ => verify_mldsa87_det_zero,
                },
            );

            // sign_internal (M' = 0x00 || 0x00 || msg)
            let mut mp = Vec::with_capacity(2usize.saturating_add(msg.len()));
            mp.push(0x00);
            mp.push(0x00);
            mp.extend_from_slice(msg);
            let s2 = seed.clone();
            reg.add_with_verifier(
                NS,
                SIGN_INT_ID,
                format!("{label}_sign_internal_matches_det"),
                CompareMode::Changed,
                format!("{label} sign_internal (M') 3環境一致・決定論署名と完全一致"),
                move |w| {
                    w.write_u8(alg_code);
                    w.write_bytes(&s2);
                    w.write_bytes(&mp);
                    w.write_bytes(&zero_rnd);
                },
                match alg_code {
                    0 => verify_mldsa44_det_zero,
                    1 => verify_mldsa65_det_zero,
                    _ => verify_mldsa87_det_zero,
                },
            );

            let _ = exp_det;
        }
        // 非ゼロ rnd + Context
        let s_nz = seed.clone();
        reg.add_with_verifier(
            NS,
            SIGN_DET_ID,
            format!("{label}_det_nonzero_rnd_ctx"),
            CompareMode::Changed,
            format!("{label} 決定論署名 (非ゼロ rnd + context) 3環境一致"),
            move |w| {
                w.write_u8(alg_code);
                w.write_bytes(&s_nz);
                w.write_bytes(msg);
                w.write_bytes(ctx);
                w.write_bytes(&nz_rnd);
            },
            match alg_code {
                0 => verify_mldsa44_det_nz,
                1 => verify_mldsa65_det_nz,
                _ => verify_mldsa87_det_nz,
            },
        );

        // 4. .NET 11 ⇔ dotrs Pure / Context 双方向クロス検証 (6 × 3 = 18 件)
        let long_msg = make_pattern(1050, alg_code.wrapping_add(0x31));
        let ctx255 = vec![0x42u8; 255];
        for (m_label, m_bytes, c_bytes) in [
            ("empty_noctx", Vec::new(), Vec::new()),
            ("short_ctx1b", b"hi".to_vec(), b"c".to_vec()),
            ("long_ctx255b", long_msg, ctx255),
        ] {
            let s_p = seed.clone();
            let spki_c = spki.clone();
            let m_p = m_bytes.clone();
            let m_v = m_bytes.clone();
            let c_p = c_bytes.clone();
            let c_v = c_bytes.clone();
            reg.add_cross_orig_to_dotrs(
                NS,
                VERIFY_DATA_ID,
                format!("{label}_dotnet_to_4env_{m_label}"),
                CompareMode::Exact,
                format!("{label} .NET 11 SignData ({m_label}) → 4環境 VerifyData"),
                SIGN_DATA_ID,
                move |w| {
                    w.write_u8(alg_code);
                    w.write_u8(0);
                    w.write_bytes(&s_p);
                    w.write_bytes(&m_p);
                    w.write_bytes(&c_p);
                },
                move |w| {
                    w.write_u8(alg_code);
                    w.write_u8(1);
                    w.write_bytes(&spki_c);
                    w.write_bytes(&m_v);
                    w.write_bytes(&c_v);
                },
                None,
                Some(verify_all_bool_true),
            );

            let s_d = seed.clone();
            let pk_c = pk.clone();
            let m_p2 = m_bytes.clone();
            let m_v2 = m_bytes;
            let c_p2 = c_bytes.clone();
            let c_v2 = c_bytes;
            reg.add_cross_dotrs_to_orig(
                NS,
                VERIFY_DATA_ID,
                format!("{label}_dotrs_mu_to_4env_{m_label}"),
                CompareMode::Exact,
                format!("{label} dotrs sign_mu_with_rnd ({m_label}) → 4環境 VerifyData"),
                PROD_MU_MSG_ID,
                move |w| {
                    w.write_u8(alg_code);
                    w.write_bytes(&s_d);
                    w.write_bytes(&m_p2);
                    w.write_bytes(&c_p2);
                    w.write_bytes(&nz_rnd);
                },
                move |w| {
                    w.write_u8(alg_code);
                    w.write_u8(0);
                    w.write_bytes(&pk_c);
                    w.write_bytes(&m_v2);
                    w.write_bytes(&c_v2);
                },
                ProduceDeterminism::ByteIdentical,
                None,
                Some(verify_all_bool_true),
            );
        }

        // 5. ライブ鍵生成 + Hedged 署名検証スモーク (3 件)
        reg.add_with_verifier(
            NS,
            LIVE_ID,
            format!("{label}_live_keygen_sign_verify"),
            CompareMode::Exact,
            format!("{label} ライブ鍵生成＋Hedged 署名検証"),
            move |w| w.write_u8(alg_code),
            verify_live_smoke,
        );

        // 6. 署名検証失敗 Ok(false) & §7.2 非正規ヒント 4 種拒否 (8 × 3 = 24 件)
        let Ok(valid_sig) = dsa.sign_deterministic(msg, ctx, &zero_rnd) else {
            continue;
        };
        let mut bad_c = valid_sig.clone();
        if let Some(b) = bad_c.get_mut(0) {
            *b ^= 0x01;
        }
        let mut bad_z = valid_sig.clone();
        let z_off = c_tilde_len.saturating_add(16);
        if let Some(slice) = bad_z.get_mut(z_off..z_off.saturating_add(5)) {
            slice.fill(0);
        }
        let h_start = valid_sig.len().saturating_sub(omega.saturating_add(k_dim));
        let mut h_pad_bad = valid_sig.clone();
        if let Some(slot) = h_pad_bad.get_mut(h_start.saturating_add(omega.saturating_sub(1))) {
            *slot = 1;
        }
        let mut h_mono_bad = valid_sig.clone();
        if let Some(tail) = h_mono_bad.get_mut(h_start..) {
            tail.fill(0);
            if let Some(s) = tail.get_mut(0) {
                *s = 5;
            }
            if let Some(s) = tail.get_mut(1) {
                *s = 5;
            }
            for ki in 0..k_dim {
                if let Some(s) = tail.get_mut(omega.saturating_add(ki)) {
                    *s = 2;
                }
            }
        }
        let mut h_omega_bad = valid_sig.clone();
        if let Some(tail) = h_omega_bad.get_mut(h_start..) {
            tail.fill(0);
            if let Some(s) = tail.get_mut(omega) {
                *s = (omega.saturating_add(1)) as u8;
            }
        }

        let short_sig = vec![0u8; valid_sig.len().saturating_sub(1)];
        let neg_cases: [(&str, &[u8], &[u8], Vec<u8>); 8] = [
            (
                "verify_false_tampered_msg",
                b"TAMPERED-msg",
                ctx,
                valid_sig.clone(),
            ),
            (
                "verify_false_wrong_ctx",
                msg,
                b"ctx-other",
                valid_sig.clone(),
            ),
            ("verify_false_bad_c_tilde", msg, ctx, bad_c),
            ("verify_false_z_norm_overflow", msg, ctx, bad_z),
            ("verify_false_hint_pad_nonzero", msg, ctx, h_pad_bad),
            ("verify_false_hint_non_monotonic", msg, ctx, h_mono_bad),
            ("verify_false_hint_gt_omega", msg, ctx, h_omega_bad),
            ("verify_false_short_sig", msg, ctx, short_sig),
        ];
        for (c_name, m_in, ctx_in, sig_in) in neg_cases {
            let spki_c = spki.clone();
            let m_v = m_in.to_vec();
            let c_v = ctx_in.to_vec();
            reg.add_with_verifier(
                NS,
                VERIFY_DATA_ID,
                format!("{label}_{c_name}"),
                CompareMode::Exact,
                format!("{label} {c_name} 4環境 false 一致"),
                move |w| {
                    w.write_u8(alg_code);
                    w.write_u8(1);
                    w.write_bytes(&spki_c);
                    w.write_bytes(&m_v);
                    w.write_bytes(&c_v);
                    w.write_bytes(&sig_in);
                },
                verify_all_bool_false,
            );
        }
    }

    // 7. 外部 mu SignMu / VerifyMu (Windows CNG 未対応 -> Changed 検証) (1 件)
    let seed44 = seq_bytes(1, 32);
    if let Ok(dsa44) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa44, &seed44) {
        let pk44 = dsa44.export_public_key();
        let spki44 = dsa44.to_spki_der();
        let tr = Shake256::hash::<64>(&pk44);
        let msg = b"dotrs-mldsa-external-mu";
        let mut mu_in = Vec::with_capacity(64usize.saturating_add(2).saturating_add(msg.len()));
        mu_in.extend_from_slice(&tr);
        mu_in.push(0x00);
        mu_in.push(0x00);
        mu_in.extend_from_slice(msg);
        let mu = Shake256::hash::<64>(&mu_in);
        if let Ok(sig_mu) = dsa44.sign_mu_with_rnd(&mu, &[0u8; 32]) {
            let spki_c = spki44;
            let mu_c = mu.to_vec();
            reg.add_with_verifier(
                NS,
                VERIFY_MU_ID,
                "mldsa44_verify_mu_3env_ok",
                CompareMode::Changed,
                "ML-DSA-44 VerifyMu 3環境 true 一致 (Windows CNG 未対応)",
                move |w| {
                    w.write_u8(0);
                    w.write_bytes(&spki_c);
                    w.write_bytes(&mu_c);
                    w.write_bytes(&sig_mu);
                },
                verify_changed_mu_bool_true,
            );
        }
        let s_mu = seed44.clone();
        let mu_c2 = mu.to_vec();
        reg.add_with_verifier(
            NS,
            SIGN_MU_ID,
            "mldsa44_sign_mu_det_3env_ok",
            CompareMode::Changed,
            "ML-DSA-44 SignMu 決定論 3環境完全一致 (Windows CNG 未対応)",
            move |w| {
                w.write_u8(0);
                w.write_bytes(&s_mu);
                w.write_bytes(&mu_c2);
                w.write_option(Some(&[0u8; 32][..]), |lw, b| lw.write_bytes(b));
            },
            verify_mldsa44_mu_det,
        );
    }

    // 8. .NET 11.0.1 実機 SignData / SignPreHash 署名 KAT クロス検証 (2 件)
    let dn_msg = b"dotrs-dotnet11-cross";
    let dn_ctx = b"ctx11";
    let dn_sig_pure = hex_bytes(
        "07620B097AD896398EFCB4A4526E3D96EF930BBF448025D3A262635461F6523F1F63F4516C3211B1B10524F2E97010397C55155BF75564F4B740AFCCD59179F43591FA594DB61B1C0094B307810B6B61CE31BC1BE0005F9BD0891F2FE067FD111F141F49718C25EC810416D1963BDA7DB061D2F6606FCC7C10B2B45023F206018C27E941840CC0E6FAFBEB54F7CCF1E8343354B34958066F7BF7D1D8BB26ABD99AC3E4CCE777930850B4D964D6E166E5684732DE7E044A9F1E4D7D6C0B9B648215C586EE5F8881F414E3B720A57C836DECB0B786F5CD20C20EFED47B34E2C21A05667ADD4285121E1B493E3C50F294EF5B8D198A0AE23288AEB0EE24A6D85651E487807E9E0CD8B5AE006D1244FA55D8110005E99266A630A5E19AE0FAA78F06CF5A0FCAC66841D13BB92B76B204B4DF156D34AA38754E19ED0FBBD26A4514F2B2D26379F7087A66C5270E7E800E8077A314B4897767C95370006DB4F23D95D25E3105541227ECC959D08DA1932A8909EB9569E715D8DE1989BC51C4D3B04F3B1138FE7BEC8EBB4A335216C151347922C0BBC63242EA20C286B5634E6D37B23353A0EFED24EF7DEE460110270B1EA1E8F898FC0421CEBB2AD493C1CDC8DA1ABB2DA68241DF5A719666D6EC9E67447AA65A2DADFC5C88B538C6C722FE273FE877CD209C462AB5FF6D84731EA371F23D35F7AA91C5696A6C0C7198A5E900F1EC2D7EEB1B789E9704D6D6260C9557C46AC3C08699F857793CF714D090DBAD4EE519432E92BBEB5F30FC63DB765A527D5666ED709731A0DD4B14A60EB834BD8A0FC727F928FBC95D60F5A8A9E9FA90633BAFA369CCB52B7FA7D163ABF878A0C20ADCB03106B5B42A6BED7C0EC74E09A05BAB948799F4AC8239A8AF81368A975CDB3E186CFF8517756DBD3E4671DC63BFACA7E745B4BCA5C88BCB9C1D59A720BE7EB3CDD0F12364869384CC547A66250C6AD6F755253C0F013FF55C44A1506E9560348CCD1DF441A5E326AC0AD2A58364B49D49129B5EBB05DD215740AD599248A53D5DE87BE9371BCD1DBD7C3808D35FAD19B711B0E4E32B71DFD69577FB9DF1D2E3C43E0C2A2260D648AC1EAD2E316D5CCA433E5EAD7AF5D1423D8530B8D7C0C25F67E3B7C19CE916064ED961DC5CE80141BABF178FFADBA025F8EBBDD8DF8F876B3E75877C1832E5490428749D864521E0726244C09615DB2EB8F14840F2AE363E77C820064FBFC2D01D2091AD9F10A66FE1FD028C2CED75D22676903E3B74A8F5FF2EFB8C6B28880F22369282AD71F276BEFC352722AD0B02E3A0A9B161E7F25D7AC3629C2EB9E20955C8470490AB3A5BB22D529F5C91E31685C4671ECB7A347CE3A0619F4E94651792A8C4107FAAFD377BCE898D6C1FF8F0A29DC06BECE11B6DF16BD39553C467F07040A06ED1807BE3CB05B52DD7307F2198D682AB6EBD6ADBD86FBA53CB94927A5D99ACE94E31F727DEF8565660786276B5FF6DF71CCDA85325718B1CF8BF4ED88A194F3D6EE12D5844C8CB241DE02C64BFE11ED333E7D7F4A84AB478D0CA93315DE88389F7A759D0E4A0A8D93A0E962BF6297C1CDFB3D2BE4A5D1A3620A07ABC4AEC939CF187F19A41110C3FBFD72C7239AA8A56758438B69551C8A5A63903994CA3353BF87279D38BD7B7BFF1ABFB6EECB8B58E0E1A99D720DAA057317F4D955FD55D63A2CBB54C19664D90637E7349F2C5E110805DB0CEBC9CD2A6EAA9DD7C28DF6E312CE6808AEC236B61A6A3898EA9DA89A13A15D3475186AF885D39F33D213A78FB7931DA2D6D64CB0E18C3C4F16F67749DDB0A1D57184C329151700718481B147983F4CECD9AE24E715620614EA81422C2475E0D0F2950795D70B15E184FB4372073EDF3A67C27113346B5FC6120529711E23867A0D170B9272CE7132E389F39D108E9A3941C52954079B8E0F97DC974C522A39AB6C613772335A1F25E4D273B6DBD4FF48C9939436BEF942F53E99684F51288419206F067A643FE1F434D8CB01223B4D20D6E3F58C8BD84C0DC1D70DE553FB4DD9EB910AF4D13DD78655792431B1F9312AEF9824318CA4DE8C68905246104E2AA007F9D3E284989A1F0006FDDF57ECFC960A253D987DE77D986DA6002A30E907D246C6DD6FFBDBE1B23F430DEA6A0652836A712DC3AE5DE1A690B964F5C35879F62805068E26B339A05D7BD2B9F16AE5753D83BF768705DDEF6BE9834EA1D2FB3DDF4C8908F79F17054EE74665BF2281434AF50E826ECD5B5F4DFE2920E05A9B1A34E086159F4D2F0725383228EE0BCDA605744DAEF998FD53F071DDAB185B51EABCBF47C386ECACE2ABE62F4A0E2BA1E412D864136F9B95D8120ADDB7775A3EB73E209208F38C88BE13615054931F87E56F0A775644BD71B1E32937FBBEC608FA079633094ED010F201BAB7DCFE5F152C7C496600758AC3CD3164E57EAE0F7619237A9FB05D21DD3F3482288F21619D7B670FDA75CE4A1F5543DBE4321026CB5F7CE344E3FBF598536436DA6DB764083A3CF20BF03EC1F1825403B2D231A51BBAAF409548249BB8316B30AA696D6CBE418C68E78190A1C771E14A8CA077780AB9CCDF8D2143B30AA0AE994390C00CE67691BB7F7BE4566FE4C8B75196ED36929B802841CE9270639D3175A99FA5720B6FAA8E4D224438D97AA01AF599372449122CCC43C3CDFD14817677816D6D15135B1BAECD12B7B1E8CB183377F4286814918472C368DB70ABF8A1BA1588AF8C5A2AA332F160C4B444B12B9BF7B337C45FC49D6EB9F53E1F8B7AF8ED998A8594B8F14FE1655FD2EE07988F7DBA6BDB3EA3E3BADDE8F105EF40DB46F40D2AFBF4ACE2A1DF7E8358AAFF890AC340BA8887CE19002EA0DB7FA767A2F43866B7764FAA8EDEF4AFB87D0265017951207A9649AE24F314ADF4FC7BF8AC7AC83A958F54C904EB73F99D1DCFEA404CA702B8663D7C82BE70E473CE0B9D108B5B5B4D8FCDE49E01E6BD5FB33167DE1BC0D763E321A4545D5727967A70327374577B98C36910866FFF7036EEF229A571445F7BEDFBA0826A49C91B1E40012058CFE86DC0E1A3A0E32A7AB7162E3C7B633CB0455FE322FD42EC71C8D275AF13BE5B2DBA4C597F4F06625860190D4236C943ED5278A556578B9F11A9F7256D7D1AFCCC584B8F44D3FBAE5D607FE536632F83D3EC1650052ACD0530E142D75024FD1C5CA4CDC49B7F905FBE2BC9DD0FB2B443785CC57213A66D7883C0731EDB70C4E43779611D483DFC24CCC44AB6896181F854A8021FFF0B1B84B8467B8615093B281465ACE0253BF0335266DC2F3CDA40E706A30130504E6242C46555BABB1C3C5D6F600060E1D21313B505C5F6FD4D6E4F0F1FF2D4A505476799DB4C6D3D5DBE9EDF1FAFE141A2435494F6BB5CCD6E4ECFD000000000000000000000000000000000000000000000B1C2D3A",
    );
    let dn_sig_ph = hex_bytes(
        "C7B104A3CB58C8C5E689D03F49B58A0EC61360F09FC3A35A724F69160CC455E45BD012134798CEA23B23DEDF7318F0770BB7BA339276B77DC76200AB0D1C6D1265A7CB512A15CEFEB224F0DA1B5C500FDB73B2E71CD2CCFE1CC083D39F65D5CFEBBD2C83303ED7D11F479F41304CF5F51DF398CA0AE7C15BF24042443E3C6A6C339EBCA396440F5E6F8235C84A13BD7C7157FD06A37375A914DAF5F4F8C5786E518289B565DBF645B2BB7F66EF3195AD3CB225043DD21AC4F16052F3EF6AFFA6D1B85F638CD6AEE4EE848B44959D54DF1DCF6C84E1357278DC735F60ABECB8F7BFC600CB20BC5F7C1F0825CCACA2F5EA0098BE779CE7D473DF39CFB9C3E8AD5A8A9CB62D413C77BDC45B803ABF127246D5A9F8E4BC8C9D6766460AD914D3292FFF9DF1C283B3DCC97EA73F51A0BE9C6C31F1649626525A5D35292ED16117D672D17B8467D2463A727DE83579AADD41C62FDA4A2F030F66217BEC773D0A5778F4A4AF83E74489FFD65BCB9963CFAC3256E930FEC3322408D9D85C2DEAB9A1FD362B7C746C06CA231D2F980463BA843871BABDA386F4355437F4F882A7B8F8D983463C665BC026C00820FA0FF8F35342B0A6F8C5EF8C017223185516079F998C7A0C8B47E40C9D438736A429DE8B299378208B2A82AC533E5DB2AEA2F67AD5236DE1EDDB8C564B2D344CAE0688213744898952878FD8F067A1D2A2922CB2BFD71F2812C4FD1755EBF77101C2589321804952F644609043E9A06B8489859C73F1A9CE198ED0FD82A9036EC4C551A1D83487578E9D80A887BAB35BEBBBDE8A25FACDC5B9C0AC95C1572A869C7BBCF54E0444F98AF01EF632EC3251D01C292CCC2DB5B8627A26BE0CB6C99A780FFC2CF1BD8FD7A1887D9043F06973366723CD19F5B3E6007663524397058B244D7E484746D1EB47B627A13160197C23086FFBDA41DB48F5E6DCB261AC0196B08A00F51EB60590F9DFF35586CDE8269AE3074B30E96A4B42590F740BD6B97890822E6C65298FE0A658D31FDD70CD9AFBF0C66D0A71A3B375A0D802F52FD5AD56027B5A218A6B782C99B99575CDF2EA5502FD22A99A295A3CB5F871A81745239569266F58FC556A7E1B8E29781034A94158749AB7570E1EBBD0C01BE65DCF86193FBCF19BC2136BEDAE6530D44B711A26E0553DFDF396B498D4648708C7E7C9A1796EA052340D6F70E6B7C2C2A9F37E2748557FA6182E1B608F4B70C7A6F3D3AC42014D8CED62BAF01CBA368A374FD9357BC5BD7FD9D2424CD8C9AE8BB5DABA63BA5CBB00D6AC97484C0777A069C3EB77127659DBB888E8D139900A44C58BBF155C5728F4631C49439FBBD3BAECAD6CCDB13CC6041AF7291A64E866A2A5CC1B5E8B956EEAF1F212FDF23FC2CD727459F32913FD5AFC556ED435491D8FCC9AC8C91C4607BC0A12D6A34A783A2C98450BB108A1041E6252EF36CB29AABCBB00BA8B2933D7C3A2953A6D12B9026B93798D4B68D83CFAB5844611BF37000E5441A9B55C2A732CD019CC574266AE7DEF9593A21AE27181849AFED34AA4EC398E51020DF390D8BC2AB054D5191C18E9C8C9623FD13932AEC97073AF5A0CAF5D13E7DA7CD1BB38080FE806F8B90967161EE15F6B0143E190CFEA16C088AC4933A0D107E46B580463EC975E0A0BE85D61C28F23F63FA03E3806219CB4F579B77E435A97C1BE89518FCD5645DF6BD9667992EE548C48D6125343EDA16B4FE22ECCB782776528577BFA6E11CADBA9166C8947ECE9057A4BCCA15F6EAFF003ACC5B112B7A764FDC4360183992B7EFFB73EA6C4346C2A88D969BFA9869674DB4154E4AF2C91B8BE8C09983A82CB43D273533D7B3406DFEBBB33B6B4EA2C89796F798EA9B5BCEF9A795538A08E2B7A8ED0876C18932B820B6404D73969F0427DBE5D0AC9CFD7889CEAB44D616C4D3FEA9C5434D62CB20ED04E2BBAB4DF60CF839C64E427B8E8568B5A2BF79188C56CC1D7159282CA1C74B462D6D992C4394DEC34078CBDFF84ED241FBC5B7094CC590FE53FB982D58FAB79155A776A7843EFFBC29E2F43D4355D8F6862FCE3352F0AD87C24B78B413E03E4E3E9B44A84740D6AA530A110D538B15DC84D689401660AE2F65041D30E058149A9B98B49527F695EDB2D7888634CFD7D1DBE59CD92047815D961E243DDA3D5EC78D2F0F24DFB91B1D080F56B737BC066CF74893DAD5FF95128A937222AF52D81F71EACF0AB98EB42DED4C12B8CC8F128130EB9139EC797F6A9B826E66366B6F8C0EBA210F596A4118CC66962105A572A4A125464343692D690D28715AE480E9DF5D4D5BC231AD304635C9A23B66E217E4CA21C90884BA46C0622B30BB302F5499155938ADFFEE4D2369B729483B77F441FD2AC5DB9EBC0A69C25B14FEE544C77D27928B5C33C442FE4484664FF8518D2427C9042D02C96932B29FC31DD245ECB9B1AC1ADC92570498827852DE9622A0A5B13067F9B5A5ABA65E91CAF726AC03317A33A25FDB1C10C5869F8ADDBC2A6F841D699F4BC250D0F42CEE9B5EA4A2247F1409E4490C6BB50DBA561D24F9D3CB91E02525FA088EDC8DBF3AB038303D82B28B1D41F4F8586ACD4DC319D53DC9F6CBD738CDB75C034FBB86C836B93FBF46D2E49A87209D34EC3D02733DE2AC4FE62617AC77A3191E344120FB0A572918BA511F9899A9C3176630D83FC560BC245E05C48100C2BA558C6FA4ECE0AFCE0A78484981E092B41CFD7CA5D2F098C49319D3F497A64583BAA073D0A3FBB6C4168CF7B9CAF54FB82346E5483F42048F2AE6017EF326A618B38F8B4F73E837E38F67E3CF2873E10FD1A9263ED0AFA5E25A0E45FA29AAFF86A33EDE8ECB1146039E5D794991F31B302D43264C46B30EC3080DC0DB24C160FAC74A161EE94ACD0FB5BAA7BA04E4112BD71429A0DE2D1D8FA488B0DA6543DF9D6C3C59CCCED361EDBE382201A009E86F95A4F40FE06ABAE9E04DAEA462CECE7A00CE2B16FB4E20C2E1E5654D6A338BF4FE3A8A65CA4764EE926BA2B3872C609DEAC808F2CD9D55E50790CA83B214A9B78E0A89D873AB3653B486D0CD3E71D5FFBC95D72F3E9DE1805DC99A8B8EF3F4D0C35BF95F09085EFDEA8DE95190AA354713BFD16F7E6108761B68E37C57AD131F31A9D7A64B3318CF8AB70BB63841A6A79AC9A99E40D495EBC5CE40D28FE851ACB2AABD44114DD6AF2D0019C67FB6EB92328903AD52D3A712E4BD9A08D4E82B533FA44AE4C7F5D644578015A270D8D8BE36A82A4B22DCBA58577626DB2552231CFDD3F786FA3D0724C5DA7BB4AE7572B4CD8B3701D11CA809A5D450E0515C54E486E989DB9C6DCE1F2FAFE01102536373B47555E919CA3A5A9BAD0DEE0E6E83D447879828384989C9FADC0CBE4F6FE09163357687A819A9EA8C9CDDAE8F7FD00000000000000000000000000000000000B1F2F3F",
    );
    if let Ok(dsa44) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa44, &seed44) {
        let spki44 = dsa44.to_spki_der();
        let spki_ph = spki44.clone();
        reg.add_with_verifier(
            NS,
            VERIFY_DATA_ID,
            "mldsa44_dotnet11_official_sig_kat",
            CompareMode::Exact,
            "ML-DSA-44 .NET 11.0.1 実機 Pure 署名 KAT 4環境検証一致",
            move |w| {
                w.write_u8(0);
                w.write_u8(1);
                w.write_bytes(&spki44);
                w.write_bytes(dn_msg);
                w.write_bytes(dn_ctx);
                w.write_bytes(&dn_sig_pure);
            },
            verify_all_bool_true,
        );
        let dn_digest = PqcPreHashAlgorithm::Sha256.hash_message(dn_msg).to_vec();
        reg.add_with_verifier(
            NS,
            "System.Security.Cryptography.MLDsa.VerifyPreHash",
            "mldsa44_dotnet11_official_prehash_sig_kat",
            CompareMode::Exact,
            "ML-DSA-44 .NET 11.0.1 実機 SignPreHash 署名 KAT 4環境検証一致",
            move |w| {
                w.write_u8(0);
                w.write_u8(1);
                w.write_bytes(&spki_ph);
                w.write_str("2.16.840.1.101.3.4.2.1");
                w.write_bytes(&dn_digest);
                w.write_bytes(dn_ctx);
                w.write_bytes(&dn_sig_ph);
            },
            verify_all_bool_true,
        );
    }
}

fn verify_mldsa44_det_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let seed = seq_bytes(1, 32);
    let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa44, &seed) else {
        return Err(String::from("MLDsa44 導出失敗"));
    };
    let Ok(exp) = dsa.sign_deterministic(b"dotrs-mldsa-deterministic-kat", &[], &[0u8; 32]) else {
        return Err(String::from("期待署名生成失敗"));
    };
    verify_dotrs_sig_eq_expected(resp, &exp)
}

fn verify_mldsa65_det_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let seed = seq_bytes(38, 32);
    let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa65, &seed) else {
        return Err(String::from("MLDsa65 導出失敗"));
    };
    let Ok(exp) = dsa.sign_deterministic(b"dotrs-mldsa-deterministic-kat", &[], &[0u8; 32]) else {
        return Err(String::from("期待署名生成失敗"));
    };
    verify_dotrs_sig_eq_expected(resp, &exp)
}

fn verify_mldsa87_det_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let seed = seq_bytes(69, 32);
    let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa87, &seed) else {
        return Err(String::from("MLDsa87 導出失敗"));
    };
    let Ok(exp) = dsa.sign_deterministic(b"dotrs-mldsa-deterministic-kat", &[], &[0u8; 32]) else {
        return Err(String::from("期待署名生成失敗"));
    };
    verify_dotrs_sig_eq_expected(resp, &exp)
}

fn verify_mldsa44_det_nz(resp: &FourEnvResponses) -> Result<(), String> {
    let seed = seq_bytes(1, 32);
    let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa44, &seed) else {
        return Err(String::from("MLDsa44 導出失敗"));
    };
    let Ok(exp) =
        dsa.sign_deterministic(b"dotrs-mldsa-deterministic-kat", b"ctx-pqc", &[0xABu8; 32])
    else {
        return Err(String::from("期待署名生成失敗"));
    };
    verify_dotrs_sig_eq_expected(resp, &exp)
}

fn verify_mldsa65_det_nz(resp: &FourEnvResponses) -> Result<(), String> {
    let seed = seq_bytes(38, 32);
    let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa65, &seed) else {
        return Err(String::from("MLDsa65 導出失敗"));
    };
    let Ok(exp) =
        dsa.sign_deterministic(b"dotrs-mldsa-deterministic-kat", b"ctx-pqc", &[0xABu8; 32])
    else {
        return Err(String::from("期待署名生成失敗"));
    };
    verify_dotrs_sig_eq_expected(resp, &exp)
}

fn verify_mldsa87_det_nz(resp: &FourEnvResponses) -> Result<(), String> {
    let seed = seq_bytes(69, 32);
    let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa87, &seed) else {
        return Err(String::from("MLDsa87 導出失敗"));
    };
    let Ok(exp) =
        dsa.sign_deterministic(b"dotrs-mldsa-deterministic-kat", b"ctx-pqc", &[0xABu8; 32])
    else {
        return Err(String::from("期待署名生成失敗"));
    };
    verify_dotrs_sig_eq_expected(resp, &exp)
}

fn verify_mldsa44_mu_det(resp: &FourEnvResponses) -> Result<(), String> {
    let seed = seq_bytes(1, 32);
    let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa44, &seed) else {
        return Err(String::from("MLDsa44 導出失敗"));
    };
    let pk = dsa.export_public_key();
    let tr = Shake256::hash::<64>(&pk);
    let msg = b"dotrs-mldsa-external-mu";
    let mut mu_in = Vec::with_capacity(64usize.saturating_add(2).saturating_add(msg.len()));
    mu_in.extend_from_slice(&tr);
    mu_in.push(0x00);
    mu_in.push(0x00);
    mu_in.extend_from_slice(msg);
    let mu = Shake256::hash::<64>(&mu_in);
    let Ok(exp) = dsa.sign_mu_with_rnd(&mu, &[0u8; 32]) else {
        return Err(String::from("期待 mu 署名生成失敗"));
    };
    verify_dotrs_sig_eq_expected(resp, &exp)
}
