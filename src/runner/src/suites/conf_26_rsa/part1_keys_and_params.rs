use alloc::format;
use alloc::string::String;
use alloc::vec;
use dotrs_conformance_shared::{PayloadReader, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};

use super::test_keys::{
    RSA_2048_PKCS8_HEX, RSA_2048_SPKI_HEX, RSA_3072_PKCS8_HEX, RSA_3072_SPKI_HEX,
    RSA_4096_PKCS8_HEX, RSA_4096_SPKI_HEX,
};
use super::{NS, extract_rsa_pub_from_spki, hex_bytes};

pub(super) fn register(reg: &mut SuiteRegistry) {
    let export_fmt_id = "System.Security.Cryptography.Rsa.ExportKeyFormat";
    let import_fmt_id = "System.Security.Cryptography.Rsa.ImportKeyAndReexport";
    let export_params_id = "System.Security.Cryptography.Rsa.ExportParameters";
    let import_params_id = "System.Security.Cryptography.Rsa.ImportParameters";
    let boundary_id = "System.Security.Cryptography.Rsa.InvalidKeyBoundary";

    let keys = [
        ("2048", RSA_2048_PKCS8_HEX, RSA_2048_SPKI_HEX),
        ("3072", RSA_3072_PKCS8_HEX, RSA_3072_SPKI_HEX),
        ("4096", RSA_4096_PKCS8_HEX, RSA_4096_SPKI_HEX),
    ];
    let fmts = [
        (0u8, "pkcs1_pub_der"),
        (1u8, "pkcs1_pub_pem"),
        (2u8, "spki_der"),
        (3u8, "spki_pem"),
        (4u8, "pkcs1_priv_der"),
        (5u8, "pkcs1_priv_pem"),
        (6u8, "pkcs8_der"),
        (7u8, "pkcs8_pem"),
    ];

    // 1. 2048 / 3072 / 4096-bit × 全 8 DER/PEM 形式エクスポート 4 環境 1 バイト完全一致 (24 件)
    for &(bits, pkcs8_hex, spki_hex) in &keys {
        let pkcs8 = hex_bytes(pkcs8_hex);
        let spki = hex_bytes(spki_hex);
        for &(fmt, label) in &fmts {
            reg.add(
                NS,
                export_fmt_id,
                format!("rsa{bits}_export_{label}"),
                CompareMode::Exact,
                format!("RSA-{bits} {label} エクスポート完全一致"),
                |w| {
                    w.write_bytes(&pkcs8);
                    w.write_u8(fmt);
                },
            );
        }

        // 2. 全 4 PEM ラベル自動判別インポート (from_pem) クロス突合 (12 件)
        for &(src_fmt, label) in &[
            (1u8, "pkcs1_pub_pem"),
            (3u8, "spki_pem"),
            (5u8, "pkcs1_priv_pem"),
            (7u8, "pkcs8_pem"),
        ] {
            reg.add_cross_orig_to_dotrs(
                NS,
                import_fmt_id,
                format!("rsa{bits}_from_pem_auto_{label}"),
                CompareMode::Exact,
                format!("RSA-{bits} 汎用 from_pem ({label})"),
                export_fmt_id,
                |w| {
                    w.write_bytes(&pkcs8);
                    w.write_u8(src_fmt);
                },
                |w| {
                    w.write_u8(8);
                },
                None,
                None,
            );
        }

        // 3. ExportParameters(false/true) ＆ 公開鍵のみからの秘密エクスポート拒否 (9 件)
        reg.add(
            NS,
            export_params_id,
            format!("rsa{bits}_export_params_pub"),
            CompareMode::Exact,
            format!("RSA-{bits} ExportParameters(false)"),
            |w| {
                w.write_bool(true);
                w.write_bytes(&pkcs8);
                w.write_bool(false);
            },
        );
        reg.add(
            NS,
            export_params_id,
            format!("rsa{bits}_export_params_priv"),
            CompareMode::Exact,
            format!("RSA-{bits} ExportParameters(true)"),
            |w| {
                w.write_bool(true);
                w.write_bytes(&pkcs8);
                w.write_bool(true);
            },
        );
        reg.add(
            NS,
            export_params_id,
            format!("rsa{bits}_export_params_pubonly_err"),
            CompareMode::Error,
            format!("RSA-{bits} 公開鍵のみから秘密エクスポート拒否"),
            |w| {
                w.write_bool(false);
                w.write_bytes(&spki);
                w.write_bool(true);
            },
        );

        // 4. ImportParameters 往復（.NET 出力の RSAParameters をそのまま 4 環境へ再インポート） (6 件)
        reg.add_cross_orig_to_dotrs(
            NS,
            import_params_id,
            format!("rsa{bits}_import_params_pub_roundtrip"),
            CompareMode::Exact,
            format!("RSA-{bits} ExportParameters(false)->ImportParameters"),
            export_params_id,
            |w| {
                w.write_bool(true);
                w.write_bytes(&pkcs8);
                w.write_bool(false);
            },
            |_| {},
            None,
            None,
        );
        reg.add_cross_dotrs_to_orig(
            NS,
            import_params_id,
            format!("rsa{bits}_import_params_priv_roundtrip"),
            CompareMode::Exact,
            format!("RSA-{bits} dotrs ExportParameters(true)->4環境ImportParameters"),
            export_params_id,
            |w| {
                w.write_bool(true);
                w.write_bytes(&pkcs8);
                w.write_bool(true);
            },
            |_| {},
            ProduceDeterminism::ByteIdentical,
            None,
            None,
        );
    }

    // 5. 異常系：破損 DER / 余剰バイト / 不正 PEM / 不正 RSAParameters (14 件)
    let pkcs8_2048 = hex_bytes(RSA_2048_PKCS8_HEX);
    let spki_2048 = hex_bytes(RSA_2048_SPKI_HEX);
    let mut spki_trailing = spki_2048.clone();
    spki_trailing.push(0x00);
    let mut pkcs8_trailing = pkcs8_2048.clone();
    pkcs8_trailing.push(0x01);

    for (name, fmt, data) in [
        ("err_spki_empty", 2u8, vec![]),
        ("err_spki_truncated", 2u8, vec![0x30, 0x05, 0x02, 0x01]),
        ("err_spki_trailing_byte", 2u8, spki_trailing),
        ("err_pkcs8_trailing_byte", 6u8, pkcs8_trailing),
        ("err_pkcs1_pub_bad_tag", 0u8, vec![0x31, 0x02, 0x02, 0x00]),
        ("err_pkcs1_priv_empty", 4u8, vec![]),
        (
            "err_pem_wrong_label_spki",
            3u8,
            b"-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----\n".to_vec(),
        ),
        (
            "err_pem_unknown_label",
            8u8,
            b"-----BEGIN UNKNOWN KEY-----\nAAAA\n-----END UNKNOWN KEY-----\n".to_vec(),
        ),
        (
            "err_pem_encrypted_unsupported",
            8u8,
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
                .to_vec(),
        ),
    ] {
        reg.add(
            NS,
            import_fmt_id,
            name,
            CompareMode::Error,
            format!("不正鍵インポート拒否 ({name})"),
            |w| {
                w.write_u8(fmt);
                w.write_bytes(&data);
            },
        );
    }

    if let Some((n_be, e_be)) = extract_rsa_pub_from_spki(&spki_2048) {
        let mut even_n = n_be.clone();
        if let Some(last) = even_n.last_mut() {
            *last &= !1;
        }
        let mut lz_n = vec![0x00u8];
        lz_n.extend_from_slice(&n_be);
        let mut lz_e = vec![0x00u8];
        lz_e.extend_from_slice(&e_be);

        for (name, m, e, d_opt, crt_opt) in [
            ("err_params_even_n", even_n, e_be.clone(), None, false),
            ("err_params_leading_zero_n", lz_n, e_be.clone(), None, false),
            ("err_params_leading_zero_e", n_be.clone(), lz_e, None, false),
            ("err_params_bad_e_2", n_be.clone(), vec![2], None, false),
            (
                "err_params_partial_crt",
                n_be.clone(),
                e_be.clone(),
                Some(vec![3u8; 256]),
                true,
            ),
        ] {
            let is_strict_diff = name != "err_params_partial_crt";
            if is_strict_diff {
                reg.add_with_verifier(
                    NS,
                    import_params_id,
                    name,
                    CompareMode::Changed,
                    format!("不正 RSAParameters 厳格拒否 ({name}: dotrs はインポート時拒否)"),
                    |w| {
                        w.write_bytes(&m);
                        w.write_bytes(&e);
                        w.write_option(d_opt.as_deref(), |lw, b| lw.write_bytes(b));
                        w.write_option::<[u8], _>(None, |lw, b| lw.write_bytes(b));
                        for _ in 0..4 {
                            w.write_option::<[u8], _>(None, |lw, b| lw.write_bytes(b));
                        }
                    },
                    verify_dotrs_err_all,
                );
            } else {
                reg.add(
                    NS,
                    import_params_id,
                    name,
                    CompareMode::Error,
                    format!("不正 RSAParameters 拒否 ({name})"),
                    |w| {
                        w.write_bytes(&m);
                        w.write_bytes(&e);
                        w.write_option(d_opt.as_deref(), |lw, b| lw.write_bytes(b));
                        if crt_opt {
                            w.write_option(Some(vec![3u8; 128].as_slice()), |lw, b| {
                                lw.write_bytes(b)
                            });
                        } else {
                            w.write_option::<[u8], _>(None, |lw, b| lw.write_bytes(b));
                        }
                        for _ in 0..4 {
                            w.write_option::<[u8], _>(None, |lw, b| lw.write_bytes(b));
                        }
                    },
                );
            }
        }
    }

    // 6. 意図的仕様境界（Changed）: 1024-bit 鍵拒否 & d 単独インポート (2 件)
    reg.add_with_verifier(
        NS,
        boundary_id,
        "changed_reject_1024bit_key",
        CompareMode::Changed,
        "1024-bit 脆弱鍵の生成拒否（dotrs 厳格セキュリティ境界）",
        |w| {
            w.write_u8(0);
            w.write_bytes(&[]);
        },
        verify_dotrs_err_all,
    );
    reg.add_with_verifier(
        NS,
        boundary_id,
        "changed_import_d_only_params",
        CompareMode::Changed,
        "d 単独（CRT 省略）RSAParameters のインポート（dotrs 受理）",
        |w| {
            w.write_u8(1);
            w.write_bytes(&pkcs8_2048);
        },
        verify_dotrs_true_all,
    );
}

pub(super) fn verify_dotrs_err_all(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res
            .as_ref()
            .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] ExpectedError を期待しましたが {:?}",
                out.status
            ));
        }
    }
    Ok(())
}

fn verify_dotrs_true_all(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res
            .as_ref()
            .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] Ok を期待しましたが {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !ok {
            return Err(format!("[{env}] 結果が false でした"));
        }
    }
    Ok(())
}
