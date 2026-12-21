use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::{RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    ALG_SHA1, ALG_SHA256, ALG_SHA384, ALG_SHA512, NS, decode_hex, expect_ok_bytes,
    verify_dotrs_bool_true, verify_exact_and_hex, write_opt_bytes,
};

pub fn register(reg: &mut SuiteRegistry) {
    register_hkdf(reg);
    register_pbkdf2(reg);
}

fn verify_hkdf_empty_out(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    match orig {
        Ok(o) if o.status == RpcStatus::Ok => {
            let b = expect_ok_bytes("csharp", orig)?;
            if !b.is_empty() {
                return Err(format!(
                    "[csharp] 空出力期待ですが {} バイト返却されました",
                    b.len()
                ));
            }
        }
        Ok(o) if o.status == RpcStatus::ExpectedError => {}
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }

    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let b = expect_ok_bytes(env, res)?;
        if !b.is_empty() {
            return Err(format!(
                "[{env}] 空出力期待ですが {} バイト返却されました",
                b.len()
            ));
        }
    }
    Ok(())
}

fn verify_pbkdf2_empty_out(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    match orig {
        Ok(o) if o.status == RpcStatus::Ok => {
            let b = expect_ok_bytes("csharp", orig)?;
            if !b.is_empty() {
                return Err(format!(
                    "[csharp] 空出力期待ですが {} バイト返却されました",
                    b.len()
                ));
            }
        }
        Ok(o) if o.status == RpcStatus::ExpectedError => {}
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }

    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        check_expected_error_env(env, res)?;
    }
    Ok(())
}

fn check_expected_error_env(env: &str, res: &Result<RpcOutcome, String>) -> Result<(), String> {
    match res {
        Ok(o) if o.status == RpcStatus::ExpectedError => Ok(()),
        Ok(o) => Err(format!(
            "[{env}] ExpectedError (Status=1) を期待しましたが {:?} でした",
            o.status
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn register_hkdf(reg: &mut SuiteRegistry) {
    let ext_id = "System.Security.Cryptography.Hkdf.Extract";
    let exp_id = "System.Security.Cryptography.Hkdf.Expand";
    let der_id = "System.Security.Cryptography.Hkdf.DeriveKey";

    // RFC 5869 TC 1 (SHA-256)
    let tc1_ikm = [0x0bu8; 22];
    let tc1_salt: Vec<u8> = (0x00u8..=0x0cu8).collect();
    let tc1_info: Vec<u8> = (0xf0u8..=0xf9u8).collect();
    let tc1_prk_hex = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5";
    let tc1_prk = decode_hex(tc1_prk_hex).unwrap_or_default();

    // RFC 5869 TC 2 (SHA-256, 80B inputs -> 82B output)
    let tc2_ikm: Vec<u8> = (0x00u8..=0x4fu8).collect();
    let tc2_salt: Vec<u8> = (0x60u8..=0xafu8).collect();
    let tc2_info: Vec<u8> = (0xb0u8..=0xffu8).collect();
    let tc2_prk_hex = "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244";
    let tc2_prk = decode_hex(tc2_prk_hex).unwrap_or_default();

    // RFC 5869 TC 3 (SHA-256, zero-length salt & info)
    let tc3_prk_hex = "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04";
    let tc3_prk = decode_hex(tc3_prk_hex).unwrap_or_default();

    // TC 1: Extract / Expand / DeriveKey
    reg.add_with_verifier(
        NS,
        ext_id,
        "hkdf_sha256_rfc5869_tc1_extract",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC1 Extract",
        |w| {
            w.write_u8(ALG_SHA256);
            write_opt_bytes(w, Some(&tc1_salt));
            w.write_bytes(&tc1_ikm);
        },
        |r| {
            verify_exact_and_hex(
                r,
                "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            )
        },
    );
    reg.add_with_verifier(
        NS,
        exp_id,
        "hkdf_sha256_rfc5869_tc1_expand",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC1 Expand (42B)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(&tc1_prk);
            w.write_bytes(&tc1_info);
            w.write_u32(42);
        },
        |r| verify_exact_and_hex(r, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
    );
    reg.add_with_verifier(
        NS,
        der_id,
        "hkdf_sha256_rfc5869_tc1_derive",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC1 DeriveKey (42B)",
        |w| {
            w.write_u8(ALG_SHA256);
            write_opt_bytes(w, Some(&tc1_salt));
            w.write_bytes(&tc1_ikm);
            w.write_bytes(&tc1_info);
            w.write_u32(42);
        },
        |r| verify_exact_and_hex(r, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
    );

    // TC 2: 80B inputs -> 82B output
    reg.add_with_verifier(
        NS,
        ext_id,
        "hkdf_sha256_rfc5869_tc2_extract",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC2 Extract (80B)",
        |w| {
            w.write_u8(ALG_SHA256);
            write_opt_bytes(w, Some(&tc2_salt));
            w.write_bytes(&tc2_ikm);
        },
        |r| {
            verify_exact_and_hex(
                r,
                "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            )
        },
    );
    reg.add_with_verifier(
        NS,
        exp_id,
        "hkdf_sha256_rfc5869_tc2_expand",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC2 Expand (82B)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(&tc2_prk);
            w.write_bytes(&tc2_info);
            w.write_u32(82);
        },
        |r| verify_exact_and_hex(r, "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
    );
    reg.add_with_verifier(
        NS,
        der_id,
        "hkdf_sha256_rfc5869_tc2_derive",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC2 DeriveKey (82B)",
        |w| {
            w.write_u8(ALG_SHA256);
            write_opt_bytes(w, Some(&tc2_salt));
            w.write_bytes(&tc2_ikm);
            w.write_bytes(&tc2_info);
            w.write_u32(82);
        },
        |r| verify_exact_and_hex(r, "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
    );

    // TC 3: None salt & Some(empty) salt, empty info
    reg.add_with_verifier(
        NS,
        ext_id,
        "hkdf_sha256_rfc5869_tc3_extract_none_salt",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC3 Extract (salt=None)",
        |w| {
            w.write_u8(ALG_SHA256);
            write_opt_bytes(w, None);
            w.write_bytes(&tc1_ikm);
        },
        |r| {
            verify_exact_and_hex(
                r,
                "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            )
        },
    );
    reg.add_with_verifier(
        NS,
        ext_id,
        "hkdf_sha256_rfc5869_tc3_extract_empty_salt",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC3 Extract (salt=Some(&[]))",
        |w| {
            w.write_u8(ALG_SHA256);
            write_opt_bytes(w, Some(&[]));
            w.write_bytes(&tc1_ikm);
        },
        |r| {
            verify_exact_and_hex(
                r,
                "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            )
        },
    );
    reg.add_with_verifier(
        NS,
        exp_id,
        "hkdf_sha256_rfc5869_tc3_expand",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC3 Expand (42B)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(&tc3_prk);
            w.write_bytes(&[]);
            w.write_u32(42);
        },
        |r| verify_exact_and_hex(r, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
    );
    reg.add_with_verifier(
        NS,
        der_id,
        "hkdf_sha256_rfc5869_tc3_derive_none_salt",
        CompareMode::Exact,
        "HKDF-SHA256 RFC 5869 TC3 DeriveKey (salt=None)",
        |w| {
            w.write_u8(ALG_SHA256);
            write_opt_bytes(w, None);
            w.write_bytes(&tc1_ikm);
            w.write_bytes(&[]);
            w.write_u32(42);
        },
        |r| verify_exact_and_hex(r, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
    );

    // SHA-256 / SHA-384 / SHA-512 共通正常・境界・異常ケース
    for (alg_name, alg, prk_size, max_out) in [
        ("sha256", ALG_SHA256, 32usize, 8160u32),
        ("sha384", ALG_SHA384, 48usize, 12240u32),
        ("sha512", ALG_SHA512, 64usize, 16320u32),
    ] {
        let valid_prk = vec![0x44u8; prk_size];
        let short_prk = vec![0x44u8; prk_size.saturating_sub(1)];

        reg.add(
            NS,
            ext_id,
            format!("hkdf_{alg_name}_extract_utf8"),
            CompareMode::Exact,
            format!("HKDF-{alg_name} Extract UTF-8 salt/ikm"),
            |w| {
                w.write_u8(alg);
                write_opt_bytes(w, Some("ソルト🔑".as_bytes()));
                w.write_bytes("共有秘密🗝️".as_bytes());
            },
        );
        reg.add(
            NS,
            ext_id,
            format!("hkdf_{alg_name}_extract_empty_ikm_none_salt"),
            CompareMode::Exact,
            format!("HKDF-{alg_name} Extract 空IKM・salt=None"),
            |w| {
                w.write_u8(alg);
                write_opt_bytes(w, None);
                w.write_bytes(&[]);
            },
        );
        reg.add(
            NS,
            exp_id,
            format!("hkdf_{alg_name}_expand_max_output"),
            CompareMode::Exact,
            format!("HKDF-{alg_name} Expand 最大長境界 ({max_out}B)"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(&valid_prk);
                w.write_bytes(b"max-boundary");
                w.write_u32(max_out);
            },
        );
        reg.add(
            NS,
            der_id,
            format!("hkdf_{alg_name}_derive_max_output"),
            CompareMode::Exact,
            format!("HKDF-{alg_name} DeriveKey 最大長境界 ({max_out}B)"),
            |w| {
                w.write_u8(alg);
                write_opt_bytes(w, Some(b"salt"));
                w.write_bytes(b"ikm-material");
                w.write_bytes(b"max-boundary");
                w.write_u32(max_out);
            },
        );

        reg.add_with_verifier(
            NS,
            exp_id,
            format!("hkdf_{alg_name}_expand_zero_len_changed"),
            CompareMode::Changed,
            format!("HKDF-{alg_name} Expand 空出力 (0B)"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(&valid_prk);
                w.write_bytes(b"info");
                w.write_u32(0);
            },
            verify_hkdf_empty_out,
        );
        reg.add_with_verifier(
            NS,
            der_id,
            format!("hkdf_{alg_name}_derive_zero_len_changed"),
            CompareMode::Changed,
            format!("HKDF-{alg_name} DeriveKey 空出力 (0B)"),
            |w| {
                w.write_u8(alg);
                write_opt_bytes(w, None);
                w.write_bytes(b"ikm");
                w.write_bytes(b"info");
                w.write_u32(0);
            },
            verify_hkdf_empty_out,
        );

        reg.add(
            NS,
            exp_id,
            format!("hkdf_{alg_name}_expand_short_prk_error"),
            CompareMode::Error,
            format!(
                "HKDF-{alg_name} PRK長不足 ({}B < {prk_size}B)",
                short_prk.len()
            ),
            |w| {
                w.write_u8(alg);
                w.write_bytes(&short_prk);
                w.write_bytes(b"info");
                w.write_u32(32);
            },
        );
        reg.add(
            NS,
            exp_id,
            format!("hkdf_{alg_name}_expand_over_max_error"),
            CompareMode::Error,
            format!(
                "HKDF-{alg_name} Expand 最大長超過 ({}B)",
                max_out.saturating_add(1)
            ),
            |w| {
                w.write_u8(alg);
                w.write_bytes(&valid_prk);
                w.write_bytes(b"info");
                w.write_u32(max_out.saturating_add(1));
            },
        );
        reg.add(
            NS,
            der_id,
            format!("hkdf_{alg_name}_derive_over_max_error"),
            CompareMode::Error,
            format!(
                "HKDF-{alg_name} DeriveKey 最大長超過 ({}B)",
                max_out.saturating_add(1)
            ),
            |w| {
                w.write_u8(alg);
                write_opt_bytes(w, None);
                w.write_bytes(b"ikm");
                w.write_bytes(b"info");
                w.write_u32(max_out.saturating_add(1));
            },
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Hkdf.DotrsExtensions",
        "hkdf_constants_derive_array_and_error_zeroize",
        CompareMode::DotrsOnly,
        "HKDF PRK_SIZE/MAX_OUTPUT_SIZE・derive_array・エラー時ゼロ化検証",
        |_| {},
        verify_dotrs_bool_true,
    );
}

fn register_pbkdf2(reg: &mut SuiteRegistry) {
    let der_id = "System.Security.Cryptography.Pbkdf2.Derive";

    // RFC 6070 PBKDF2-HMAC-SHA1 公式テストベクタ
    reg.add_with_verifier(
        NS,
        der_id,
        "pbkdf2_sha1_rfc6070_tc1_c1",
        CompareMode::Exact,
        "PBKDF2-HMAC-SHA1 RFC 6070 TC1 (c=1, 20B)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(b"password");
            w.write_bytes(b"salt");
            w.write_u32(1);
            w.write_u32(20);
        },
        |r| verify_exact_and_hex(r, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
    );
    reg.add_with_verifier(
        NS,
        der_id,
        "pbkdf2_sha1_rfc6070_tc2_c2",
        CompareMode::Exact,
        "PBKDF2-HMAC-SHA1 RFC 6070 TC2 (c=2, 20B)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(b"password");
            w.write_bytes(b"salt");
            w.write_u32(2);
            w.write_u32(20);
        },
        |r| verify_exact_and_hex(r, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
    );
    reg.add_with_verifier(
        NS,
        der_id,
        "pbkdf2_sha1_rfc6070_tc3_c4096",
        CompareMode::Exact,
        "PBKDF2-HMAC-SHA1 RFC 6070 TC3 (c=4096, 20B)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(b"password");
            w.write_bytes(b"salt");
            w.write_u32(4096);
            w.write_u32(20);
        },
        |r| verify_exact_and_hex(r, "4b007901b765489abead49d926f721d065a429c1"),
    );
    reg.add_with_verifier(
        NS,
        der_id,
        "pbkdf2_sha1_rfc6070_tc4_25bytes",
        CompareMode::Exact,
        "PBKDF2-HMAC-SHA1 RFC 6070 TC4 (c=4096, 25B 複数ブロック)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(b"passwordPASSWORDpassword");
            w.write_bytes(b"saltSALTsaltSALTsaltSALTsaltSALTsalt");
            w.write_u32(4096);
            w.write_u32(25);
        },
        |r| verify_exact_and_hex(r, "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"),
    );
    reg.add_with_verifier(
        NS,
        der_id,
        "pbkdf2_sha1_rfc6070_tc5_nul_bytes",
        CompareMode::Exact,
        "PBKDF2-HMAC-SHA1 RFC 6070 TC5 (NULバイト混入, 16B)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(b"pass\0word");
            w.write_bytes(b"sa\0lt");
            w.write_u32(4096);
            w.write_u32(16);
        },
        |r| verify_exact_and_hex(r, "56fa6aa75548099dcc37d7f03425e0c3"),
    );

    // SHA-256 / 384 / 512 / 1 正常・境界・異常ケース
    for (alg_name, alg) in [
        ("sha256", ALG_SHA256),
        ("sha384", ALG_SHA384),
        ("sha512", ALG_SHA512),
        ("sha1", ALG_SHA1),
    ] {
        reg.add(
            NS,
            der_id,
            format!("pbkdf2_{alg_name}_c1_1byte"),
            CompareMode::Exact,
            format!("PBKDF2-{alg_name} c=1, 1B 最小出力"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(b"password");
                w.write_bytes(b"salt");
                w.write_u32(1);
                w.write_u32(1);
            },
        );
        reg.add(
            NS,
            der_id,
            format!("pbkdf2_{alg_name}_c4096_multiblock_100b"),
            CompareMode::Exact,
            format!("PBKDF2-{alg_name} c=4096, 100B 複数ブロック"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(b"correct-horse-battery-staple");
                w.write_bytes(b"unique-application-salt-2026");
                w.write_u32(4096);
                w.write_u32(100);
            },
        );
        reg.add(
            NS,
            der_id,
            format!("pbkdf2_{alg_name}_empty_pw_and_salt"),
            CompareMode::Exact,
            format!("PBKDF2-{alg_name} 空パスワード・空ソルト"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(b"");
                w.write_bytes(b"");
                w.write_u32(2);
                w.write_u32(32);
            },
        );
        reg.add(
            NS,
            der_id,
            format!("pbkdf2_{alg_name}_utf8_pw_and_salt"),
            CompareMode::Exact,
            format!("PBKDF2-{alg_name} マルチバイト UTF-8"),
            |w| {
                w.write_u8(alg);
                w.write_bytes("パスワード🔐日本語".as_bytes());
                w.write_bytes("ソルト🧂境界".as_bytes());
                w.write_u32(64);
                w.write_u32(48);
            },
        );
        reg.add(
            NS,
            der_id,
            format!("pbkdf2_{alg_name}_iter_zero_error"),
            CompareMode::Error,
            format!("PBKDF2-{alg_name} 反復回数0拒否"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(b"password");
                w.write_bytes(b"salt");
                w.write_u32(0);
                w.write_u32(32);
            },
        );
        reg.add_with_verifier(
            NS,
            der_id,
            format!("pbkdf2_{alg_name}_empty_out_changed"),
            CompareMode::Changed,
            format!("PBKDF2-{alg_name} 空出力 (0B) 仕様差分"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(b"password");
                w.write_bytes(b"salt");
                w.write_u32(1);
                w.write_u32(0);
            },
            verify_pbkdf2_empty_out,
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Pbkdf2.DotrsErrorZeroize",
        "pbkdf2_error_kinds_and_output_zeroize",
        CompareMode::DotrsOnly,
        "PBKDF2 InvalidParameter/InvalidOutputLength・エラー時ゼロ化検証",
        |_| {},
        verify_dotrs_bool_true,
    );
}
