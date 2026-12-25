use alloc::format;
use alloc::string::String;
use alloc::vec;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};

use super::part1_keys_and_params::verify_dotrs_err_all;
use super::test_keys::{
    RSA_2048_PKCS8_HEX, RSA_2048_SPKI_HEX, RSA_3072_PKCS8_HEX, RSA_3072_SPKI_HEX,
    RSA_4096_PKCS8_HEX, RSA_4096_SPKI_HEX,
};
use super::{NS, hex_bytes, make_pattern};

const PAD_PKCS1: u8 = 0;
const PAD_PSS: u8 = 1;

fn verify_sha3_caps(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o_out = orig
        .as_ref()
        .map_err(|e| format!("[csharp] 通信エラー: {e}"))?;
    if o_out.status != RpcStatus::Ok {
        return Err(format!(
            "[csharp] Status=0 を期待しましたが {:?}",
            o_out.status
        ));
    }
    let mut or = PayloadReader::new(&o_out.payload);
    for _ in 0..9 {
        let _ = or.read_bool().map_err(|e| format!("[csharp] {e}"))?;
    }
    or.ensure_exhausted().map_err(|e| format!("[csharp] {e}"))?;

    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res
            .as_ref()
            .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] Status=0 を期待しました"));
        }
        let mut r = PayloadReader::new(&out.payload);
        for _ in 0..9 {
            if !r.read_bool().map_err(|e| format!("[{env}] {e}"))? {
                return Err(format!("[{env}] RSA SHA-3 capability が false でした"));
            }
        }
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    let cap_id = "System.Security.Cryptography.Rsa.Sha3Capabilities";
    let sign_data_id = "System.Security.Cryptography.Rsa.SignData";
    let sign_hash_id = "System.Security.Cryptography.Rsa.SignHash";
    let verify_data_id = "System.Security.Cryptography.Rsa.VerifyData";
    let verify_hash_id = "System.Security.Cryptography.Rsa.VerifyHash";
    let sign_pss_det_id = "System.Security.Cryptography.Rsa.SignPssDeterministic";

    let pkcs8_2048 = hex_bytes(RSA_2048_PKCS8_HEX);
    let spki_2048 = hex_bytes(RSA_2048_SPKI_HEX);

    // 1. ホスト .NET 11 の RSA SHA-3 対応プローブ (1 件)
    reg.add_with_verifier(
        NS,
        cap_id,
        "rsa_sha3_capabilities_probe",
        CompareMode::OsSpecific,
        "ホスト .NET 11 RSA の SHA3-256/384/512 対応実行時プローブ",
        |w| w.write_bytes(&pkcs8_2048),
        verify_sha3_caps,
    );

    let keys = [
        ("2048", RSA_2048_PKCS8_HEX, RSA_2048_SPKI_HEX, 256usize),
        ("3072", RSA_3072_PKCS8_HEX, RSA_3072_SPKI_HEX, 384usize),
        ("4096", RSA_4096_PKCS8_HEX, RSA_4096_SPKI_HEX, 512usize),
    ];

    let msgs: [(&str, alloc::vec::Vec<u8>); 3] = [
        ("empty", vec![]),
        ("short", b"dotrs-rsa-conformance-msg".to_vec()),
        ("long", make_pattern(1033, 0x42)),
    ];

    let mut true_payload = PayloadWriter::new();
    true_payload.write_bool(true);
    let expect_true = true_payload.into_vec();

    // 2. PKCS#1 v1.5 SignData / SignHash 4 環境 1 バイト完全一致 (36 件)
    for &(bits, pkcs8_hex, _, _) in &keys {
        let pkcs8 = hex_bytes(pkcs8_hex);
        for &(h_code, h_name, h_len) in &[
            (0u8, "sha1", 20usize),
            (1u8, "sha256", 32usize),
            (2u8, "sha384", 48usize),
            (3u8, "sha512", 64usize),
        ] {
            for (m_label, m_bytes) in &msgs {
                reg.add(
                    NS,
                    sign_data_id,
                    format!("rsa{bits}_pkcs1_sign_{h_name}_{m_label}"),
                    CompareMode::Exact,
                    format!("RSA-{bits} PKCS#1 v1.5 SignData ({h_name}, {m_label})"),
                    |w| {
                        w.write_bytes(&pkcs8);
                        w.write_bool(true);
                        w.write_u8(h_code);
                        w.write_u8(PAD_PKCS1);
                        w.write_bytes(m_bytes);
                    },
                );
            }
            let digest = make_pattern(h_len, h_code.wrapping_add(11));
            reg.add(
                NS,
                sign_hash_id,
                format!("rsa{bits}_pkcs1_sign_hash_{h_name}"),
                CompareMode::Exact,
                format!("RSA-{bits} PKCS#1 v1.5 SignHash ({h_name})"),
                |w| {
                    w.write_bytes(&pkcs8);
                    w.write_bool(true);
                    w.write_u8(h_code);
                    w.write_u8(PAD_PKCS1);
                    w.write_bytes(&digest);
                },
            );
        }
    }

    // 3. SHA3-256 / 384 / 512 PKCS#1 v1.5 ＆ PSS 突合 (12 件)
    for &(h_code, h_name, h_len) in &[
        (4u8, "sha3_256", 32usize),
        (5u8, "sha3_384", 48usize),
        (6u8, "sha3_512", 64usize),
    ] {
        let msg = b"dotrs-rsa-sha3-rfc9688";
        // .NET 11 (Windows CNG) は SHA-3 PKCS#1 v1.5 署名生成で明示 NULL (05 00) 付き DigestInfo を出力、
        // dotrs は RFC 9688 準拠で parameters 省略 (ABSENT) を出力するため Changed として 3 環境一致＋双方向相互検証を行う
        reg.add_with_verifier(
            NS,
            sign_data_id,
            format!("rsa2048_pkcs1_sign_{h_name}"),
            CompareMode::Changed,
            format!("RSA-2048 PKCS#1 v1.5 SignData ({h_name}: RFC 9688 ABSENT vs .NET NULL)"),
            |w| {
                w.write_bytes(&pkcs8_2048);
                w.write_bool(true);
                w.write_u8(h_code);
                w.write_u8(PAD_PKCS1);
                w.write_bytes(msg);
            },
            verify_sha3_pkcs1_sign_diff,
        );
        reg.add_cross_orig_to_dotrs(
            NS,
            verify_data_id,
            format!("rsa2048_pkcs1_verify_dotnet_to_dotrs_{h_name}"),
            CompareMode::Exact,
            format!("RSA-2048 PKCS#1 v1.5 ({h_name}) .NET NULL付き生成→4環境検証"),
            sign_data_id,
            |w| {
                w.write_bytes(&pkcs8_2048);
                w.write_bool(true);
                w.write_u8(h_code);
                w.write_u8(PAD_PKCS1);
                w.write_bytes(msg);
            },
            |w| {
                w.write_bytes(&spki_2048);
                w.write_u8(h_code);
                w.write_u8(PAD_PKCS1);
                w.write_bytes(msg);
            },
            Some(expect_true.clone()),
            None,
        );
        reg.add_cross_orig_to_dotrs(
            NS,
            verify_data_id,
            format!("rsa2048_pss_verify_dotnet_to_dotrs_{h_name}"),
            CompareMode::Exact,
            format!("RSA-2048 PSS ({h_name}) .NET生成→4環境検証"),
            sign_data_id,
            |w| {
                w.write_bytes(&pkcs8_2048);
                w.write_bool(true);
                w.write_u8(h_code);
                w.write_u8(PAD_PSS);
                w.write_bytes(msg);
            },
            |w| {
                w.write_bytes(&spki_2048);
                w.write_u8(h_code);
                w.write_u8(PAD_PSS);
                w.write_bytes(msg);
            },
            Some(expect_true.clone()),
            None,
        );
        let salt = make_pattern(h_len, h_code.wrapping_add(0x40));
        reg.add_cross_dotrs_to_orig(
            NS,
            verify_data_id,
            format!("rsa2048_pss_verify_dotrs_to_dotnet_{h_name}"),
            CompareMode::Exact,
            format!("RSA-2048 PSS ({h_name}) dotrs決定論生成→4環境検証"),
            sign_pss_det_id,
            |w| {
                w.write_bytes(&pkcs8_2048);
                w.write_u8(h_code);
                w.write_bytes(msg);
                w.write_bytes(&salt);
            },
            |w| {
                w.write_bytes(&spki_2048);
                w.write_u8(h_code);
                w.write_u8(PAD_PSS);
                w.write_bytes(msg);
            },
            ProduceDeterminism::ByteIdentical,
            Some(expect_true.clone()),
            None,
        );
        // dotrs の PKCS#1 v1.5 SHA3 署名を 4 環境検証
        reg.add_cross_dotrs_to_orig(
            NS,
            verify_data_id,
            format!("rsa2048_pkcs1_verify_dotrs_to_dotnet_{h_name}"),
            CompareMode::Exact,
            format!("RSA-2048 PKCS#1 v1.5 ({h_name}) dotrs生成→4環境検証"),
            sign_data_id,
            |w| {
                w.write_bytes(&pkcs8_2048);
                w.write_bool(true);
                w.write_u8(h_code);
                w.write_u8(PAD_PKCS1);
                w.write_bytes(msg);
            },
            |w| {
                w.write_bytes(&spki_2048);
                w.write_u8(h_code);
                w.write_u8(PAD_PKCS1);
                w.write_bytes(msg);
            },
            ProduceDeterminism::ByteIdentical,
            Some(expect_true.clone()),
            None,
        );
    }

    // 4. RSA-PSS 双方向相互検証（2048/3072/4096 × SHA-256/384/512/1 = 16 件）
    for &(bits, pkcs8_hex, spki_hex, _) in &keys {
        let pkcs8 = hex_bytes(pkcs8_hex);
        let spki = hex_bytes(spki_hex);
        let msg = b"rsa-pss-cross-verify";
        for &(h_code, h_name, h_len) in &[
            (1u8, "sha256", 32usize),
            (2u8, "sha384", 48usize),
            (3u8, "sha512", 64usize),
        ] {
            reg.add_cross_orig_to_dotrs(
                NS,
                verify_data_id,
                format!("rsa{bits}_pss_dotnet_to_dotrs_{h_name}"),
                CompareMode::Exact,
                format!("RSA-{bits} PSS ({h_name}) .NET生成→4環境検証"),
                sign_data_id,
                |w| {
                    w.write_bytes(&pkcs8);
                    w.write_bool(true);
                    w.write_u8(h_code);
                    w.write_u8(PAD_PSS);
                    w.write_bytes(msg);
                },
                |w| {
                    w.write_bytes(&spki);
                    w.write_u8(h_code);
                    w.write_u8(PAD_PSS);
                    w.write_bytes(msg);
                },
                Some(expect_true.clone()),
                None,
            );
            let salt = make_pattern(h_len, bits.as_bytes().first().copied().unwrap_or(0));
            reg.add_cross_dotrs_to_orig(
                NS,
                verify_data_id,
                format!("rsa{bits}_pss_dotrs_to_dotnet_{h_name}"),
                CompareMode::Exact,
                format!("RSA-{bits} PSS ({h_name}) dotrs決定論生成→4環境検証"),
                sign_pss_det_id,
                |w| {
                    w.write_bytes(&pkcs8);
                    w.write_u8(h_code);
                    w.write_bytes(msg);
                    w.write_bytes(&salt);
                },
                |w| {
                    w.write_bytes(&spki);
                    w.write_u8(h_code);
                    w.write_u8(PAD_PSS);
                    w.write_bytes(msg);
                },
                ProduceDeterminism::ByteIdentical,
                Some(expect_true.clone()),
                None,
            );
        }
    }

    // 5. 署名検証異常系（false 一致 6 件 + ExpectedError 一致 4 件）
    let msg = b"rsa-verify-negative";
    let mut false_payload = PayloadWriter::new();
    false_payload.write_bool(false);
    let expect_false = false_payload.into_vec();

    // 別メッセージで検証 -> false
    reg.add_cross_orig_to_dotrs(
        NS,
        verify_data_id,
        "rsa2048_pkcs1_verify_wrong_msg",
        CompareMode::Exact,
        "PKCS#1 v1.5 別メッセージ検証 false 一致",
        sign_data_id,
        |w| {
            w.write_bytes(&pkcs8_2048);
            w.write_bool(true);
            w.write_u8(1);
            w.write_u8(PAD_PKCS1);
            w.write_bytes(msg);
        },
        |w| {
            w.write_bytes(&spki_2048);
            w.write_u8(1);
            w.write_u8(PAD_PKCS1);
            w.write_bytes(b"rsa-verify-TAMPERED");
        },
        Some(expect_false.clone()),
        None,
    );
    // 別ハッシュで検証 -> false
    reg.add_cross_orig_to_dotrs(
        NS,
        verify_data_id,
        "rsa2048_pkcs1_verify_wrong_hash",
        CompareMode::Exact,
        "PKCS#1 v1.5 別ハッシュ検証 false 一致",
        sign_data_id,
        |w| {
            w.write_bytes(&pkcs8_2048);
            w.write_bool(true);
            w.write_u8(1);
            w.write_u8(PAD_PKCS1);
            w.write_bytes(msg);
        },
        |w| {
            w.write_bytes(&spki_2048);
            w.write_u8(2);
            w.write_u8(PAD_PKCS1);
            w.write_bytes(msg);
        },
        Some(expect_false.clone()),
        None,
    );
    // 別パディング（PKCS#1 署名を PSS 検証） -> false
    reg.add_cross_orig_to_dotrs(
        NS,
        verify_data_id,
        "rsa2048_verify_wrong_padding",
        CompareMode::Exact,
        "PKCS#1 署名を PSS 検証 false 一致",
        sign_data_id,
        |w| {
            w.write_bytes(&pkcs8_2048);
            w.write_bool(true);
            w.write_u8(1);
            w.write_u8(PAD_PKCS1);
            w.write_bytes(msg);
        },
        |w| {
            w.write_bytes(&spki_2048);
            w.write_u8(1);
            w.write_u8(PAD_PSS);
            w.write_bytes(msg);
        },
        Some(expect_false.clone()),
        None,
    );
    // 長さ不正 & s >= n -> false
    for (name, bad_sig) in [
        ("rsa2048_verify_short_sig", vec![0x01u8; 255]),
        ("rsa2048_verify_long_sig", vec![0x01u8; 257]),
        ("rsa2048_verify_sig_ge_n", vec![0xFFu8; 256]),
    ] {
        reg.add_with_verifier(
            NS,
            verify_data_id,
            name,
            CompareMode::Exact,
            format!("不正署名 {name} の false 一致"),
            |w| {
                w.write_bytes(&spki_2048);
                w.write_u8(1);
                w.write_u8(PAD_PKCS1);
                w.write_bytes(msg);
                w.write_bytes(&bad_sig);
            },
            |r| verify_all_bool(r, false),
        );
    }
    // ハッシュ長不一致 & 公開鍵署名拒否 -> Error
    reg.add(
        NS,
        sign_hash_id,
        "err_sign_hash_bad_len",
        CompareMode::Error,
        "SignHash ハッシュ長不一致拒否",
        |w| {
            w.write_bytes(&pkcs8_2048);
            w.write_bool(true);
            w.write_u8(1);
            w.write_u8(PAD_PKCS1);
            w.write_bytes(&[0u8; 31]);
        },
    );
    reg.add_with_verifier(
        NS,
        verify_hash_id,
        "err_verify_hash_bad_len",
        CompareMode::Changed,
        "VerifyHash ハッシュ長不一致（csharp は Ok(false)、dotrs は ExpectedError 厳格拒否）",
        |w| {
            w.write_bytes(&spki_2048);
            w.write_u8(1);
            w.write_u8(PAD_PKCS1);
            w.write_bytes(&[0u8; 31]);
            w.write_bytes(&vec![0u8; 256]);
        },
        verify_csharp_false_dotrs_err,
    );
    reg.add(
        NS,
        sign_data_id,
        "err_sign_with_pub_only",
        CompareMode::Error,
        "公開鍵のみでの署名拒否",
        |w| {
            w.write_bytes(&spki_2048);
            w.write_bool(false);
            w.write_u8(1);
            w.write_u8(PAD_PKCS1);
            w.write_bytes(msg);
        },
    );
}

fn verify_sha3_pkcs1_sign_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o_out = orig
        .as_ref()
        .map_err(|e| format!("[csharp] 通信エラー: {e}"))?;
    if o_out.status != RpcStatus::Ok {
        return Err(format!(
            "[csharp] Status=0 を期待しましたが {:?}",
            o_out.status
        ));
    }
    let mut or = PayloadReader::new(&o_out.payload);
    let o_sig = or.read_bytes().map_err(|e| format!("[csharp] {e}"))?;
    or.ensure_exhausted().map_err(|e| format!("[csharp] {e}"))?;
    if o_sig.len() != 256 {
        return Err(format!("[csharp] 署名長不一致: {}", o_sig.len()));
    }

    let mut win_sig = None;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res
            .as_ref()
            .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] Status=0 を期待しました"));
        }
        let mut r = PayloadReader::new(&out.payload);
        let sig = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if sig.len() != 256 {
            return Err(format!("[{env}] 署名長不一致: {}", sig.len()));
        }
        match win_sig {
            None => win_sig = Some(sig.to_vec()),
            Some(ref w) if w.as_slice() != sig => {
                return Err(format!("[{env}] dotrs 3 環境間で署名が一致しません"));
            }
            _ => {}
        }
    }
    Ok(())
}

fn verify_csharp_false_dotrs_err(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o_out = orig
        .as_ref()
        .map_err(|e| format!("[csharp] 通信エラー: {e}"))?;
    if o_out.status != RpcStatus::Ok {
        return Err(format!(
            "[csharp] Status=0 (false) を期待しましたが {:?}",
            o_out.status
        ));
    }
    let mut r = PayloadReader::new(&o_out.payload);
    let val = r.read_bool().map_err(|e| format!("[csharp] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[csharp] {e}"))?;
    if val {
        return Err(String::from("[csharp] 不正ハッシュ長で true が返りました"));
    }
    verify_dotrs_err_all(resp)
}

fn verify_all_bool(resp: &FourEnvResponses, expected: bool) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res
            .as_ref()
            .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] Status=0 を期待しました"));
        }
        let mut r = PayloadReader::new(&out.payload);
        let val = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if val != expected {
            return Err(format!(
                "[{env}] bool 不一致: actual={val}, expected={expected}"
            ));
        }
    }
    Ok(())
}
