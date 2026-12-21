use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    ALG_SHA1, ALG_SHA256, ALG_SHA384, ALG_SHA512, NS, decode_hex, verify_dotrs_bool_true,
    verify_exact_and_hex,
};

pub fn register(reg: &mut SuiteRegistry) {
    register_hmac(reg);
}

fn register_hmac(reg: &mut SuiteRegistry) {
    let one_id = "System.Security.Cryptography.Hmac.OneShot";
    let inc_id = "System.Security.Cryptography.Hmac.Incremental";
    let ver_id = "System.Security.Cryptography.Hmac.Verify";

    let key_tc1 = [0x0bu8; 20];
    let data_tc1 = b"Hi There";
    let key_tc2 = b"Jefe";
    let data_tc2 = b"what do ya want for nothing?";
    let key_tc3 = [0xaau8; 20];
    let data_tc3 = [0xddu8; 50];
    let key_tc4: Vec<u8> = (1u8..=25u8).collect();
    let data_tc4 = [0xcdu8; 50];
    let key_tc5 = [0x0cu8; 20];
    let data_tc5 = b"Test With Truncation";
    let key_tc6_131 = [0xaau8; 131];
    let data_tc6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let data_tc7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";

    // RFC 4231 TC 2 公式ハッシュタグ検証 (SHA-256 / 384 / 512) + RFC 2202 TC 2 (SHA-1)
    let tag2_256 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    let tag2_384 = "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649";
    let tag2_512 = "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737";
    let tag2_sha1 = "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79";

    reg.add_with_verifier(
        NS,
        one_id,
        "hmac_sha256_rfc4231_tc2",
        CompareMode::Exact,
        "HMAC-SHA256 RFC 4231 TC2",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(key_tc2);
            w.write_bytes(data_tc2);
        },
        |r| {
            verify_exact_and_hex(
                r,
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            )
        },
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "hmac_sha384_rfc4231_tc2",
        CompareMode::Exact,
        "HMAC-SHA384 RFC 4231 TC2",
        |w| {
            w.write_u8(ALG_SHA384);
            w.write_bytes(key_tc2);
            w.write_bytes(data_tc2);
        },
        |r| verify_exact_and_hex(r, "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "hmac_sha512_rfc4231_tc2",
        CompareMode::Exact,
        "HMAC-SHA512 RFC 4231 TC2",
        |w| {
            w.write_u8(ALG_SHA512);
            w.write_bytes(key_tc2);
            w.write_bytes(data_tc2);
        },
        |r| verify_exact_and_hex(r, "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "hmac_sha1_rfc2202_tc2",
        CompareMode::Exact,
        "HMAC-SHA1 RFC 2202 TC2",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(key_tc2);
            w.write_bytes(data_tc2);
        },
        |r| verify_exact_and_hex(r, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
    );

    let key_tc6_80 = [0xaau8; 80];
    for (alg_name, alg, block_size) in [
        ("sha256", ALG_SHA256, 64usize),
        ("sha384", ALG_SHA384, 128usize),
        ("sha512", ALG_SHA512, 128usize),
        ("sha1", ALG_SHA1, 64usize),
    ] {
        let long_key: &[u8] = if alg == ALG_SHA1 {
            &key_tc6_80
        } else {
            &key_tc6_131
        };
        let vectors: &[(&str, &[u8], &[u8])] = &[
            ("tc1", &key_tc1, data_tc1),
            ("tc3", &key_tc3, &data_tc3),
            ("tc4", &key_tc4, &data_tc4),
            ("tc5", &key_tc5, data_tc5),
            ("tc6_over_block_key", long_key, data_tc6),
            ("tc7_over_block_key_and_data", long_key, data_tc7),
            ("empty_key_and_data", b"", b""),
            ("empty_key_nonempty_data", b"", b"payload"),
            ("nonempty_key_empty_data", b"secret", b""),
        ];
        for &(label, k, d) in vectors {
            reg.add(
                NS,
                one_id,
                format!("hmac_{alg_name}_{label}"),
                CompareMode::Exact,
                format!("HMAC-{alg_name} {label}"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(k);
                    w.write_bytes(d);
                },
            );
        }

        let exact_block_key = vec![0x33u8; block_size];
        let over_block_key = vec![0x33u8; block_size.saturating_add(1)];
        reg.add(
            NS,
            one_id,
            format!("hmac_{alg_name}_key_exact_block_size"),
            CompareMode::Exact,
            format!("HMAC-{alg_name} key==BLOCK_SIZE ({block_size})"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(&exact_block_key);
                w.write_bytes(b"boundary-check");
            },
        );
        reg.add(
            NS,
            one_id,
            format!("hmac_{alg_name}_key_block_plus_one"),
            CompareMode::Exact,
            format!("HMAC-{alg_name} key==BLOCK_SIZE+1"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(&over_block_key);
                w.write_bytes(b"boundary-check");
            },
        );

        reg.add(
            NS,
            inc_id,
            format!("hmac_{alg_name}_incremental_reset_clone"),
            CompareMode::Exact,
            format!("HMAC-{alg_name} reset・分割update・finalize_reset・Clone"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(long_key);
                let chunks = vec![
                    b"header:".to_vec(),
                    Vec::new(),
                    vec![0x5Au8; 65],
                    ":footer-日本語".as_bytes().to_vec(),
                ];
                w.write_bytes_array(&chunks);
                w.write_bytes(b"aborted-dirty-bytes");
            },
        );
    }

    // verify / verify_tag 正常・改ざん・長さ不正
    for (alg_name, alg, valid_hex) in [
        ("sha256", ALG_SHA256, tag2_256),
        ("sha384", ALG_SHA384, tag2_384),
        ("sha512", ALG_SHA512, tag2_512),
        ("sha1", ALG_SHA1, tag2_sha1),
    ] {
        let valid_tag = decode_hex(valid_hex).unwrap_or_default();
        for use_streaming in [false, true] {
            let mode_lbl = if use_streaming { "stream" } else { "oneshot" };
            reg.add(
                NS,
                ver_id,
                format!("hmac_{alg_name}_{mode_lbl}_valid"),
                CompareMode::Exact,
                format!("HMAC-{alg_name} {mode_lbl} 正当タグ検証"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(key_tc2);
                    w.write_bytes(data_tc2);
                    w.write_bytes(&valid_tag);
                    w.write_bool(use_streaming);
                },
            );

            let mut flipped_first = valid_tag.clone();
            if let Some(b) = flipped_first.get_mut(0) {
                *b ^= 0x01;
            }
            reg.add(
                NS,
                ver_id,
                format!("hmac_{alg_name}_{mode_lbl}_tampered_first_bit"),
                CompareMode::Error,
                format!("HMAC-{alg_name} {mode_lbl} 先頭1bit改ざん拒否"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(key_tc2);
                    w.write_bytes(data_tc2);
                    w.write_bytes(&flipped_first);
                    w.write_bool(use_streaming);
                },
            );

            let mut flipped_last = valid_tag.clone();
            if let Some(b) = flipped_last.last_mut() {
                *b ^= 0x80;
            }
            reg.add(
                NS,
                ver_id,
                format!("hmac_{alg_name}_{mode_lbl}_tampered_last_bit"),
                CompareMode::Error,
                format!("HMAC-{alg_name} {mode_lbl} 末尾1bit改ざん拒否"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(key_tc2);
                    w.write_bytes(data_tc2);
                    w.write_bytes(&flipped_last);
                    w.write_bool(use_streaming);
                },
            );
        }

        let short_len = valid_tag.len().saturating_sub(1);
        let short_tag = valid_tag.get(..short_len).unwrap_or(&[]).to_vec();
        let mut long_tag = valid_tag.clone();
        long_tag.push(0x00);

        reg.add(
            NS,
            ver_id,
            format!("hmac_{alg_name}_wrong_len_short"),
            CompareMode::Error,
            format!("HMAC-{alg_name} タグ長不足拒否"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(key_tc2);
                w.write_bytes(data_tc2);
                w.write_bytes(&short_tag);
                w.write_bool(false);
            },
        );
        reg.add(
            NS,
            ver_id,
            format!("hmac_{alg_name}_wrong_len_long"),
            CompareMode::Error,
            format!("HMAC-{alg_name} タグ長超過拒否"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(key_tc2);
                w.write_bytes(data_tc2);
                w.write_bytes(&long_tag);
                w.write_bool(false);
            },
        );
        reg.add(
            NS,
            ver_id,
            format!("hmac_{alg_name}_empty_tag"),
            CompareMode::Error,
            format!("HMAC-{alg_name} 空タグ拒否"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(key_tc2);
                w.write_bytes(data_tc2);
                w.write_bytes(&[]);
                w.write_bool(true);
            },
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Hmac.ConstantsAndDebug",
        "hmac_constants_and_debug_redacted",
        CompareMode::DotrsOnly,
        "HMAC BLOCK_SIZE/TAG_SIZE・Debug REDACTED 検証",
        |_| {},
        verify_dotrs_bool_true,
    );
}
