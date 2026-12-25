use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::Sha256;
use dotrs_conformance_shared::PayloadWriter;

use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};

use super::test_keys::{
    RSA_2048_PKCS8_HEX, RSA_2048_SPKI_HEX, RSA_3072_PKCS8_HEX, RSA_3072_SPKI_HEX,
    RSA_4096_PKCS8_HEX, RSA_4096_SPKI_HEX,
};
use super::{NS, hex_bytes, make_pattern, raw_rsa_encrypt_em};

fn mgf1_sha256_xor(seed: &[u8], target: &mut [u8]) {
    let mut ctr: u32 = 0;
    for chunk in target.chunks_mut(32) {
        let mut buf = Vec::with_capacity(seed.len().saturating_add(4));
        buf.extend_from_slice(seed);
        buf.extend_from_slice(&ctr.to_be_bytes());
        let mask = Sha256::hash(&buf);
        for (d, &m) in chunk.iter_mut().zip(mask.iter()) {
            *d ^= m;
        }
        ctr = ctr.wrapping_add(1);
    }
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    let enc_id = "System.Security.Cryptography.Rsa.Encrypt";
    let enc_oaep_det_id = "System.Security.Cryptography.Rsa.EncryptOaepDeterministic";
    let dec_id = "System.Security.Cryptography.Rsa.Decrypt";
    let live_id = "System.Security.Cryptography.Rsa.LiveGenerateSmoke";

    let keys = [
        ("2048", RSA_2048_PKCS8_HEX, RSA_2048_SPKI_HEX, 256usize),
        ("3072", RSA_3072_PKCS8_HEX, RSA_3072_SPKI_HEX, 384usize),
        ("4096", RSA_4096_PKCS8_HEX, RSA_4096_SPKI_HEX, 512usize),
    ];

    // パディング定義: (code, name, h_len, overhead)
    let pads: [(u8, &str, usize, usize); 5] = [
        (0, "pkcs1", 0, 11),
        (1, "oaep_sha1", 20, 42),
        (2, "oaep_sha256", 32, 66),
        (3, "oaep_sha384", 48, 98),
        (4, "oaep_sha512", 64, 130),
    ];

    // 1. 2048 / 3072 / 4096-bit × PKCS#1 v1.5 & OAEP(SHA-1/256/384/512) 双方向境界突合
    for &(bits, pkcs8_hex, spki_hex, k) in &keys {
        let pkcs8 = hex_bytes(pkcs8_hex);
        let spki = hex_bytes(spki_hex);
        for &(pad_code, pad_name, h_len, overhead) in &pads {
            let max_len = k.saturating_sub(overhead);
            let test_lens = [0usize, 1, 37, max_len];
            for (li, &pt_len) in test_lens.iter().enumerate() {
                let pt = make_pattern(pt_len, pad_code.wrapping_add(li as u8).wrapping_mul(7));
                let mut exp_w = PayloadWriter::new();
                exp_w.write_bytes(&pt);
                let expected = exp_w.into_vec();

                // .NET 11 暗号化 -> 4 環境復号
                reg.add_cross_orig_to_dotrs(
                    NS,
                    dec_id,
                    format!("rsa{bits}_{pad_name}_dotnet_to_dotrs_{pt_len}b"),
                    CompareMode::Exact,
                    format!("RSA-{bits} {pad_name} {pt_len}B (.NET暗号化→4環境復号)"),
                    enc_id,
                    |w| {
                        w.write_bytes(&spki);
                        w.write_u8(pad_code);
                        w.write_bytes(&pt);
                    },
                    |w| {
                        w.write_bytes(&pkcs8);
                        w.write_bool(true);
                        w.write_u8(pad_code);
                    },
                    Some(expected.clone()),
                    None,
                );

                // OAEP は決定論シード指定で dotrs 暗号化 -> 4 環境復号
                if h_len > 0 && (pt_len == 0 || pt_len == max_len) {
                    let seed = make_pattern(h_len, pad_code.wrapping_add(0x55));
                    reg.add_cross_dotrs_to_orig(
                        NS,
                        dec_id,
                        format!("rsa{bits}_{pad_name}_dotrs_to_dotnet_{pt_len}b"),
                        CompareMode::Exact,
                        format!("RSA-{bits} {pad_name} {pt_len}B (dotrs暗号化→4環境復号)"),
                        enc_oaep_det_id,
                        |w| {
                            w.write_bytes(&spki);
                            w.write_u8(pad_code);
                            w.write_bytes(&pt);
                            w.write_bytes(&seed);
                        },
                        |w| {
                            w.write_bytes(&pkcs8);
                            w.write_bool(true);
                            w.write_u8(pad_code);
                        },
                        ProduceDeterminism::ByteIdentical,
                        Some(expected),
                        None,
                    );
                }
            }

            // PKCS#1 v1.5 のみ 2048-bit 最大長で +1 バイト超過拒否
            if bits == "2048" {
                let over = vec![0x41u8; max_len.saturating_add(1)];
                reg.add(
                    NS,
                    enc_id,
                    format!("err_rsa2048_{pad_name}_over_max"),
                    CompareMode::Error,
                    format!("RSA-2048 {pad_name} 最大許容長+1B 暗号化拒否"),
                    |w| {
                        w.write_bytes(&spki);
                        w.write_u8(pad_code);
                        w.write_bytes(&over);
                    },
                );
            }
        }
    }

    // 2. RSA-OAEP SHA3-256 / 384 / 512 双方向突合 (2048-bit, 6 件)
    let pkcs8_2048 = hex_bytes(RSA_2048_PKCS8_HEX);
    let spki_2048 = hex_bytes(RSA_2048_SPKI_HEX);
    for &(pad_code, pad_name, h_len) in &[
        (5u8, "oaep_sha3_256", 32usize),
        (6u8, "oaep_sha3_384", 48usize),
        (7u8, "oaep_sha3_512", 64usize),
    ] {
        let pt = b"dotrs-rsa-oaep-sha3-payload";
        let mut exp_w = PayloadWriter::new();
        exp_w.write_bytes(pt);
        let expected = exp_w.into_vec();

        reg.add_cross_orig_to_dotrs(
            NS,
            dec_id,
            format!("rsa2048_{pad_name}_dotnet_to_dotrs"),
            CompareMode::Exact,
            format!("RSA-2048 {pad_name} (.NET暗号化→4環境復号)"),
            enc_id,
            |w| {
                w.write_bytes(&spki_2048);
                w.write_u8(pad_code);
                w.write_bytes(pt);
            },
            |w| {
                w.write_bytes(&pkcs8_2048);
                w.write_bool(true);
                w.write_u8(pad_code);
            },
            Some(expected.clone()),
            None,
        );
        let seed = make_pattern(h_len, pad_code.wrapping_add(0x70));
        reg.add_cross_dotrs_to_orig(
            NS,
            dec_id,
            format!("rsa2048_{pad_name}_dotrs_to_dotnet"),
            CompareMode::Exact,
            format!("RSA-2048 {pad_name} (dotrs暗号化→4環境復号)"),
            enc_oaep_det_id,
            |w| {
                w.write_bytes(&spki_2048);
                w.write_u8(pad_code);
                w.write_bytes(pt);
                w.write_bytes(&seed);
            },
            |w| {
                w.write_bytes(&pkcs8_2048);
                w.write_bool(true);
                w.write_u8(pad_code);
            },
            ProduceDeterminism::ByteIdentical,
            Some(expected),
            None,
        );
    }

    // 3. 生ブロック構築による不正 OAEP / PKCS#1 v1.5 パディング 4 環境復号拒否 (8 件)
    let l_hash = Sha256::hash(b"");
    let make_bad_oaep = |y: u8, lh_xor: u8, ps_byte: u8, sep: u8| -> Vec<u8> {
        let seed = [0x33u8; 32];
        let mut db = vec![0u8; 256 - 32 - 1];
        if let Some(dst) = db.get_mut(..32) {
            dst.copy_from_slice(&l_hash);
            if let Some(b) = dst.first_mut() {
                *b ^= lh_xor;
            }
        }
        if let Some(b) = db.get_mut(40) {
            *b = ps_byte;
        }
        if let Some(b) = db.get_mut(200) {
            *b = sep;
        }
        mgf1_sha256_xor(&seed, &mut db);
        let mut m_seed = seed.to_vec();
        mgf1_sha256_xor(&db, &mut m_seed);
        let mut em = vec![0u8; 256];
        if let Some(b0) = em.get_mut(0) {
            *b0 = y;
        }
        if let Some(dst) = em.get_mut(1..33) {
            dst.copy_from_slice(&m_seed);
        }
        if let Some(dst) = em.get_mut(33..256) {
            dst.copy_from_slice(&db);
        }
        em
    };

    for (name, em) in [
        ("err_oaep_bad_y", make_bad_oaep(0x01, 0x00, 0x00, 0x01)),
        ("err_oaep_bad_lhash", make_bad_oaep(0x00, 0x01, 0x00, 0x01)),
        (
            "err_oaep_missing_sep",
            make_bad_oaep(0x00, 0x00, 0x00, 0x00),
        ),
        ("err_oaep_nonzero_ps", make_bad_oaep(0x00, 0x00, 0x05, 0x01)),
    ] {
        if let Some(ct) = raw_rsa_encrypt_em(&spki_2048, &em) {
            reg.add(
                NS,
                dec_id,
                name,
                CompareMode::Error,
                format!("不正 OAEP ブロック復号拒否 ({name})"),
                |w| {
                    w.write_bytes(&pkcs8_2048);
                    w.write_bool(true);
                    w.write_u8(2);
                    w.write_bytes(&ct);
                },
            );
        }
    }

    let make_bad_p1 = |b0: u8, b1: u8, sep_pos: Option<usize>| -> Vec<u8> {
        let mut em = vec![0x11u8; 256];
        if let Some(s) = em.get_mut(0) {
            *s = b0;
        }
        if let Some(s) = em.get_mut(1) {
            *s = b1;
        }
        if let Some(pos) = sep_pos
            && let Some(s) = em.get_mut(pos)
        {
            *s = 0x00;
        }
        em
    };
    for (name, em) in [
        ("err_pkcs1_bad_b0", make_bad_p1(0x01, 0x02, Some(12))),
        (
            "err_pkcs1_bad_block_type",
            make_bad_p1(0x00, 0x01, Some(12)),
        ),
        ("err_pkcs1_short_ps", make_bad_p1(0x00, 0x02, Some(9))),
        ("err_pkcs1_missing_sep", make_bad_p1(0x00, 0x02, None)),
    ] {
        if let Some(ct) = raw_rsa_encrypt_em(&spki_2048, &em) {
            reg.add(
                NS,
                dec_id,
                name,
                CompareMode::Error,
                format!("不正 PKCS#1 v1.5 ブロック復号拒否 ({name})"),
                |w| {
                    w.write_bytes(&pkcs8_2048);
                    w.write_bool(true);
                    w.write_u8(0);
                    w.write_bytes(&ct);
                },
            );
        }
    }

    // 4. 暗号文長不一致・c >= n・公開鍵のみ復号拒否 (4 件)
    for (name, is_priv, key_der, ct) in [
        ("err_decrypt_short_ct", true, &pkcs8_2048, vec![0x11u8; 255]),
        ("err_decrypt_long_ct", true, &pkcs8_2048, vec![0x11u8; 257]),
        ("err_decrypt_ct_ge_n", true, &pkcs8_2048, vec![0xFFu8; 256]),
        ("err_decrypt_pub_only", false, &spki_2048, vec![0x11u8; 256]),
    ] {
        reg.add(
            NS,
            dec_id,
            name,
            CompareMode::Error,
            format!("復号エラー拒否 ({name})"),
            |w| {
                w.write_bytes(key_der);
                w.write_bool(is_priv);
                w.write_u8(2);
                w.write_bytes(&ct);
            },
        );
    }

    // 5. ライブ 2048-bit 鍵生成スモーク検証 (1 件)
    reg.add(
        NS,
        live_id,
        "rsa2048_live_generate_smoke",
        CompareMode::Exact,
        "4 環境それぞれのライブ Rsa::generate(2048) 自己署名・暗号化復号スモーク",
        |_| {},
    );
}
