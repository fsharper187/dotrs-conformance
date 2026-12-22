use alloc::format;
use dotrs_conformance_shared::PayloadWriter;

use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};

use super::{NS, decode_hex, make_pattern, make_seq};

const PAD_PKCS7: u8 = 0;
const PAD_NONE: u8 = 1;

pub(super) fn register(reg: &mut SuiteRegistry) {
    let enc_id = "System.Security.Cryptography.AesCbc.Encrypt";
    let dec_id = "System.Security.Cryptography.AesCbc.Decrypt";

    // NIST SP 800-38A Appendix F.2.1 / F.2.3 / F.2.5
    let iv_hex = "000102030405060708090a0b0c0d0e0f";
    let pt_hex = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
    let nist_cases: [(&str, &str, &str); 3] = [
        (
            "aes128_cbc_sp800_38a",
            "2b7e151628aed2a6abf7158809cf4f3c",
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7",
        ),
        (
            "aes192_cbc_sp800_38a",
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd",
        ),
        (
            "aes256_cbc_sp800_38a",
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b",
        ),
    ];

    if let (Some(iv), Some(pt)) = (decode_hex(iv_hex), decode_hex(pt_hex)) {
        for &(name, k_hex, c_hex) in &nist_cases {
            if let (Some(key), Some(ct)) = (decode_hex(k_hex), decode_hex(c_hex)) {
                reg.add(
                    NS,
                    enc_id,
                    format!("{name}_enc"),
                    CompareMode::Exact,
                    format!("{name} 暗号化 (NoPadding)"),
                    |w| {
                        w.write_bytes(&key);
                        w.write_bytes(&iv);
                        w.write_u8(PAD_NONE);
                        w.write_bytes(&pt);
                    },
                );
                reg.add(
                    NS,
                    dec_id,
                    format!("{name}_dec"),
                    CompareMode::Exact,
                    format!("{name} 復号 (NoPadding)"),
                    |w| {
                        w.write_bytes(&key);
                        w.write_bytes(&iv);
                        w.write_u8(PAD_NONE);
                        w.write_bytes(&ct);
                    },
                );
            }
        }
    }

    // 全 3 鍵長 × PKCS#7 境界長（0, 1, 15, 16, 17, 31, 32, 257）＆ 双方向クロス突合
    let iv = make_seq(16);
    for &(label, key_len) in &[("aes128", 16usize), ("aes192", 24), ("aes256", 32)] {
        let key = make_pattern(key_len, key_len as u8);
        for &pt_len in &[0usize, 1, 15, 16, 17, 31, 32, 257] {
            let pt = make_pattern(pt_len, 0x30u8.wrapping_add(pt_len as u8));
            reg.add(
                NS,
                enc_id,
                format!("{label}_pkcs7_enc_{pt_len}b"),
                CompareMode::Exact,
                format!("{label} PKCS#7 暗号化 {pt_len}B"),
                |w| {
                    w.write_bytes(&key);
                    w.write_bytes(&iv);
                    w.write_u8(PAD_PKCS7);
                    w.write_bytes(&pt);
                },
            );
        }

        // 双方向クロス検証（.NET 暗号化 → 4 環境復号 / dotrs 暗号化 → 4 環境復号）
        let cross_pt = make_pattern(49, 0xA5);
        let mut expected_w = PayloadWriter::new();
        expected_w.write_bytes(&cross_pt);
        let expected_bytes = expected_w.into_vec();

        reg.add_cross_orig_to_dotrs(
            NS,
            dec_id,
            format!("{label}_pkcs7_cross_dotnet_to_dotrs"),
            CompareMode::Exact,
            format!("{label} PKCS#7 (.NET暗号化→4環境復号)"),
            enc_id,
            |w| {
                w.write_bytes(&key);
                w.write_bytes(&iv);
                w.write_u8(PAD_PKCS7);
                w.write_bytes(&cross_pt);
            },
            |w| {
                w.write_bytes(&key);
                w.write_bytes(&iv);
                w.write_u8(PAD_PKCS7);
            },
            Some(expected_bytes.clone()),
            None,
        );
        reg.add_cross_dotrs_to_orig(
            NS,
            dec_id,
            format!("{label}_pkcs7_cross_dotrs_to_dotnet"),
            CompareMode::Exact,
            format!("{label} PKCS#7 (dotrs暗号化→4環境復号)"),
            enc_id,
            |w| {
                w.write_bytes(&key);
                w.write_bytes(&iv);
                w.write_u8(PAD_PKCS7);
                w.write_bytes(&cross_pt);
            },
            |w| {
                w.write_bytes(&key);
                w.write_bytes(&iv);
                w.write_u8(PAD_PKCS7);
            },
            ProduceDeterminism::ByteIdentical,
            Some(expected_bytes),
            None,
        );

        // NoPadding 境界（0, 16, 32, 64）および 0B 復号
        for &pt_len in &[0usize, 16, 32, 64] {
            let pt = make_pattern(pt_len, 0x77u8.wrapping_add(pt_len as u8));
            reg.add(
                NS,
                enc_id,
                format!("{label}_nopad_enc_{pt_len}b"),
                CompareMode::Exact,
                format!("{label} NoPadding 暗号化 {pt_len}B"),
                |w| {
                    w.write_bytes(&key);
                    w.write_bytes(&iv);
                    w.write_u8(PAD_NONE);
                    w.write_bytes(&pt);
                },
            );
        }
        reg.add(
            NS,
            dec_id,
            format!("{label}_nopad_dec_0b"),
            CompareMode::Exact,
            format!("{label} NoPadding 復号 0B"),
            |w| {
                w.write_bytes(&key);
                w.write_bytes(&iv);
                w.write_u8(PAD_NONE);
                w.write_bytes(&[]);
            },
        );
    }

    // 異常系: 不正鍵長・不正 IV 長・非ブロック境界・破損 PKCS#7 パディング
    let valid_key = make_seq(32);
    for &bad_klen in &[0usize, 15, 20, 33] {
        let bk = make_seq(bad_klen);
        reg.add(
            NS,
            enc_id,
            format!("err_invalid_key_{bad_klen}b"),
            CompareMode::Error,
            format!("不正鍵長 {bad_klen}B 拒否"),
            |w| {
                w.write_bytes(&bk);
                w.write_bytes(&iv);
                w.write_u8(PAD_PKCS7);
                w.write_bytes(b"hello");
            },
        );
    }
    for &bad_ivlen in &[0usize, 15, 17] {
        let bi = make_seq(bad_ivlen);
        reg.add(
            NS,
            enc_id,
            format!("err_invalid_iv_{bad_ivlen}b"),
            CompareMode::Error,
            format!("不正 IV 長 {bad_ivlen}B 拒否"),
            |w| {
                w.write_bytes(&valid_key);
                w.write_bytes(&bi);
                w.write_u8(PAD_PKCS7);
                w.write_bytes(b"hello");
            },
        );
    }
    for &bad_len in &[1usize, 15, 17] {
        let data = make_seq(bad_len);
        reg.add(
            NS,
            enc_id,
            format!("err_nopad_unaligned_{bad_len}b"),
            CompareMode::Error,
            format!("NoPadding 非16B境界 {bad_len}B 拒否"),
            |w| {
                w.write_bytes(&valid_key);
                w.write_bytes(&iv);
                w.write_u8(PAD_NONE);
                w.write_bytes(&data);
            },
        );
    }
    reg.add(
        NS,
        dec_id,
        "err_pkcs7_empty_ct",
        CompareMode::Error,
        "PKCS#7 空暗号文拒否",
        |w| {
            w.write_bytes(&valid_key);
            w.write_bytes(&iv);
            w.write_u8(PAD_PKCS7);
            w.write_bytes(&[]);
        },
    );
    reg.add(
        NS,
        dec_id,
        "err_pkcs7_unaligned_ct",
        CompareMode::Error,
        "PKCS#7 非16B境界暗号文拒否",
        |w| {
            w.write_bytes(&valid_key);
            w.write_bytes(&iv);
            w.write_u8(PAD_PKCS7);
            w.write_bytes(&[0u8; 15]);
        },
    );

    // 破損 PKCS#7 パディング各種（NoPadding 暗号化 → PKCS#7 復号で 4 環境 Error 突合）
    let bad_pad_blocks: [(&str, [u8; 16]); 6] = [
        ("tail_0x00", [0u8; 16]),
        (
            "tail_0x11",
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11],
        ),
        (
            "tail_0xff",
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF],
        ),
        (
            "mismatch_pad2",
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02],
        ),
        (
            "mismatch_pad4",
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x04, 0x04, 0x04],
        ),
        (
            "mismatch_pad15",
            [
                0, 0, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F,
                0x0F,
            ],
        ),
    ];
    for &(label, block) in &bad_pad_blocks {
        reg.add_cross_orig_to_dotrs(
            NS,
            dec_id,
            format!("err_pkcs7_bad_pad_{label}"),
            CompareMode::Error,
            format!("破損 PKCS#7 パディング ({label}) 4環境拒否"),
            enc_id,
            |w| {
                w.write_bytes(&valid_key);
                w.write_bytes(&iv);
                w.write_u8(PAD_NONE);
                w.write_bytes(&block);
            },
            |w| {
                w.write_bytes(&valid_key);
                w.write_bytes(&iv);
                w.write_u8(PAD_PKCS7);
            },
            None,
            None,
        );
    }
}
