use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    NS, expect_err_outcome, expect_ok_outcome, make_pattern, make_seq, read_single_bool,
    verify_csharp_missing_and_dotrs_bytes, verify_csharp_missing_and_dotrs_err,
};

fn verify_changed_bool(resp: &FourEnvResponses, expected: bool) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    expect_err_outcome("csharp", orig)?;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let got = read_single_bool(env, expect_ok_outcome(env, res)?)?;
        if got != expected {
            return Err(format!("[{env}] 期待 bool={expected}, actual={got}"));
        }
    }
    Ok(())
}

fn verify_changed_double_bytes(resp: &FourEnvResponses, expected_len: usize) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    expect_err_outcome("csharp", orig)?;
    let mut base: Option<Vec<u8>> = None;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_outcome(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let d1 = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        let d2 = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if d1 != d2 || d1.len() != expected_len {
            return Err(format!("[{env}] インクリメンタル結果不一致"));
        }
        if let Some(ref b) = base {
            if out.payload != *b {
                return Err(format!("[{env}] dotrs 3 環境不一致"));
            }
        } else {
            base = Some(out.payload.clone());
        }
    }
    Ok(())
}

fn verify_changed_phc_encode(resp: &FourEnvResponses, expected_prefix: &str) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    expect_err_outcome("csharp", orig)?;
    let mut base: Option<String> = None;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_outcome(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let s = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !s.starts_with(expected_prefix)
            || s.split('$').count() != 6
            || s.split('$')
                .skip(4)
                .any(|part| part.is_empty() || part.contains('='))
        {
            return Err(format!("[{env}] PHC 形式不正: {s}"));
        }
        if let Some(ref b) = base {
            if s != b.as_str() {
                return Err(format!("[{env}] dotrs 3 環境 PHC 不一致"));
            }
        } else {
            base = Some(String::from(s));
        }
    }
    Ok(())
}

fn verify_changed_phc_random_rt(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    expect_err_outcome("csharp", orig)?;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_outcome(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let ok_match = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let ok_mismatch = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let prefix_ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !ok_match || !ok_mismatch || !prefix_ok {
            return Err(format!(
                "[{env}] CSPRNG PHC 往復失敗: match={ok_match}, mismatch={ok_mismatch}, prefix={prefix_ok}"
            ));
        }
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    register_keccak256(reg);
    register_blake2b(reg);
    register_argon2id(reg);
}

fn register_keccak256(reg: &mut SuiteRegistry) {
    let one_id = "System.Security.Cryptography.Keccak256.OneShot";
    let inc_id = "System.Security.Cryptography.Keccak256.Incremental";

    reg.add_with_verifier(
        NS,
        one_id,
        "keccak256_empty_eth",
        CompareMode::Changed,
        "Keccak256 空入力 (Ethereum 公式)",
        |w| w.write_bytes(b""),
        |r| {
            verify_csharp_missing_and_dotrs_bytes(
                r,
                Some("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
            )
        },
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "keccak256_abc_eth",
        CompareMode::Changed,
        "Keccak256 \"abc\" (Ethereum 公式)",
        |w| w.write_bytes(b"abc"),
        |r| {
            verify_csharp_missing_and_dotrs_bytes(
                r,
                Some("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
            )
        },
    );
    for &len in &[1usize, 135, 136, 137, 272] {
        let data = make_pattern(len, 0x15u8.wrapping_add(len as u8));
        reg.add_with_verifier(
            NS,
            one_id,
            format!("keccak256_len_{len}b"),
            CompareMode::Changed,
            format!("Keccak256 {len}B rate 境界"),
            |w| w.write_bytes(&data),
            |r| verify_csharp_missing_and_dotrs_bytes(r, None),
        );
    }
    reg.add_with_verifier(
        NS,
        inc_id,
        "keccak256_inc_abc",
        CompareMode::Changed,
        "Keccak256 1B 分割 \"abc\"",
        |w| {
            let chunks = vec![b"a".to_vec(), Vec::new(), b"b".to_vec(), b"c".to_vec()];
            w.write_bytes_array(&chunks);
        },
        |r| {
            verify_csharp_missing_and_dotrs_bytes(
                r,
                Some("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
            )
        },
    );
    reg.add_with_verifier(
        NS,
        inc_id,
        "keccak256_inc_multiblock",
        CompareMode::Changed,
        "Keccak256 複数ブロック分割",
        |w| {
            let chunks = vec![vec![0x11u8; 135], vec![0x22u8; 2], vec![0x33u8; 140]];
            w.write_bytes_array(&chunks);
        },
        |r| verify_csharp_missing_and_dotrs_bytes(r, None),
    );
}

fn register_blake2b(reg: &mut SuiteRegistry) {
    let hash_id = "System.Security.Cryptography.Blake2b.Hash";
    let inc_id = "System.Security.Cryptography.Blake2b.Incremental";
    let mac_id = "System.Security.Cryptography.Blake2b.Mac";
    let ver_id = "System.Security.Cryptography.Blake2b.VerifyTag";

    reg.add_with_verifier(
        NS,
        hash_id,
        "blake2b_512_empty_rfc7693",
        CompareMode::Changed,
        "BLAKE2b-512 空入力 (RFC 7693)",
        |w| {
            w.write_u32(64);
            w.write_bytes(b"");
        },
        |r| {
            verify_csharp_missing_and_dotrs_bytes(
                r,
                Some("786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"),
            )
        },
    );
    reg.add_with_verifier(
        NS,
        hash_id,
        "blake2b_512_abc_rfc7693",
        CompareMode::Changed,
        "BLAKE2b-512 \"abc\" (RFC 7693)",
        |w| {
            w.write_u32(64);
            w.write_bytes(b"abc");
        },
        |r| {
            verify_csharp_missing_and_dotrs_bytes(
                r,
                Some("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"),
            )
        },
    );
    reg.add_with_verifier(
        NS,
        hash_id,
        "blake2b_256_empty",
        CompareMode::Changed,
        "BLAKE2b-256 空入力",
        |w| {
            w.write_u32(32);
            w.write_bytes(b"");
        },
        |r| {
            verify_csharp_missing_and_dotrs_bytes(
                r,
                Some("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"),
            )
        },
    );

    for &out_len in &[1u32, 16, 32, 48, 64] {
        reg.add_with_verifier(
            NS,
            hash_id,
            format!("blake2b_out_{out_len}b"),
            CompareMode::Changed,
            format!("BLAKE2b 可変長出力 {out_len}B"),
            |w| {
                w.write_u32(out_len);
                w.write_bytes(b"dotrs-blake2b-varlen");
            },
            |r| verify_csharp_missing_and_dotrs_bytes(r, None),
        );
    }
    for &in_len in &[127usize, 128, 129, 256] {
        let data = make_pattern(in_len, in_len as u8);
        reg.add_with_verifier(
            NS,
            hash_id,
            format!("blake2b_block_{in_len}b"),
            CompareMode::Changed,
            format!("BLAKE2b {in_len}B 遅延圧縮境界"),
            |w| {
                w.write_u32(64);
                w.write_bytes(&data);
            },
            |r| verify_csharp_missing_and_dotrs_bytes(r, None),
        );
    }

    let k64 = make_seq(64);
    reg.add_with_verifier(
        NS,
        inc_id,
        "blake2b_inc_unkeyed",
        CompareMode::Changed,
        "BLAKE2b 非鍵分割＋再利用",
        |w| {
            w.write_bytes(&[]);
            w.write_u32(64);
            let chunks = vec![vec![0x11u8; 128], vec![0x22u8; 5]];
            w.write_bytes_array(&chunks);
        },
        |r| verify_changed_double_bytes(r, 64),
    );
    reg.add_with_verifier(
        NS,
        inc_id,
        "blake2b_inc_keyed_64b",
        CompareMode::Changed,
        "BLAKE2b Keyed 64B 鍵分割＋再利用",
        |w| {
            w.write_bytes(&k64);
            w.write_u32(32);
            let chunks = vec![b"hello-".to_vec(), vec![0x44u8; 128], b"world".to_vec()];
            w.write_bytes_array(&chunks);
        },
        |r| verify_changed_double_bytes(r, 32),
    );

    reg.add_with_verifier(
        NS,
        mac_id,
        "blake2b_mac_empty_key_matches_abc",
        CompareMode::Changed,
        "BLAKE2b 空鍵 MAC == 非鍵ハッシュ",
        |w| {
            w.write_bytes(&[]);
            w.write_u32(64);
            w.write_bytes(b"abc");
        },
        |r| {
            verify_csharp_missing_and_dotrs_bytes(
                r,
                Some("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"),
            )
        },
    );
    for &klen in &[16usize, 32, 64] {
        let key = make_seq(klen);
        reg.add_with_verifier(
            NS,
            mac_id,
            format!("blake2b_mac_key_{klen}b"),
            CompareMode::Changed,
            format!("BLAKE2b Keyed MAC 鍵長 {klen}B"),
            |w| {
                w.write_bytes(&key);
                w.write_u32(32);
                w.write_bytes(b"keyed-mac-payload");
            },
            |r| verify_csharp_missing_and_dotrs_bytes(r, None),
        );
    }

    reg.add_with_verifier(
        NS,
        ver_id,
        "blake2b_verify_tamper_rejected",
        CompareMode::Changed,
        "BLAKE2b 不正タグ拒否",
        |w| {
            w.write_bytes(&k64);
            w.write_bytes(b"msg");
            w.write_bytes(&[0u8; 32]);
        },
        verify_csharp_missing_and_dotrs_err,
    );
    for &(name, klen, olen) in &[
        ("blake2b_err_out_0", 0usize, 0u32),
        ("blake2b_err_out_65", 0, 65),
        ("blake2b_err_key_65", 65, 32),
    ] {
        let key = make_seq(klen);
        reg.add_with_verifier(
            NS,
            mac_id,
            name,
            CompareMode::Changed,
            format!("BLAKE2b 異常系 ({name})"),
            |w| {
                w.write_bytes(&key);
                w.write_u32(olen);
                w.write_bytes(b"x");
            },
            verify_csharp_missing_and_dotrs_err,
        );
    }
    reg.add_with_verifier(
        NS,
        hash_id,
        "blake2b_err_hash_out_0",
        CompareMode::Changed,
        "BLAKE2b Hash 出力長 0 拒否",
        |w| {
            w.write_u32(0);
            w.write_bytes(b"x");
        },
        verify_csharp_missing_and_dotrs_err,
    );
}

fn register_argon2id(reg: &mut SuiteRegistry) {
    let der_id = "System.Security.Cryptography.Argon2id.Derive";
    let enc_id = "System.Security.Cryptography.Argon2id.PhcEncode";
    let ver_id = "System.Security.Cryptography.Argon2id.PhcVerify";
    let rnd_id = "System.Security.Cryptography.Argon2id.PhcRandomRoundTrip";

    // RFC 9106 §5.3 公式 KAT
    reg.add_with_verifier(
        NS,
        der_id,
        "argon2id_rfc9106_s53_kat",
        CompareMode::Changed,
        "Argon2id RFC 9106 §5.3 公式テストベクタ",
        |w| {
            w.write_u32(32);
            w.write_u32(3);
            w.write_u32(4);
            w.write_u32(32);
            w.write_bytes(&[0x01u8; 32]);
            w.write_bytes(&[0x02u8; 16]);
            w.write_bytes(&[0x03u8; 8]);
            w.write_bytes(&[0x04u8; 12]);
            w.write_bool(false);
            w.write_u32(0);
            w.write_u32(0);
            w.write_u32(0);
            w.write_u32(0);
        },
        |r| {
            verify_csharp_missing_and_dotrs_bytes(
                r,
                Some("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
            )
        },
    );
    reg.add_with_verifier(
        NS,
        der_id,
        "argon2id_non_mult_4p_long_tag_96b",
        CompareMode::Changed,
        "Argon2id m=35, p=4 (4p非倍数)・出力96B (H')",
        |w| {
            w.write_u32(35);
            w.write_u32(1);
            w.write_u32(4);
            w.write_u32(96);
            w.write_bytes(b"password-long-h");
            w.write_bytes(b"salt-12345678");
            w.write_bytes(&[]);
            w.write_bytes(&[]);
            w.write_bool(false);
            w.write_u32(0);
            w.write_u32(0);
            w.write_u32(0);
            w.write_u32(0);
        },
        |r| verify_csharp_missing_and_dotrs_bytes(r, None),
    );

    // PHC エンコード & RFC 9106 相当固定 PHC 検証
    reg.add_with_verifier(
        NS,
        enc_id,
        "argon2id_phc_encode_explicit_salt",
        CompareMode::Changed,
        "Argon2id PHC 明示ソルトエンコード (=なしBase64)",
        |w| {
            w.write_u32(32);
            w.write_u32(2);
            w.write_u32(1);
            w.write_u32(32);
            w.write_bytes(b"correct-horse");
            w.write_bytes(b"0123456789abcdef");
        },
        |r| verify_changed_phc_encode(r, "$argon2id$v=19$m=32,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$"),
    );
    reg.add_with_verifier(
        NS,
        rnd_id,
        "argon2id_phc_random_salt_roundtrip",
        CompareMode::Changed,
        "Argon2id CSPRNG 16Bソルト PHC 往復・不一致 Ok(false)",
        |w| {
            w.write_u32(32);
            w.write_u32(1);
            w.write_u32(1);
            w.write_u32(32);
            w.write_bytes(b"dotrs-v1.3-pass");
            w.write_bytes(b"wrong-pass");
        },
        verify_changed_phc_random_rt,
    );

    // 不一致 Ok(false) 確認（32B ダミーハッシュは正当構文）
    let valid_syntax_phc = "$argon2id$v=19$m=32,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    reg.add_with_verifier(
        NS,
        ver_id,
        "argon2id_phc_verify_mismatch_false",
        CompareMode::Changed,
        "Argon2id 正規 PHC に対する不一致パスワード Ok(false)",
        |w| {
            w.write_bytes(b"not-matching");
            w.write_str(valid_syntax_phc);
            w.write_bool(false);
            w.write_u32(0);
            w.write_u32(0);
            w.write_u32(0);
            w.write_u32(0);
        },
        |r| verify_changed_bool(r, false),
    );

    // Argon2id 異常系（パラメータ違反・Quota 事前遮断・PHC 構文/パディング/未対応拒否）
    let derive_errs: [(&str, u32, u32, u32, u32, &[u8], bool, u32, u32, u32, u32); 9] = [
        (
            "argon2id_err_short_salt",
            32,
            1,
            1,
            32,
            b"1234567",
            false,
            0,
            0,
            0,
            0,
        ),
        (
            "argon2id_err_mem_too_small",
            7,
            1,
            1,
            32,
            b"12345678",
            false,
            0,
            0,
            0,
            0,
        ),
        (
            "argon2id_err_t_zero",
            32,
            0,
            1,
            32,
            b"12345678",
            false,
            0,
            0,
            0,
            0,
        ),
        (
            "argon2id_err_p_zero",
            32,
            1,
            0,
            32,
            b"12345678",
            false,
            0,
            0,
            0,
            0,
        ),
        (
            "argon2id_err_out_too_short",
            32,
            1,
            1,
            3,
            b"12345678",
            false,
            0,
            0,
            0,
            0,
        ),
        (
            "argon2id_err_default_quota_mem",
            524_288,
            1,
            1,
            32,
            b"12345678",
            false,
            0,
            0,
            0,
            0,
        ),
        (
            "argon2id_err_custom_quota_time",
            32,
            4,
            1,
            32,
            b"12345678",
            true,
            64,
            2,
            4,
            64,
        ),
        (
            "argon2id_err_custom_quota_lanes",
            32,
            1,
            4,
            32,
            b"12345678",
            true,
            64,
            4,
            2,
            64,
        ),
        (
            "argon2id_err_custom_quota_out",
            32,
            1,
            1,
            64,
            b"12345678",
            true,
            64,
            4,
            4,
            32,
        ),
    ];
    for &(name, m, t, p, out_len, salt, use_q, qm, qt, qp, qo) in &derive_errs {
        reg.add_with_verifier(
            NS,
            der_id,
            name,
            CompareMode::Changed,
            format!("Argon2id 異常系 ({name})"),
            |w| {
                w.write_u32(m);
                w.write_u32(t);
                w.write_u32(p);
                w.write_u32(out_len);
                w.write_bytes(b"pw");
                w.write_bytes(salt);
                w.write_bytes(&[]);
                w.write_bytes(&[]);
                w.write_bool(use_q);
                w.write_u32(qm);
                w.write_u32(qt);
                w.write_u32(qp);
                w.write_u32(qo);
            },
            verify_csharp_missing_and_dotrs_err,
        );
    }

    let phc_errs: [(&str, &str); 6] = [
        (
            "argon2id_phc_err_padded_eq",
            "$argon2id$v=19$m=32,t=1,p=1$MDEyMzQ1Njc4OWFiY2Rl==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "argon2id_phc_err_non_canon_b64",
            "$argon2id$v=19$m=32,t=1,p=1$MDEyMzQ1Njc4OUFCQ0RF$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
        ),
        (
            "argon2id_phc_err_wrong_alg",
            "$argon2i$v=19$m=32,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "argon2id_phc_err_wrong_ver",
            "$argon2id$v=16$m=32,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "argon2id_phc_err_leading_zero",
            "$argon2id$v=19$m=032,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "argon2id_phc_err_quota_mem",
            "$argon2id$v=19$m=524288,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
    ];
    for &(name, bad_phc) in &phc_errs {
        reg.add_with_verifier(
            NS,
            ver_id,
            name,
            CompareMode::Changed,
            format!("Argon2id PHC 異常系 ({name})"),
            |w| {
                w.write_bytes(b"pw");
                w.write_str(bad_phc);
                w.write_bool(false);
                w.write_u32(0);
                w.write_u32(0);
                w.write_u32(0);
                w.write_u32(0);
            },
            verify_csharp_missing_and_dotrs_err,
        );
    }
}
