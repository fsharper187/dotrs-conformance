use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    ALG_SHA1, ALG_SHA256, ALG_SHA384, ALG_SHA512, NS, verify_dotrs_bool_true,
    verify_dotrs_bytes_and_hex, verify_exact_and_hex,
};

pub fn register(reg: &mut SuiteRegistry) {
    register_rng(reg);
    register_zeroize_and_error(reg);
    register_sha_hashes(reg);
    register_ripemd160(reg);
}

fn verify_rng_pair(resp: &FourEnvResponses, expected_len: usize, include_orig: bool) -> Result<(), String> {
    if include_orig {
        let orig = resp
            .original
            .as_ref()
            .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
        check_rng_pair_env("csharp", orig, expected_len)?;
    }
    check_rng_pair_env("dotrs-win", &resp.win, expected_len)?;
    check_rng_pair_env("dotrs-glibc", &resp.glibc, expected_len)?;
    check_rng_pair_env("dotrs-musl", &resp.musl, expected_len)?;
    Ok(())
}

fn check_rng_pair_env(
    env: &str,
    res: &Result<RpcOutcome, String>,
    expected_len: usize,
) -> Result<(), String> {
    let out = match res {
        Ok(o) => o,
        Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
    };
    if out.status != RpcStatus::Ok {
        let detail = String::from_utf8_lossy(&out.payload);
        return Err(format!("[{env}] Status=0 を期待しましたが {:?}: {detail}", out.status));
    }
    let mut r = PayloadReader::new(&out.payload);
    let b1 = r
        .read_bytes()
        .map_err(|e| format!("[{env}] 乱数1デコード失敗: {e}"))?;
    let b2 = r
        .read_bytes()
        .map_err(|e| format!("[{env}] 乱数2デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト検出: {e}"))?;

    if b1.len() != expected_len || b2.len() != expected_len {
        return Err(format!(
            "[{env}] 生成長不一致: b1={}, b2={}, expected={expected_len}",
            b1.len(),
            b2.len()
        ));
    }
    if expected_len >= 16 {
        if b1.iter().all(|b| *b == 0) || b2.iter().all(|b| *b == 0) {
            return Err(format!("[{env}] 乱数バッファが全ゼロです"));
        }
        if b1 == b2 {
            return Err(format!("[{env}] 連続生成した乱数が一致しました"));
        }
    }
    Ok(())
}

fn verify_rng_u32_range(
    resp: &FourEnvResponses,
    upper: u32,
    include_orig: bool,
) -> Result<(), String> {
    if include_orig {
        let orig = resp
            .original
            .as_ref()
            .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
        check_rng_u32_env("csharp", orig, upper)?;
    }
    check_rng_u32_env("dotrs-win", &resp.win, upper)?;
    check_rng_u32_env("dotrs-glibc", &resp.glibc, upper)?;
    check_rng_u32_env("dotrs-musl", &resp.musl, upper)?;
    Ok(())
}

fn check_rng_u32_env(
    env: &str,
    res: &Result<RpcOutcome, String>,
    upper: u32,
) -> Result<(), String> {
    let out = match res {
        Ok(o) => o,
        Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
    };
    if out.status != RpcStatus::Ok {
        let detail = String::from_utf8_lossy(&out.payload);
        return Err(format!("[{env}] Status=0 を期待しましたが {:?}: {detail}", out.status));
    }
    let mut r = PayloadReader::new(&out.payload);
    let val = r
        .read_u32()
        .map_err(|e| format!("[{env}] u32 デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト検出: {e}"))?;
    if val >= upper {
        return Err(format!("[{env}] 乱数範囲超過: val={val} >= upper={upper}"));
    }
    Ok(())
}

fn register_rng(reg: &mut SuiteRegistry) {
    reg.add(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.FillBytes",
        "fill_bytes_empty",
        CompareMode::Exact,
        "len=0（空スライス即時正常終了）",
        |w| w.write_u32(0),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.FillBytes",
        "fill_bytes_1",
        CompareMode::Changed,
        "len=1（範囲・長さ検証）",
        |w| w.write_u32(1),
        |resp| verify_rng_pair(resp, 1, true),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.FillBytes",
        "fill_bytes_16",
        CompareMode::Changed,
        "len=16（非ゼロ・非重複検証）",
        |w| w.write_u32(16),
        |resp| verify_rng_pair(resp, 16, true),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.FillBytes",
        "fill_bytes_64",
        CompareMode::Changed,
        "len=64（非ゼロ・非重複検証）",
        |w| w.write_u32(64),
        |resp| verify_rng_pair(resp, 64, true),
    );

    reg.add(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetBytes",
        "get_bytes_empty",
        CompareMode::Exact,
        "len=0（空 Vec 返却）",
        |w| w.write_u32(0),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetBytes",
        "get_bytes_32",
        CompareMode::Changed,
        "len=32（鍵長・非重複検証）",
        |w| w.write_u32(32),
        |resp| verify_rng_pair(resp, 32, true),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetBytes",
        "get_bytes_1024",
        CompareMode::Changed,
        "len=1024（大容量乱数検証）",
        |w| w.write_u32(1024),
        |resp| verify_rng_pair(resp, 1024, true),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetArray",
        "get_array_0",
        CompareMode::DotrsOnly,
        "N=0（固定長空配列）",
        |w| w.write_u32(0),
        |resp| verify_rng_pair(resp, 0, false),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetArray",
        "get_array_12",
        CompareMode::DotrsOnly,
        "N=12（ナンス長固定配列）",
        |w| w.write_u32(12),
        |resp| verify_rng_pair(resp, 12, false),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetArray",
        "get_array_32",
        CompareMode::DotrsOnly,
        "N=32（暗号鍵長固定配列）",
        |w| w.write_u32(32),
        |resp| verify_rng_pair(resp, 32, false),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetArray",
        "get_array_64",
        CompareMode::DotrsOnly,
        "N=64（長固定配列）",
        |w| w.write_u32(64),
        |resp| verify_rng_pair(resp, 64, false),
    );

    reg.add(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetU32Below",
        "upper_zero_error",
        CompareMode::Error,
        "upper_bound=0（拒否エラー）",
        |w| w.write_u32(0),
    );
    reg.add(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetU32Below",
        "upper_one_exact_zero",
        CompareMode::Exact,
        "upper_bound=1（常に 0）",
        |w| w.write_u32(1),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetU32Below",
        "upper_6_range",
        CompareMode::Changed,
        "upper_bound=6（0..6 範囲保証）",
        |w| w.write_u32(6),
        |resp| verify_rng_u32_range(resp, 6, true),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetU32Below",
        "upper_i32_max_range",
        CompareMode::Changed,
        "upper_bound=i32::MAX（範囲保証）",
        |w| w.write_u32(i32::MAX as u32),
        |resp| verify_rng_u32_range(resp, i32::MAX as u32, true),
    );
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.RandomNumberGenerator.GetU32Below",
        "upper_u32_max_dotrs_only",
        CompareMode::DotrsOnly,
        "upper_bound=u32::MAX（dotrs u32 上限境界）",
        |w| w.write_u32(u32::MAX),
        |resp| verify_rng_u32_range(resp, u32::MAX, false),
    );
}

fn verify_zeroizing_lifecycle(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = match res {
            Ok(o) => o,
            Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
        };
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] ステータス不正: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let ops_ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let dbg_str = r.read_string().map_err(|e| format!("[{env}] {e}"))?;
        let zero_ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let drop_ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

        if !ops_ok || !zero_ok || !drop_ok || dbg_str != "Zeroizing([REDACTED])" {
            return Err(format!(
                "[{env}] Zeroizing 検証失敗: ops={ops_ok}, dbg={dbg_str}, zero={zero_ok}, drop={drop_ok}"
            ));
        }
    }
    Ok(())
}

fn verify_crypto_error_api(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = match res {
            Ok(o) => o,
            Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
        };
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] ステータス不正: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let disp = r.read_string().map_err(|e| format!("[{env}] {e}"))?;
        let count = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

        if !ok || disp != "暗号処理エラー: 上限値不正" || count != 14 {
            return Err(format!(
                "[{env}] CryptoError API 検証失敗: ok={ok}, disp={disp}, count={count}"
            ));
        }
    }
    Ok(())
}

fn register_zeroize_and_error(reg: &mut SuiteRegistry) {
    let fte_id = "System.Security.Cryptography.CryptographicOperations.FixedTimeEquals";
    reg.add(NS, fte_id, "empty_vs_empty", CompareMode::Exact, "空 vs 空 (true)", |w| {
        w.write_bytes(&[]);
        w.write_bytes(&[]);
    });
    reg.add(NS, fte_id, "equal_32bytes", CompareMode::Exact, "32バイト完全一致 (true)", |w| {
        w.write_bytes(&[0xA5u8; 32]);
        w.write_bytes(&[0xA5u8; 32]);
    });
    reg.add(NS, fte_id, "diff_first_bit", CompareMode::Exact, "先頭1bit差異 (false)", |w| {
        let mut b = [0xA5u8; 32];
        if let Some(x) = b.get_mut(0) {
            *x ^= 0x80;
        }
        w.write_bytes(&[0xA5u8; 32]);
        w.write_bytes(&b);
    });
    reg.add(NS, fte_id, "diff_middle_bit", CompareMode::Exact, "中間1bit差異 (false)", |w| {
        let mut b = [0xA5u8; 32];
        if let Some(x) = b.get_mut(15) {
            *x ^= 0x10;
        }
        w.write_bytes(&[0xA5u8; 32]);
        w.write_bytes(&b);
    });
    reg.add(NS, fte_id, "diff_last_bit", CompareMode::Exact, "末尾1bit差異 (false)", |w| {
        let mut b = [0xA5u8; 32];
        if let Some(x) = b.get_mut(31) {
            *x ^= 0x01;
        }
        w.write_bytes(&[0xA5u8; 32]);
        w.write_bytes(&b);
    });
    reg.add(NS, fte_id, "diff_length_31_vs_32", CompareMode::Exact, "長さ不一致 31 vs 32 (false)", |w| {
        w.write_bytes(&[0xA5u8; 31]);
        w.write_bytes(&[0xA5u8; 32]);
    });
    reg.add(NS, fte_id, "diff_empty_vs_1byte", CompareMode::Exact, "空 vs 1バイト (false)", |w| {
        w.write_bytes(&[]);
        w.write_bytes(&[0x00u8]);
    });

    let zm_id = "System.Security.Cryptography.CryptographicOperations.ZeroMemory";
    reg.add(NS, zm_id, "zeroize_empty", CompareMode::Exact, "空バッファゼロ化", |w| {
        w.write_bytes(&[]);
    });
    reg.add(NS, zm_id, "zeroize_1byte", CompareMode::Exact, "1バイト [0xFF] ゼロ化", |w| {
        w.write_bytes(&[0xFFu8]);
    });
    reg.add(NS, zm_id, "zeroize_32bytes", CompareMode::Exact, "32バイト秘密値ゼロ化", |w| {
        w.write_bytes(&[0x5Au8; 32]);
    });
    let all_256: Vec<u8> = (0u16..=255u16).map(|v| v as u8).collect();
    reg.add(NS, zm_id, "zeroize_256bytes", CompareMode::Exact, "0x00..=0xFF 256バイトゼロ化", |w| {
        w.write_bytes(&all_256);
    });

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Zeroizing.Lifecycle",
        "zeroizing_and_zeroize_all_types",
        CompareMode::DotrsOnly,
        "Zeroizing<T> RAII・Drop・Debug REDACTED・全Zeroize実装型",
        |_| {},
        verify_zeroizing_lifecycle,
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.CryptoError.VerifyApi",
        "crypto_error_and_all_14_kinds",
        CompareMode::DotrsOnly,
        "CryptoError const構築・Display・全14種別検証",
        |_| {},
        verify_crypto_error_api,
    );
}

fn register_sha_hashes(reg: &mut SuiteRegistry) {
    let one_id = "System.Security.Cryptography.Hash.OneShot";
    let fips_56 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let fips_112 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let million_a = vec![b'a'; 1_000_000];

    // SHA-256 NIST ベクタ
    reg.add_with_verifier(
        NS,
        one_id,
        "sha256_empty_nist",
        CompareMode::Exact,
        "SHA-256 空入力 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(b"");
        },
        |r| verify_exact_and_hex(r, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha256_abc_nist",
        CompareMode::Exact,
        "SHA-256 \"abc\" (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(b"abc");
        },
        |r| verify_exact_and_hex(r, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha256_2block_nist",
        CompareMode::Exact,
        "SHA-256 56B 2ブロック境界 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(fips_56);
        },
        |r| verify_exact_and_hex(r, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha256_million_a_nist",
        CompareMode::Exact,
        "SHA-256 100万回 'a' (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(&million_a);
        },
        |r| verify_exact_and_hex(r, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
    );

    // SHA-384 NIST ベクタ
    reg.add_with_verifier(
        NS,
        one_id,
        "sha384_empty_nist",
        CompareMode::Exact,
        "SHA-384 空入力 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA384);
            w.write_bytes(b"");
        },
        |r| verify_exact_and_hex(r, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha384_abc_nist",
        CompareMode::Exact,
        "SHA-384 \"abc\" (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA384);
            w.write_bytes(b"abc");
        },
        |r| verify_exact_and_hex(r, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha384_2block_nist",
        CompareMode::Exact,
        "SHA-384 112B 2ブロック境界 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA384);
            w.write_bytes(fips_112);
        },
        |r| verify_exact_and_hex(r, "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"),
    );

    // SHA-512 NIST ベクタ
    reg.add_with_verifier(
        NS,
        one_id,
        "sha512_empty_nist",
        CompareMode::Exact,
        "SHA-512 空入力 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA512);
            w.write_bytes(b"");
        },
        |r| verify_exact_and_hex(r, "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha512_abc_nist",
        CompareMode::Exact,
        "SHA-512 \"abc\" (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA512);
            w.write_bytes(b"abc");
        },
        |r| verify_exact_and_hex(r, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha512_2block_nist",
        CompareMode::Exact,
        "SHA-512 112B 2ブロック境界 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA512);
            w.write_bytes(fips_112);
        },
        |r| verify_exact_and_hex(r, "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"),
    );

    // SHA-1 NIST ベクタ
    reg.add_with_verifier(
        NS,
        one_id,
        "sha1_empty_nist",
        CompareMode::Exact,
        "SHA-1 空入力 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(b"");
        },
        |r| verify_exact_and_hex(r, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha1_abc_nist",
        CompareMode::Exact,
        "SHA-1 \"abc\" (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(b"abc");
        },
        |r| verify_exact_and_hex(r, "a9993e364706816aba3e25717850c26c9cd0d89d"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha1_2block_nist",
        CompareMode::Exact,
        "SHA-1 56B 2ブロック境界 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(fips_56);
        },
        |r| verify_exact_and_hex(r, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
    );

    // ブロック境界長 (55/63/64/65, 111/127/128/129) と UTF-8 入力
    let utf8_sample = "日本語テスト🔐UTF-8ハッシュ境界".as_bytes();
    for (alg_name, alg) in [
        ("sha256", ALG_SHA256),
        ("sha384", ALG_SHA384),
        ("sha512", ALG_SHA512),
        ("sha1", ALG_SHA1),
    ] {
        for size in [55usize, 63, 64, 65, 111, 127, 128, 129] {
            let payload: Vec<u8> = (0..size).map(|i| (i & 0xFF) as u8).collect();
            reg.add(
                NS,
                one_id,
                format!("{alg_name}_boundary_{size}b"),
                CompareMode::Exact,
                format!("{alg_name} {size}バイト境界"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(&payload);
                },
            );
        }
        reg.add(
            NS,
            one_id,
            format!("{alg_name}_utf8"),
            CompareMode::Exact,
            format!("{alg_name} マルチバイト UTF-8"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(utf8_sample);
            },
        );
    }

    // インクリメンタル分割・finalize_reset・reset・Clone 分岐
    let inc_id = "System.Security.Cryptography.Hash.Incremental";
    let rc_id = "System.Security.Cryptography.Hash.ResetAndClone";
    for (alg_name, alg) in [
        ("sha256", ALG_SHA256),
        ("sha384", ALG_SHA384),
        ("sha512", ALG_SHA512),
        ("sha1", ALG_SHA1),
    ] {
        reg.add(
            NS,
            inc_id,
            format!("{alg_name}_byte_by_byte_with_empty"),
            CompareMode::Exact,
            format!("{alg_name} 1バイト分割+空チャンク"),
            |w| {
                w.write_u8(alg);
                let chunks = vec![
                    b"a".to_vec(),
                    Vec::new(),
                    b"b".to_vec(),
                    b"c".to_vec(),
                    Vec::new(),
                ];
                w.write_bytes_array(&chunks);
                w.write_bool(false);
            },
        );
        reg.add(
            NS,
            inc_id,
            format!("{alg_name}_cross_block_finalize_reset"),
            CompareMode::Exact,
            format!("{alg_name} ブロック跨ぎ分割+finalize_reset連続計算"),
            |w| {
                w.write_u8(alg);
                let chunks = vec![
                    vec![0x11u8; 63],
                    vec![0x22u8; 2],
                    vec![0x33u8; 129],
                    b"second-msg-".to_vec(),
                    b"tail".to_vec(),
                    vec![0x44u8; 70],
                ];
                w.write_bytes_array(&chunks);
                w.write_bool(true);
            },
        );
        reg.add(
            NS,
            rc_id,
            format!("{alg_name}_reset_and_clone_branch"),
            CompareMode::Exact,
            format!("{alg_name} reset破棄＋Clone中間分岐"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(b"dirty-prefix-discarded-by-reset");
                w.write_bytes(&[0xABu8; 65]);
                w.write_bytes(b"-branch-alpha");
                w.write_bytes("-branch-beta-日本語".as_bytes());
            },
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Hash.ConstantsAndDebug",
        "hash_constants_const_new_debug_redacted",
        CompareMode::DotrsOnly,
        "BLOCK_SIZE/OUTPUT_SIZE・const new・Debug REDACTED 検証",
        |_| {},
        verify_dotrs_bool_true,
    );
}

fn verify_ripemd160_incremental(resp: &FourEnvResponses) -> Result<(), String> {
    let expected = decode_hex_checked("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")?;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = match res {
            Ok(o) => o,
            Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
        };
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] ステータス不正: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let d = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !ok || d != expected.as_slice() {
            return Err(format!("[{env}] RIPEMD-160 インクリメンタル検証失敗"));
        }
    }
    Ok(())
}

fn decode_hex_checked(hex: &str) -> Result<Vec<u8>, String> {
    super::decode_hex(hex).ok_or_else(|| format!("不正な Hex: {hex}"))
}

fn register_ripemd160(reg: &mut SuiteRegistry) {
    let one_id = "System.Security.Cryptography.Ripemd160.OneShot";
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_empty_iso",
        CompareMode::DotrsOnly,
        "空入力 (ISO/IEC 10118-3)",
        |w| w.write_bytes(b""),
        |r| verify_dotrs_bytes_and_hex(r, "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_a_iso",
        CompareMode::DotrsOnly,
        "\"a\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"a"),
        |r| verify_dotrs_bytes_and_hex(r, "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_abc_iso",
        CompareMode::DotrsOnly,
        "\"abc\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"abc"),
        |r| verify_dotrs_bytes_and_hex(r, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_message_digest_iso",
        CompareMode::DotrsOnly,
        "\"message digest\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"message digest"),
        |r| verify_dotrs_bytes_and_hex(r, "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_alpha_iso",
        CompareMode::DotrsOnly,
        "\"a..z\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"abcdefghijklmnopqrstuvwxyz"),
        |r| verify_dotrs_bytes_and_hex(r, "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_2block_iso",
        CompareMode::DotrsOnly,
        "56B 2ブロック境界 (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        |r| verify_dotrs_bytes_and_hex(r, "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_alnum_iso",
        CompareMode::DotrsOnly,
        "\"A..Z a..z 0..9\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
        |r| verify_dotrs_bytes_and_hex(r, "b0e20b6e3116640286ed3a87a5713079b21f5189"),
    );
    let digits80 = b"12345678901234567890123456789012345678901234567890123456789012345678901234567890";
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_80digits_iso",
        CompareMode::DotrsOnly,
        "\"1234567890\"×8 (ISO/IEC 10118-3)",
        |w| w.write_bytes(digits80),
        |r| verify_dotrs_bytes_and_hex(r, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
    );
    let million_a = vec![b'a'; 1_000_000];
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_million_a_iso",
        CompareMode::DotrsOnly,
        "100万回 'a' (ISO/IEC 10118-3)",
        |w| w.write_bytes(&million_a),
        |r| verify_dotrs_bytes_and_hex(r, "52783243c1697bdbe16d37f97f68f08325dc1528"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ripemd160.Incremental",
        "ripemd160_incremental_reset_clone",
        CompareMode::DotrsOnly,
        "RIPEMD-160 分割update・finalize_reset・reset・Clone分岐",
        |w| {
            let chunks = vec![b"a".to_vec(), Vec::new(), b"b".to_vec(), b"c".to_vec()];
            w.write_bytes_array(&chunks);
            w.write_bytes(b"dirty-bytes");
            w.write_bytes(&[0x55u8; 65]);
            w.write_bytes(b"-left");
            w.write_bytes(b"-right");
        },
        verify_ripemd160_incremental,
    );
}
