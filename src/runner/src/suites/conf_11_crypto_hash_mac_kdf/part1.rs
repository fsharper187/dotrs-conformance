use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::NS;

pub fn register(reg: &mut SuiteRegistry) {
    register_rng(reg);
    register_zeroize_and_error(reg);
}

fn verify_rng_pair(
    resp: &FourEnvResponses,
    expected_len: usize,
    include_orig: bool,
) -> Result<(), String> {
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
        return Err(format!(
            "[{env}] Status=0 を期待しましたが {:?}: {detail}",
            out.status
        ));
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
        return Err(format!(
            "[{env}] Status=0 を期待しましたが {:?}: {detail}",
            out.status
        ));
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
    reg.add(
        NS,
        fte_id,
        "empty_vs_empty",
        CompareMode::Exact,
        "空 vs 空 (true)",
        |w| {
            w.write_bytes(&[]);
            w.write_bytes(&[]);
        },
    );
    reg.add(
        NS,
        fte_id,
        "equal_32bytes",
        CompareMode::Exact,
        "32バイト完全一致 (true)",
        |w| {
            w.write_bytes(&[0xA5u8; 32]);
            w.write_bytes(&[0xA5u8; 32]);
        },
    );
    reg.add(
        NS,
        fte_id,
        "diff_first_bit",
        CompareMode::Exact,
        "先頭1bit差異 (false)",
        |w| {
            let mut b = [0xA5u8; 32];
            if let Some(x) = b.get_mut(0) {
                *x ^= 0x80;
            }
            w.write_bytes(&[0xA5u8; 32]);
            w.write_bytes(&b);
        },
    );
    reg.add(
        NS,
        fte_id,
        "diff_middle_bit",
        CompareMode::Exact,
        "中間1bit差異 (false)",
        |w| {
            let mut b = [0xA5u8; 32];
            if let Some(x) = b.get_mut(15) {
                *x ^= 0x10;
            }
            w.write_bytes(&[0xA5u8; 32]);
            w.write_bytes(&b);
        },
    );
    reg.add(
        NS,
        fte_id,
        "diff_last_bit",
        CompareMode::Exact,
        "末尾1bit差異 (false)",
        |w| {
            let mut b = [0xA5u8; 32];
            if let Some(x) = b.get_mut(31) {
                *x ^= 0x01;
            }
            w.write_bytes(&[0xA5u8; 32]);
            w.write_bytes(&b);
        },
    );
    reg.add(
        NS,
        fte_id,
        "diff_length_31_vs_32",
        CompareMode::Exact,
        "長さ不一致 31 vs 32 (false)",
        |w| {
            w.write_bytes(&[0xA5u8; 31]);
            w.write_bytes(&[0xA5u8; 32]);
        },
    );
    reg.add(
        NS,
        fte_id,
        "diff_empty_vs_1byte",
        CompareMode::Exact,
        "空 vs 1バイト (false)",
        |w| {
            w.write_bytes(&[]);
            w.write_bytes(&[0x00u8]);
        },
    );

    let zm_id = "System.Security.Cryptography.CryptographicOperations.ZeroMemory";
    reg.add(
        NS,
        zm_id,
        "zeroize_empty",
        CompareMode::Exact,
        "空バッファゼロ化",
        |w| {
            w.write_bytes(&[]);
        },
    );
    reg.add(
        NS,
        zm_id,
        "zeroize_1byte",
        CompareMode::Exact,
        "1バイト [0xFF] ゼロ化",
        |w| {
            w.write_bytes(&[0xFFu8]);
        },
    );
    reg.add(
        NS,
        zm_id,
        "zeroize_32bytes",
        CompareMode::Exact,
        "32バイト秘密値ゼロ化",
        |w| {
            w.write_bytes(&[0x5Au8; 32]);
        },
    );
    let all_256: Vec<u8> = (0u16..=255u16).map(|v| v as u8).collect();
    reg.add(
        NS,
        zm_id,
        "zeroize_256bytes",
        CompareMode::Exact,
        "0x00..=0xFF 256バイトゼロ化",
        |w| {
            w.write_bytes(&all_256);
        },
    );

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
