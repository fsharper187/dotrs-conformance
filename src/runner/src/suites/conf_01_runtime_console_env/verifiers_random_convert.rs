use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcStatus};

use super::verifiers::{ensure_dotrs_3env_same, expect_err, expect_ok, get_orig};
use crate::client::FourEnvResponses;

fn ensure_dotrs_3env_err_contains(resp: &FourEnvResponses, needle: &str) -> Result<(), String> {
    let w = expect_err("dotrs-win", &resp.win)?;
    let g = expect_err("dotrs-glibc", &resp.glibc)?;
    let m = expect_err("dotrs-musl", &resp.musl)?;
    if !needle.is_empty() {
        for (env, msg) in [("dotrs-win", w), ("dotrs-glibc", g), ("dotrs-musl", m)] {
            if !msg.contains(needle) {
                return Err(format!(
                    "[{env}] エラー詳細に '{needle}' が含まれません: {msg}"
                ));
            }
        }
    }
    Ok(())
}

// --- Random 検証関数群 ---

pub(super) fn verify_random_from_seed_suite(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let reproducible = r.read_bool()?;
    let _u64_1 = r.read_u64()?;
    let _u32_val = r.read_u32()?;
    let i32_val = r.read_i32()?;
    let i64_val = r.read_i64()?;
    let f64_in_range = r.read_bool()?;
    let f64_val = r.read_f64()?;
    let bytes = r.read_bytes()?;
    let deck = r.read_i32_array()?;
    let choose_empty = r.read_bool()?;
    let chosen_val = r.read_i32()?;
    let choose_mut_ok = r.read_bool()?;
    let hex_zero = r.read_str()?;
    let hex_odd_upper = r.read_str()?;
    let hex_even_lower = r.read_str()?;
    let str_zero = r.read_option(|pr| pr.read_string())?;
    let str_none = r.read_option(|pr| pr.read_string())?;
    let str_jp = r.read_str()?;
    r.ensure_exhausted()?;

    if !reproducible || !f64_in_range || !choose_empty || !choose_mut_ok {
        return Err(String::from("Random::from_seed 基本フラグ検証失敗"));
    }
    if !(-50..50).contains(&i32_val) || !(-1_000_000..1_000_000).contains(&i64_val) {
        return Err(format!("Random 範囲外: i32={i32_val}, i64={i64_val}"));
    }
    if !(0.0..1.0).contains(&f64_val)
        || bytes.len() != 16
        || deck.len() != 8
        || !(1..=8).contains(&chosen_val)
    {
        return Err(String::from("Random 出力形式/サイズ不正"));
    }
    if !hex_zero.is_empty()
        || hex_odd_upper.len() != 15
        || !hex_odd_upper
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        || hex_even_lower.len() != 16
        || !hex_even_lower
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "Random hex 生成不正: '{hex_odd_upper}', '{hex_even_lower}'"
        ));
    }
    if str_zero.as_deref() != Some("") || str_none.is_some() || str_jp.chars().count() != 10 {
        return Err(format!(
            "Random::get_string 不正: zero={str_zero:?}, none={str_none:?}"
        ));
    }
    Ok(())
}

pub(super) fn verify_random_default_and_new(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let ok = r.read_bool()?;
    r.ensure_exhausted()?;
    if !ok {
        return Err(String::from("Random::new / default 範囲チェック失敗"));
    }
    Ok(())
}

pub(super) fn verify_random_i32_range_neg50_neg10(resp: &FourEnvResponses) -> Result<(), String> {
    check_i32_range_4env(resp, -50, -10)
}

pub(super) fn verify_random_i32_range_single_5(resp: &FourEnvResponses) -> Result<(), String> {
    check_i32_range_4env(resp, 5, 6)
}

fn check_i32_range_4env(resp: &FourEnvResponses, min: i32, max: i32) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let v = r.read_i32().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if v < min || v >= max {
            return Err(format!(
                "[{env}] next_i32 範囲外: {v} not in [{min}, {max})"
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_random_i32_min_gt_max_10(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_i32_min_fallback(resp, 10)
}

pub(super) fn verify_random_i32_min_gt_max_max(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_i32_min_fallback(resp, i32::MAX)
}

fn check_changed_i32_min_fallback(
    resp: &FourEnvResponses,
    expected_min: i32,
) -> Result<(), String> {
    let _ = expect_err("csharp", get_orig(resp)?)?;
    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&d_out.payload);
    let v = r.read_i32()?;
    r.ensure_exhausted()?;
    if v != expected_min {
        return Err(format!(
            "[dotrs] min > max フォールバック不一致: actual={v}, expected={expected_min}"
        ));
    }
    Ok(())
}

pub(super) fn verify_random_i64_min_gt_max_10(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_i64_min_fallback(resp, 10)
}

pub(super) fn verify_random_i64_min_gt_max_max(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_i64_min_fallback(resp, i64::MAX)
}

fn check_changed_i64_min_fallback(
    resp: &FourEnvResponses,
    expected_min: i64,
) -> Result<(), String> {
    let _ = expect_err("csharp", get_orig(resp)?)?;
    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&d_out.payload);
    let v = r.read_i64()?;
    r.ensure_exhausted()?;
    if v != expected_min {
        return Err(format!(
            "[dotrs] min > max フォールバック不一致: actual={v}, expected={expected_min}"
        ));
    }
    Ok(())
}

pub(super) fn verify_random_try_next_valid(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let opt32 = r.read_option(|pr| pr.read_i32())?;
    let opt64 = r.read_option(|pr| pr.read_i64())?;
    r.ensure_exhausted()?;
    let Some(v32) = opt32 else {
        return Err(String::from("try_next_i32 が None を返しました"));
    };
    let Some(v64) = opt64 else {
        return Err(String::from("try_next_i64 が None を返しました"));
    };
    if !(0..100).contains(&v32) || v64 == i64::MAX {
        return Err(format!("try_next 範囲外: v32={v32}, v64={v64}"));
    }
    Ok(())
}

pub(super) fn verify_random_try_next_invalid(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let opt32 = r.read_option(|pr| pr.read_i32())?;
    let opt64 = r.read_option(|pr| pr.read_i64())?;
    r.ensure_exhausted()?;
    if opt32.is_some() || opt64.is_some() {
        return Err(format!(
            "try_next 不正範囲で Some が返却されました: {opt32:?}, {opt64:?}"
        ));
    }
    Ok(())
}

pub(super) fn verify_random_get_string_empty_nonzero(
    resp: &FourEnvResponses,
) -> Result<(), String> {
    let _ = expect_err("csharp", get_orig(resp)?)?;
    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&d_out.payload);
    let opt = r.read_option(|pr| pr.read_string())?;
    r.ensure_exhausted()?;
    if opt.is_some() {
        return Err(format!(
            "[dotrs] 空文字集合(len>0)で Some が返却されました: {opt:?}"
        ));
    }
    Ok(())
}

pub(super) fn verify_random_get_string_empty_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    match orig {
        Ok(o) if o.status == RpcStatus::ExpectedError => {}
        Ok(o) if o.status == RpcStatus::Ok => {
            let mut ro = PayloadReader::new(&o.payload);
            let s = ro.read_option(|pr| pr.read_string())?;
            ro.ensure_exhausted()?;
            if s.as_deref() != Some("") {
                return Err(format!("[csharp] 予期しない応答: {s:?}"));
            }
        }
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }

    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&d_out.payload);
    let opt = rd.read_option(|pr| pr.read_string())?;
    rd.ensure_exhausted()?;
    if opt.as_deref() != Some("") {
        return Err(format!(
            "[dotrs] length=0 空文字集合で Some(\"\") 期待: {opt:?}"
        ));
    }
    Ok(())
}

pub(super) fn verify_random_get_string_utf8(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let opt = r
            .read_option(|pr| pr.read_string())
            .map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        let Some(s) = opt else {
            return Err(format!("[{env}] get_string が None を返しました"));
        };
        if s.chars().count() != 12 || !s.chars().all(|c| "あいう🚀".contains(c)) {
            return Err(format!("[{env}] get_string 出力不正: {s}"));
        }
    }
    Ok(())
}

pub(super) fn verify_random_fill_secure_0(resp: &FourEnvResponses) -> Result<(), String> {
    check_fill_secure_4env(resp, 0, 0, true)
}

pub(super) fn verify_random_fill_secure_32_31_upper(resp: &FourEnvResponses) -> Result<(), String> {
    check_fill_secure_4env(resp, 32, 31, false)
}

pub(super) fn verify_random_fill_secure_64_32_lower(resp: &FourEnvResponses) -> Result<(), String> {
    check_fill_secure_4env(resp, 64, 32, true)
}

fn check_fill_secure_4env(
    resp: &FourEnvResponses,
    exp_bytes: usize,
    exp_hex: usize,
    lowercase: bool,
) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let bytes = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        let hex = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

        if !ok || bytes.len() != exp_bytes || hex.len() != exp_hex {
            return Err(format!(
                "[{env}] fill_secure 長さ/成否不正: ok={ok}, b={}, h={}",
                bytes.len(),
                hex.len()
            ));
        }
        if exp_bytes >= 16 && bytes.iter().all(|b| *b == 0) {
            return Err(format!("[{env}] fill_secure が全ゼロを返しました"));
        }
        let hex_valid = hex.bytes().all(|b| {
            b.is_ascii_digit()
                || if lowercase {
                    (b'a'..=b'f').contains(&b)
                } else {
                    (b'A'..=b'F').contains(&b)
                }
        });
        if !hex_valid {
            return Err(format!("[{env}] 16進文字列形式不正: {hex}"));
        }
    }
    Ok(())
}

// --- Convert 検証関数群 ---

pub(super) fn verify_convert_base64_non_canonical(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    match orig {
        Ok(o) if o.status == RpcStatus::Ok || o.status == RpcStatus::ExpectedError => {}
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }
    ensure_dotrs_3env_err_contains(resp, "InvalidPadding")
}

pub(super) fn verify_convert_base64url_pad_fbff(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_base64url_pad(resp, &[0xFB, 0xFF])
}

pub(super) fn verify_convert_base64url_pad_61(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_base64url_pad(resp, &[0x61])
}

pub(super) fn verify_convert_base64url_pad_6162(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_base64url_pad(resp, &[0x61, 0x62])
}

fn check_changed_base64url_pad(resp: &FourEnvResponses, expected: &[u8]) -> Result<(), String> {
    let orig = get_orig(resp)?;
    match orig {
        Ok(o) if o.status == RpcStatus::ExpectedError => {}
        Ok(o) if o.status == RpcStatus::Ok => {
            let mut ro = PayloadReader::new(&o.payload);
            let b = ro.read_bytes()?;
            ro.ensure_exhausted()?;
            if b != expected {
                return Err(format!("[csharp] デコード結果不一致: {b:02x?}"));
            }
        }
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }

    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&d_out.payload);
    let b = rd.read_bytes()?;
    rd.ensure_exhausted()?;
    if b != expected {
        return Err(format!(
            "[dotrs] Base64Url パディング付きデコード不一致: actual={b:02x?}, expected={expected:02x?}"
        ));
    }
    Ok(())
}

pub(super) fn verify_convert_base64url_invalid_pad(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    match orig {
        Ok(o) if o.status == RpcStatus::Ok || o.status == RpcStatus::ExpectedError => {}
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }
    ensure_dotrs_3env_err_contains(resp, "InvalidPadding")
}

pub(super) fn verify_convert_error_kinds(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..4usize {
        if !r.read_bool()? {
            return Err(format!(
                "ConvertError バリアント検査[{idx}] が false でした"
            ));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}
