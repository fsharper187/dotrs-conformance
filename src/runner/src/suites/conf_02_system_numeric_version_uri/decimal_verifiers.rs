use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::{ensure_dotrs_three_ok, expect_err_env, expect_ok_env, expect_orig};
use crate::client::FourEnvResponses;

pub fn verify_decimal_constants(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let max_scale = r.read_u8()?;
    if max_scale != 28 {
        return Err(format!("MAX_SCALE 不一致: {max_scale}"));
    }
    let expected = [
        "0",
        "1",
        "-1",
        "2",
        "10",
        "100",
        "1000",
        "79228162514264337593543950335",
        "-79228162514264337593543950335",
    ];
    for exp in expected {
        let bits = r.read_i32_array()?;
        if bits.len() != 4 {
            return Err(format!("定数 bits 長が不正です: {}", bits.len()));
        }
        let text = r.read_str()?;
        if text != exp {
            return Err(format!("Decimal 定数不一致: actual={text}, expected={exp}"));
        }
    }
    r.ensure_exhausted()
}

pub fn verify_from_parts_neg_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_ok_env("csharp", orig)?;
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let lo = r.read_i32()?;
    let mid = r.read_i32()?;
    let hi = r.read_i32()?;
    let is_neg = r.read_bool()?;
    let scale = r.read_u8()?;
    let text = r.read_str()?;
    r.ensure_exhausted()?;
    if (lo, mid, hi, is_neg, scale) != (0, 0, 0, true, 2) || text != "0.00" {
        return Err(format!(
            "dotrs 負ゼロ FromParts 結果が仕様と異なります: ({lo},{mid},{hi},{is_neg},{scale}) text={text}"
        ));
    }
    Ok(())
}

pub fn verify_all_flags_true(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let flags = r.read_array(|rd| rd.read_bool())?;
    r.ensure_exhausted()?;
    for (idx, &ok) in flags.iter().enumerate() {
        if !ok {
            return Err(format!("DotrsConstructors チェック #{idx} が false でした"));
        }
    }
    Ok(())
}

pub fn verify_parse_neg_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_ok_env("csharp", orig)?;
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let bits = r.read_i32_array()?;
    let scale = r.read_u8()?;
    let text = r.read_str()?;
    r.ensure_exhausted()?;
    if scale != 2 || text != "0.00" || bits != [0, 0, 0, 2 << 16] {
        return Err(format!(
            "dotrs \"-0.00\" パース結果が仕様と異なります: scale={scale}, text={text}, bits={bits:?}"
        ));
    }
    Ok(())
}

pub fn verify_parse_variant_result(
    resp: &FourEnvResponses,
    expect_ok: bool,
    expected_str: &str,
) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let is_ok = r.read_bool()?;
    let text = r.read_str()?;
    let try_ok = r.read_bool()?;
    let from_str_ok = r.read_bool()?;
    r.ensure_exhausted()?;
    if is_ok != expect_ok || text != expected_str || !try_ok || !from_str_ok {
        return Err(format!(
            "ParseVariant 期待値不一致: is_ok={is_ok}, text={text}, try_ok={try_ok}, from_str_ok={from_str_ok}"
        ));
    }
    Ok(())
}

pub fn verify_inspect_neg_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let _o_scale = ro.read_u8()?;
    let o_zero = ro.read_bool()?;
    let o_neg = ro.read_bool()?;
    let _o_int = ro.read_bool()?;
    let o_sign = ro.read_i32()?;
    let _o_abs = ro.read_i32_array()?;
    let _o_f64 = ro.read_u64()?;
    ro.ensure_exhausted()?;
    if !o_zero || !o_neg || o_sign != 0 {
        return Err(format!(
            "[csharp] -0.00 の仕様期待値と異なります: is_zero={o_zero}, is_neg={o_neg}, sign={o_sign}"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let scale = r.read_u8()?;
    let is_zero = r.read_bool()?;
    let is_neg = r.read_bool()?;
    let is_int = r.read_bool()?;
    let sign = r.read_i32()?;
    let _abs = r.read_i32_array()?;
    let _f64 = r.read_u64()?;
    r.ensure_exhausted()?;
    if scale != 2 || !is_zero || is_neg || !is_int || sign != 0 {
        return Err(format!(
            "[dotrs] -0.00 の仕様期待値と異なります: scale={scale}, is_zero={is_zero}, is_neg={is_neg}, is_int={is_int}, sign={sign}"
        ));
    }
    Ok(())
}

pub fn verify_dotrs_decimal_str(resp: &FourEnvResponses, expected: &str) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let _bits = r.read_i32_array()?;
    let text = r.read_str()?;
    r.ensure_exhausted()?;
    if text != expected {
        return Err(format!(
            "Decimal 結果文字列不一致: actual={text}, expected={expected}"
        ));
    }
    Ok(())
}

fn verify_sat_with_expected(resp: &FourEnvResponses, expected: &str) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_err_env("csharp", orig)?;
    verify_dotrs_decimal_str(resp, expected)
}

pub fn verify_sat_max(resp: &FourEnvResponses) -> Result<(), String> {
    verify_sat_with_expected(resp, "79228162514264337593543950335")
}

pub fn verify_sat_min(resp: &FourEnvResponses) -> Result<(), String> {
    verify_sat_with_expected(resp, "-79228162514264337593543950335")
}

pub fn verify_sat_zero(resp: &FourEnvResponses) -> Result<(), String> {
    verify_sat_with_expected(resp, "0")
}

pub fn verify_checked_rem_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let _o_bits = ro.read_i32_array()?;
    let o_text = ro.read_str()?;
    ro.ensure_exhausted()?;
    if o_text != "0" && o_text != "0.0" {
        return Err(format!(
            "[csharp] MAX % 0.1 結果がゼロではありません: {o_text}"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let _d_bits = r.read_i32_array()?;
    let d_text = r.read_str()?;
    r.ensure_exhausted()?;
    if d_text != "0" && d_text != "0.0" {
        return Err(format!(
            "[dotrs] MAX % 0.1 結果がゼロではありません: {d_text}"
        ));
    }
    Ok(())
}

pub fn verify_parse_underflow_to_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let o_bits = ro.read_i32_array()?;
    let o_scale = ro.read_u8()?;
    let _o_text = ro.read_str()?;
    ro.ensure_exhausted()?;
    if o_bits != [0, 0, 0, 28 << 16] || o_scale != 28 {
        return Err(format!(
            "[csharp] 1e-100 アンダーフロー期待値と異なります: bits={o_bits:?}, scale={o_scale}"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let d_bits = r.read_i32_array()?;
    let d_scale = r.read_u8()?;
    let d_text = r.read_str()?;
    r.ensure_exhausted()?;
    if d_bits != [0, 0, 0, 0] || d_scale != 0 || d_text != "0" {
        return Err(format!(
            "[dotrs] 1e-100 は Decimal::ZERO を期待しました: bits={d_bits:?}, scale={d_scale}, text={d_text}"
        ));
    }
    Ok(())
}

pub fn verify_from_f64_0_1(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let _o_bits = ro.read_i32_array()?;
    let o_text = ro.read_str()?;
    ro.ensure_exhausted()?;
    if !o_text.starts_with("0.1") {
        return Err(format!(
            "[csharp] (decimal)0.1d が 0.1 近似値ではありません: {o_text}"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let d_bits = r.read_i32_array()?;
    let d_text = r.read_str()?;
    r.ensure_exhausted()?;
    if d_bits != [1, 0, 0, 1 << 16] || d_text != "0.1" {
        return Err(format!(
            "[dotrs] try_from_f64(0.1) は \"0.1\" を期待しました: bits={d_bits:?}, text={d_text}"
        ));
    }
    Ok(())
}

pub fn verify_div_exact_strip_zeros(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let o_bits = ro.read_i32_array()?;
    let o_text = ro.read_str()?;
    ro.ensure_exhausted()?;
    if o_bits != [40, 0, 0, 2 << 16] || o_text != "0.40" {
        return Err(format!(
            "[csharp] 1.000 / 2.5 期待値不一致: bits={o_bits:?}, text={o_text}"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let d_bits = r.read_i32_array()?;
    let d_text = r.read_str()?;
    r.ensure_exhausted()?;
    if d_bits != [4, 0, 0, 1 << 16] || d_text != "0.4" {
        return Err(format!(
            "[dotrs] checked_div(1.000, 2.5) は normalize 済み \"0.4\" を期待しました: bits={d_bits:?}, text={d_text}"
        ));
    }
    Ok(())
}

pub fn verify_round_neg_small_to_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let o_bits = ro.read_i32_array()?;
    let _o_text = ro.read_str()?;
    ro.ensure_exhausted()?;
    if o_bits != [0, 0, 0, i32::MIN] {
        return Err(format!(
            "[csharp] decimal.Round(-0.4m, 0) は負符号付きゼロを期待しました: bits={o_bits:?}"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let d_bits = r.read_i32_array()?;
    let d_text = r.read_str()?;
    r.ensure_exhausted()?;
    if d_bits != [0, 0, 0, 0] || d_text != "0" {
        return Err(format!(
            "[dotrs] (-0.4).round(0) は負符号クリアの \"0\" を期待しました: bits={d_bits:?}, text={d_text}"
        ));
    }
    Ok(())
}
