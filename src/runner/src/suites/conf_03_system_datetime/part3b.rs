use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::helpers::{check_dotrs_3env_err, check_dotrs_3env_ok, check_dotrs_ok_bool};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    register_jst_date_time(reg);
}

fn register_jst_date_time(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.BasicAndConvert",
        "jst_epoch_and_constants",
        CompareMode::DotrsOnly,
        "unix_nanos=0 (1970-01-01T09:00:00+09:00)",
        |w| {
            w.write_u8(0);
            w.write_i128(0);
        },
        |resp| {
            check_jst_basic(
                resp,
                1970,
                1,
                1,
                9,
                0,
                0,
                4,
                4,
                1,
                "1970-01-01T09:00:00+09:00",
            )
        },
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.BasicAndConvert",
        "jst_pre_epoch_rollover",
        CompareMode::DotrsOnly,
        "unix_nanos=-14400s (1969-12-31T20:00:00Z -> 1970-01-01T05:00:00+09:00)",
        |w| {
            w.write_u8(0);
            w.write_i128(-14_400_000_000_000);
        },
        |resp| {
            check_jst_basic(
                resp,
                1970,
                1,
                1,
                5,
                0,
                0,
                4,
                4,
                1,
                "1970-01-01T05:00:00+09:00",
            )
        },
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.BasicAndConvert",
        "jst_now_sanity",
        CompareMode::DotrsOnly,
        "JstDateTime::now() 妥当性確認",
        |w| {
            w.write_u8(1);
            w.write_i128(0);
        },
        |resp| check_dotrs_ok_bool(resp, true),
    );

    reg.add_with_verifier(
        "System",
        "System.JstDateTime.FromYmdHmsNano",
        "jst_from_ymd_leap_nano",
        CompareMode::DotrsOnly,
        "2024-02-29 23:59:59.123456789 JST",
        |w| {
            w.write_i32(2024);
            w.write_u8(2);
            w.write_u8(29);
            w.write_u8(23);
            w.write_u8(59);
            w.write_u8(59);
            w.write_u32(123_456_789);
        },
        |resp| {
            let payload = check_dotrs_3env_ok(resp)?;
            let mut r = PayloadReader::new(payload);
            let _ = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
            let _ = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
            let _ = r.read_i128().map_err(|e| format!("デコード: {e}"))?;
            let sub_ns = r.read_u32().map_err(|e| format!("デコード: {e}"))?;
            let sub_ms = r.read_u16().map_err(|e| format!("デコード: {e}"))?;
            let d_iso = r.read_string().map_err(|e| format!("デコード: {e}"))?;
            let t_iso = r.read_string().map_err(|e| format!("デコード: {e}"))?;
            let j_iso = r.read_string().map_err(|e| format!("デコード: {e}"))?;
            r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
            if sub_ns != 123_456_789
                || sub_ms != 123
                || d_iso != "2024-02-29"
                || t_iso != "23:59:59.123456789"
                || j_iso != "2024-02-29T23:59:59.123456789+09:00"
            {
                return Err(format!("JST 変換値不一致: {j_iso}"));
            }
            Ok(())
        },
    );
    for &(y, m, d, h, min, s, ns, name) in &[
        (
            2023i32,
            2u8,
            29u8,
            0u8,
            0u8,
            0u8,
            0u32,
            "jst_err_2023_02_29",
        ),
        (1900, 2, 29, 0, 0, 0, 0, "jst_err_1900_02_29"),
        (0, 1, 1, 0, 0, 0, 0, "jst_err_year_0"),
        (2026, 12, 1, 24, 0, 0, 0, "jst_err_hour_24"),
        (2026, 12, 1, 0, 0, 0, 1_000_000_000, "jst_err_nano_1e9"),
    ] {
        reg.add_with_verifier(
            "System",
            "System.JstDateTime.FromYmdHmsNano",
            name,
            CompareMode::DotrsOnly,
            format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}.{ns}"),
            |w| {
                w.write_i32(y);
                w.write_u8(m);
                w.write_u8(d);
                w.write_u8(h);
                w.write_u8(min);
                w.write_u8(s);
                w.write_u32(ns);
            },
            check_dotrs_3env_err,
        );
    }

    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Arithmetic",
        "jst_add_days_1",
        CompareMode::DotrsOnly,
        "epoch + 1d",
        |w| {
            w.write_i64(0);
            w.write_u8(0);
            w.write_i64(1);
        },
        |resp| check_jst_arith(resp, 86_400_000_000_000, "1970-01-02T09:00:00+09:00"),
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Arithmetic",
        "jst_add_hours_15",
        CompareMode::DotrsOnly,
        "epoch + 15h (翌日 00:00 JST)",
        |w| {
            w.write_i64(0);
            w.write_u8(1);
            w.write_i64(15);
        },
        |resp| check_jst_arith(resp, 54_000_000_000_000, "1970-01-02T00:00:00+09:00"),
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Arithmetic",
        "jst_sub_span_30m",
        CompareMode::DotrsOnly,
        "epoch - 30m",
        |w| {
            w.write_i64(0);
            w.write_u8(6);
            w.write_i64(1_800_000);
        },
        |resp| check_jst_arith(resp, -1_800_000_000_000, "1970-01-01T08:30:00+09:00"),
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Arithmetic",
        "jst_diff",
        CompareMode::DotrsOnly,
        "epoch+1s - epoch",
        |w| {
            w.write_i64(1000);
            w.write_u8(7);
            w.write_i64(0);
        },
        |resp| check_jst_arith(resp, 1000, "00:00:01.000"),
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Arithmetic",
        "jst_saturation",
        CompareMode::DotrsOnly,
        "i128::MAX/MIN 飽和",
        |w| {
            w.write_i64(0);
            w.write_u8(8);
            w.write_i64(0);
        },
        |resp| check_jst_arith(resp, i128::MAX, "sat-ok"),
    );

    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Parse",
        "jst_parse_iso_z",
        CompareMode::DotrsOnly,
        "parse_iso8601(\"2026-12-01T00:00:00Z\")",
        |w| {
            w.write_u8(0);
            w.write_str("2026-12-01T00:00:00Z");
        },
        |resp| check_jst_parse_str(resp, "2026-12-01T09:00:00+09:00"),
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Parse",
        "jst_parse_iso_ny",
        CompareMode::DotrsOnly,
        "parse_iso8601(\"2026-11-30T19:00:00-0500\")",
        |w| {
            w.write_u8(0);
            w.write_str("2026-11-30T19:00:00-0500");
        },
        |resp| check_jst_parse_str(resp, "2026-12-01T09:00:00+09:00"),
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Parse",
        "jst_parse_iso_err_no_offset",
        CompareMode::DotrsOnly,
        "parse_iso8601(\"2026-12-01 19:40:30\") オフセット必須拒否",
        |w| {
            w.write_u8(0);
            w.write_str("2026-12-01 19:40:30");
        },
        check_dotrs_3env_err,
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Parse",
        "jst_parse_local_space",
        CompareMode::DotrsOnly,
        "parse_local_jst(\"2026-12-01 19:40:30\")",
        |w| {
            w.write_u8(1);
            w.write_str("2026-12-01 19:40:30");
        },
        |resp| check_jst_parse_str(resp, "2026-12-01T19:40:30+09:00"),
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Parse",
        "jst_parse_local_trimmed_ms",
        CompareMode::DotrsOnly,
        "parse_local_jst(\"  2026-12-01T19:40:30.250  \")",
        |w| {
            w.write_u8(1);
            w.write_str("  2026-12-01T19:40:30.250  ");
        },
        |resp| check_jst_parse_str(resp, "2026-12-01T19:40:30.250+09:00"),
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Parse",
        "jst_parse_local_err_with_z",
        CompareMode::DotrsOnly,
        "parse_local_jst(\"2026-12-01T19:40:30Z\") オフセット拒否",
        |w| {
            w.write_u8(1);
            w.write_str("2026-12-01T19:40:30Z");
        },
        check_dotrs_3env_err,
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Parse",
        "jst_parse_local_err_with_offset",
        CompareMode::DotrsOnly,
        "parse_local_jst(\"2026-12-01T19:40:30+09:00\") オフセット拒否",
        |w| {
            w.write_u8(1);
            w.write_str("2026-12-01T19:40:30+09:00");
        },
        check_dotrs_3env_err,
    );
    reg.add_with_verifier(
        "System",
        "System.JstDateTime.Parse",
        "jst_from_str_both_forms",
        CompareMode::DotrsOnly,
        "FromStr ローカル表記受理",
        |w| {
            w.write_u8(2);
            w.write_str("2026-12-01 19:40:30");
        },
        |resp| check_jst_parse_str(resp, "2026-12-01T19:40:30+09:00"),
    );
}

fn check_jst_basic(
    resp: &FourEnvResponses,
    exp_y: i32,
    exp_m: u8,
    exp_d: u8,
    exp_h: u8,
    exp_min: u8,
    exp_s: u8,
    exp_sun: u8,
    exp_iso_w: u8,
    exp_doy: u16,
    exp_iso: &str,
) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let const_off = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let def_ns = r.read_i128().map_err(|e| format!("デコード: {e}"))?;
    let y = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let m = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let d = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let h = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let min = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let s = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let dow_sun = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let dow_iso = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let doy = r.read_u16().map_err(|e| format!("デコード: {e}"))?;
    let rt_ok = r.read_bool().map_err(|e| format!("デコード: {e}"))?;
    let odt_off = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let iso = r.read_str().map_err(|e| format!("デコード: {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
    if const_off != 540 || def_ns != 0 || !rt_ok || odt_off != 540 {
        return Err(String::from("JstDateTime 定数/往復不整合"));
    }
    if (y, m, d, h, min, s, dow_sun, dow_iso, doy)
        != (
            exp_y, exp_m, exp_d, exp_h, exp_min, exp_s, exp_sun, exp_iso_w, exp_doy,
        )
        || iso != exp_iso
    {
        return Err(format!("JstDateTime 期待値不一致: {iso} != {exp_iso}"));
    }
    Ok(())
}

fn check_jst_arith(resp: &FourEnvResponses, exp_ns: i128, exp_iso: &str) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let ns = r.read_i128().map_err(|e| format!("デコード: {e}"))?;
    let iso = r.read_str().map_err(|e| format!("デコード: {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
    if ns != exp_ns || iso != exp_iso {
        return Err(format!(
            "JstDateTime 演算不一致: ({ns}, {iso}) != ({exp_ns}, {exp_iso})"
        ));
    }
    Ok(())
}

fn check_jst_parse_str(resp: &FourEnvResponses, exp_iso: &str) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let _ = r.read_i128().map_err(|e| format!("デコード: {e}"))?;
    let iso = r.read_str().map_err(|e| format!("デコード: {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
    if iso != exp_iso {
        return Err(format!("JstDateTime パース不一致: {iso} != {exp_iso}"));
    }
    Ok(())
}
