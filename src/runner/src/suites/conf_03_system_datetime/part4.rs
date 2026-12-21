use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::helpers::{
    check_changed_csharp_err_dotrs_u8, check_changed_csharp_ok_dotrs_err, check_changed_str_pair,
    check_dotrs_3env_ok, expect_ok, orig_resp,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    register_date_only(reg);
    register_time_only(reg);
}

fn register_date_only(reg: &mut SuiteRegistry) {
    for &(y, m, d, name) in &[
        (1i32, 1u8, 1u8, "ymd_min_0001_01_01"),
        (9999, 12, 31, "ymd_max_9999_12_31"),
        (1970, 1, 1, "ymd_unix_epoch"),
        (2024, 2, 29, "ymd_leap_2024_02_29"),
        (2000, 2, 29, "ymd_century_leap_2000"),
        (2024, 12, 31, "ymd_leap_doy_366"),
        (2025, 12, 31, "ymd_normal_doy_365"),
    ] {
        reg.add(
            "System",
            "System.DateOnly.FromYmdAndInspect",
            name,
            CompareMode::Exact,
            format!("{y:04}-{m:02}-{d:02}"),
            |w| {
                w.write_i32(y);
                w.write_u8(m);
                w.write_u8(d);
            },
        );
    }
    for &(y, m, d, name) in &[
        (2023i32, 2u8, 29u8, "ymd_err_2023_02_29"),
        (1900, 2, 29, "ymd_err_1900_02_29"),
        (2100, 2, 29, "ymd_err_2100_02_29"),
        (2026, 4, 31, "ymd_err_2026_04_31"),
        (0, 1, 1, "ymd_err_year_0"),
        (10000, 1, 1, "ymd_err_year_10000"),
        (2026, 13, 1, "ymd_err_month_13"),
        (2026, 0, 1, "ymd_err_month_0"),
        (2026, 1, 0, "ymd_err_day_0"),
    ] {
        reg.add(
            "System",
            "System.DateOnly.FromYmdAndInspect",
            name,
            CompareMode::Error,
            format!("{y:04}-{m:02}-{d:02}"),
            |w| {
                w.write_i32(y);
                w.write_u8(m);
                w.write_u8(d);
            },
        );
    }

    for &(y, m, name) in &[
        (1900i32, 2u8, "dim_1900_02"),
        (2000, 2, "dim_2000_02"),
        (2024, 2, "dim_2024_02"),
        (2100, 2, "dim_2100_02"),
        (2026, 4, "dim_2026_04"),
        (2026, 12, "dim_2026_12"),
    ] {
        reg.add(
            "System",
            "System.DateOnly.DaysInMonth",
            name,
            CompareMode::Exact,
            format!("year={y}, month={m}"),
            |w| {
                w.write_i32(y);
                w.write_u8(m);
            },
        );
    }
    reg.add_with_verifier(
        "System",
        "System.DateOnly.DaysInMonth",
        "dim_month_0_changed",
        CompareMode::Changed,
        "month=0 (C# 例外 vs dotrs 0)",
        |w| {
            w.write_i32(2026);
            w.write_u8(0);
        },
        |resp| check_changed_csharp_err_dotrs_u8(resp, 0),
    );
    reg.add_with_verifier(
        "System",
        "System.DateOnly.DaysInMonth",
        "dim_month_13_changed",
        CompareMode::Changed,
        "month=13 (C# 例外 vs dotrs 0)",
        |w| {
            w.write_i32(2026);
            w.write_u8(13);
        },
        |resp| check_changed_csharp_err_dotrs_u8(resp, 0),
    );

    for &(y, m, d, op, arg, name) in &[
        (2026i32, 12u8, 30u8, 0u8, 3i64, "add_days_year_cross"),
        (2024, 2, 28, 0, 1, "add_days_to_leap_day"),
        (2024, 1, 31, 1, 1, "add_months_clamp_2024_02_29"),
        (2023, 1, 31, 1, 1, "add_months_clamp_2023_02_28"),
        (2024, 3, 31, 1, -1, "sub_months_clamp_2024_02_29"),
        (2023, 3, 31, 1, -1, "sub_months_clamp_2023_02_28"),
        (2026, 1, 31, 1, 3, "add_months_clamp_30day"),
        (2024, 2, 29, 2, 1, "add_years_leap_to_normal"),
        (2024, 2, 29, 2, 4, "add_years_leap_to_leap"),
        (2024, 2, 29, 2, -124, "add_years_leap_to_1900"),
    ] {
        reg.add(
            "System",
            "System.DateOnly.Add",
            name,
            CompareMode::Exact,
            format!("{y:04}-{m:02}-{d:02} op={op} arg={arg}"),
            |w| {
                w.write_i32(y);
                w.write_u8(m);
                w.write_u8(d);
                w.write_u8(op);
                w.write_i64(arg);
            },
        );
    }
    for &(y, m, d, op, arg, name) in &[
        (9999i32, 12u8, 31u8, 0u8, 1i64, "add_days_err_over_max"),
        (1, 1, 1, 0, -1, "add_days_err_under_min"),
        (9999, 12, 1, 1, 1, "add_months_err_over_max"),
        (1, 1, 1, 1, -1, "add_months_err_under_min"),
        (9999, 1, 1, 2, 1, "add_years_err_over_max"),
        (1, 1, 1, 2, -1, "add_years_err_under_min"),
    ] {
        reg.add(
            "System",
            "System.DateOnly.Add",
            name,
            CompareMode::Error,
            format!("{y:04}-{m:02}-{d:02} op={op} arg={arg}"),
            |w| {
                w.write_i32(y);
                w.write_u8(m);
                w.write_u8(d);
                w.write_u8(op);
                w.write_i64(arg);
            },
        );
    }

    for &(y1, m1, d1, y2, m2, d2, name) in &[
        (2026i32, 12u8, 10u8, 2026i32, 12u8, 1u8, "days_since_pos9"),
        (2026, 12, 1, 2026, 12, 10, "days_since_neg9"),
        (9999, 12, 31, 1, 1, 1, "days_since_max_min"),
        (1970, 1, 1, 1970, 1, 1, "days_since_same_zero"),
    ] {
        reg.add(
            "System",
            "System.DateOnly.DaysSince",
            name,
            CompareMode::Exact,
            format!("{y1:04}-{m1:02}-{d1:02} - {y2:04}-{m2:02}-{d2:02}"),
            |w| {
                w.write_i32(y1);
                w.write_u8(m1);
                w.write_u8(d1);
                w.write_i32(y2);
                w.write_u8(m2);
                w.write_u8(d2);
            },
        );
    }

    reg.add_with_verifier(
        "System",
        "System.DateOnly.EpochAndDefault",
        "epoch_and_default_1970_01_01",
        CompareMode::Changed,
        "1970-01-01 (DayNumber vs days_since_unix_epoch, default)",
        |w| {
            w.write_i32(1970);
            w.write_u8(1);
            w.write_u8(1);
        },
        |resp| check_date_epoch_and_default(resp, 719_162, 0),
    );
    reg.add_with_verifier(
        "System",
        "System.DateOnly.EpochAndDefault",
        "epoch_and_default_0001_01_01",
        CompareMode::Changed,
        "0001-01-01 (MIN 境界)",
        |w| {
            w.write_i32(1);
            w.write_u8(1);
            w.write_u8(1);
        },
        |resp| check_date_epoch_and_default(resp, 0, -719_162),
    );
    reg.add_with_verifier(
        "System",
        "System.DateOnly.EpochAndDefault",
        "epoch_and_default_9999_12_31",
        CompareMode::Changed,
        "9999-12-31 (MAX 境界)",
        |w| {
            w.write_i32(9999);
            w.write_u8(12);
            w.write_u8(31);
        },
        |resp| check_date_epoch_and_default(resp, 3_652_058, 2_932_896),
    );

    for &(txt, name) in &[
        ("2026-12-01", "parse_basic"),
        (" 0001-01-01 ", "parse_min_trimmed"),
        ("9999-12-31", "parse_max"),
        ("2024-02-29", "parse_leap"),
    ] {
        reg.add(
            "System",
            "System.DateOnly.TryParse",
            name,
            CompareMode::Exact,
            format!("text=\"{txt}\""),
            |w| w.write_str(txt),
        );
    }
    for &(txt, name) in &[
        ("2026/12/01", "parse_err_slash"),
        ("2026-1-1", "parse_err_short"),
        ("2023-02-29", "parse_err_non_leap"),
        ("0000-01-01", "parse_err_year0"),
        ("2026-13-01", "parse_err_month13"),
        ("", "parse_err_empty"),
    ] {
        reg.add(
            "System",
            "System.DateOnly.TryParse",
            name,
            CompareMode::Error,
            format!("text=\"{txt}\""),
            |w| w.write_str(txt),
        );
    }

    reg.add(
        "System",
        "System.DateOnly.AndTime",
        "and_time_utc_exact",
        CompareMode::Exact,
        "2026-12-01 + 09:30:00.250 UTC",
        |w| {
            w.write_u8(0);
            w.write_i32(2026);
            w.write_u8(12);
            w.write_u8(1);
            w.write_u8(9);
            w.write_u8(30);
            w.write_u8(0);
            w.write_u32(250_000_000);
        },
    );
    reg.add(
        "System",
        "System.DateOnly.AndTime",
        "today_utc_sanity",
        CompareMode::Exact,
        "DateOnly::today_utc() 妥当性確認",
        |w| {
            w.write_u8(2);
            w.write_i32(1970);
            w.write_u8(1);
            w.write_u8(1);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u32(0);
        },
    );
    reg.add_with_verifier(
        "System",
        "System.DateOnly.AndTime",
        "and_time_utc_iso_changed",
        CompareMode::Changed,
        "and_time_utc ISO 8601 書式",
        |w| {
            w.write_u8(1);
            w.write_i32(2026);
            w.write_u8(12);
            w.write_u8(1);
            w.write_u8(9);
            w.write_u8(30);
            w.write_u8(0);
            w.write_u32(0);
        },
        verify_date_and_time_changed,
    );
    reg.add_with_verifier(
        "System",
        "System.DateOnly.AndTime",
        "dotrs_and_time_jst_and_today",
        CompareMode::DotrsOnly,
        "2026-12-01 + 09:00:00 JST / today_jst",
        |w| {
            w.write_u8(3);
            w.write_i32(2026);
            w.write_u8(12);
            w.write_u8(1);
            w.write_u8(9);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u32(0);
        },
        |resp| {
            let payload = check_dotrs_3env_ok(resp)?;
            let mut r = PayloadReader::new(payload);
            let _ = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
            let iso = r.read_str().map_err(|e| format!("デコード: {e}"))?;
            let today_ok = r.read_bool().map_err(|e| format!("デコード: {e}"))?;
            r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
            if iso != "2026-12-01T09:00:00+09:00" || !today_ok {
                return Err(format!("and_time_jst 不一致: {iso}, today_ok={today_ok}"));
            }
            Ok(())
        },
    );
}

fn register_time_only(reg: &mut SuiteRegistry) {
    for &(mode, h, m, s, sub, nsm, name) in &[
        (0u8, 0u8, 0u8, 0u8, 0u32, 0u64, "from_hms_midnight"),
        (0, 23, 59, 59, 0, 0, "from_hms_235959"),
        (1, 9, 5, 30, 250, 0, "from_hms_milli_250"),
        (2, 12, 0, 0, 456_789_000, 0, "from_hms_nano_100ns_aligned"),
        (3, 0, 0, 0, 0, 3_600_000_000_000, "from_nanos_1h"),
    ] {
        reg.add(
            "System",
            "System.TimeOnly.FromHmsAndInspect",
            name,
            CompareMode::Exact,
            format!("mode={mode} {h:02}:{m:02}:{s:02} sub={sub} nsm={nsm}"),
            |w| {
                w.write_u8(mode);
                w.write_u8(h);
                w.write_u8(m);
                w.write_u8(s);
                w.write_u32(sub);
                w.write_u64(nsm);
            },
        );
    }
    for &(mode, h, m, s, sub, nsm, name) in &[
        (0u8, 24u8, 0u8, 0u8, 0u32, 0u64, "err_hour_24"),
        (0, 0, 60, 0, 0, 0, "err_minute_60"),
        (0, 0, 0, 60, 0, 0, "err_second_60"),
        (1, 0, 0, 0, 1000, 0, "err_milli_1000"),
        (2, 0, 0, 0, 1_000_000_000, 0, "err_nano_1e9"),
        (3, 0, 0, 0, 0, 86_400_000_000_000, "err_nsm_24h"),
    ] {
        reg.add(
            "System",
            "System.TimeOnly.FromHmsAndInspect",
            name,
            CompareMode::Error,
            format!("mode={mode} {h:02}:{m:02}:{s:02} sub={sub} nsm={nsm}"),
            |w| {
                w.write_u8(mode);
                w.write_u8(h);
                w.write_u8(m);
                w.write_u8(s);
                w.write_u32(sub);
                w.write_u64(nsm);
            },
        );
    }

    reg.add_with_verifier(
        "System",
        "System.TimeOnly.FromHmsAndInspect",
        "dotrs_sub100ns_max",
        CompareMode::DotrsOnly,
        "23:59:59.999999999 (1ns 精度最大時刻)",
        |w| {
            w.write_u8(2);
            w.write_u8(23);
            w.write_u8(59);
            w.write_u8(59);
            w.write_u32(999_999_999);
            w.write_u64(0);
        },
        |resp| check_time_only_inspect(resp, 86_399_999_999_999, 23, 59, 59, 999, 999_999_999),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeOnly.FromHmsAndInspect",
        "dotrs_from_nanos_max",
        CompareMode::DotrsOnly,
        "from_nanos_since_midnight(86_399_999_999_999)",
        |w| {
            w.write_u8(3);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u32(0);
            w.write_u64(86_399_999_999_999);
        },
        |resp| check_time_only_inspect(resp, 86_399_999_999_999, 23, 59, 59, 999, 999_999_999),
    );

    for &(op, h1, m1, s1, ms1, arg_ms, h2, m2, s2, ms2, name) in &[
        (
            0u8,
            23u8,
            30u8,
            0u8,
            0u16,
            3_600_000i64,
            0u8,
            0u8,
            0u8,
            0u16,
            "add_wrapping_fwd_1d",
        ),
        (
            0,
            0,
            30,
            0,
            0,
            -3_600_000,
            0,
            0,
            0,
            0,
            "add_wrapping_bwd_1d",
        ),
        (
            0,
            12,
            0,
            0,
            0,
            172_800_000,
            0,
            0,
            0,
            0,
            "add_wrapping_fwd_2d",
        ),
        (
            0,
            12,
            0,
            0,
            0,
            -176_400_000,
            0,
            0,
            0,
            0,
            "add_wrapping_bwd_2d",
        ),
        (0, 0, 0, 0, 0, -1, 0, 0, 0, 0, "add_wrapping_bwd_1ms"),
        (
            1,
            22,
            15,
            0,
            0,
            10_800_000,
            0,
            0,
            0,
            0,
            "add_only_midnight_wrap",
        ),
        (2, 10, 0, 0, 0, 0, 8, 30, 0, 0, "elapsed_same_day"),
        (2, 0, 30, 0, 0, 0, 23, 30, 0, 0, "elapsed_midnight_cross"),
        (2, 8, 0, 0, 0, 0, 8, 0, 0, 0, "elapsed_same_zero"),
        (2, 0, 0, 0, 0, 0, 23, 59, 59, 500, "elapsed_500ms_cross"),
    ] {
        reg.add(
            "System",
            "System.TimeOnly.AddWrappingAndElapsed",
            name,
            CompareMode::Exact,
            format!("op={op}, t1={h1:02}:{m1:02}:{s1:02}.{ms1:03}, arg={arg_ms}"),
            |w| {
                w.write_u8(op);
                w.write_u8(h1);
                w.write_u8(m1);
                w.write_u8(s1);
                w.write_u16(ms1);
                w.write_i64(arg_ms);
                w.write_u8(h2);
                w.write_u8(m2);
                w.write_u8(s2);
                w.write_u16(ms2);
            },
        );
    }

    for &(txt, name) in &[
        ("09:05", "parse_hm"),
        ("09:05:06", "parse_hms"),
        ("18:30:00.5", "parse_frac_1"),
        (" 08:05:02.007 ", "parse_trimmed_ms"),
        ("23:59:59.9999999", "parse_7_digits"),
    ] {
        reg.add(
            "System",
            "System.TimeOnly.Iso8601AndParse",
            name,
            CompareMode::Exact,
            format!("text=\"{txt}\""),
            |w| {
                w.write_u8(0);
                w.write_str(txt);
            },
        );
    }
    for &(txt, name) in &[
        ("12:60:00", "parse_err_60m"),
        ("12:00:60", "parse_err_60s"),
        ("", "parse_err_empty"),
    ] {
        reg.add(
            "System",
            "System.TimeOnly.Iso8601AndParse",
            name,
            CompareMode::Error,
            format!("text=\"{txt}\""),
            |w| {
                w.write_u8(0);
                w.write_str(txt);
            },
        );
    }

    for &(txt, name, summary) in &[
        (
            "24:00:00",
            "parse_err_24h",
            "\"24:00:00\" (C# 受理 vs dotrs 24:00:00 拒否)",
        ),
        (
            "12:00:00.",
            "parse_err_trailing_dot",
            "\"12:00:00.\" (C# 受理 vs dotrs 末尾ドット拒否)",
        ),
        (
            "12:00:00.1234567890",
            "parse_err_10digits",
            "\"12:00:00.1234567890\" (C# 受理 vs dotrs 10桁以上拒否)",
        ),
    ] {
        reg.add_with_verifier(
            "System",
            "System.TimeOnly.Iso8601AndParse",
            name,
            CompareMode::Changed,
            summary,
            |w| {
                w.write_u8(0);
                w.write_str(txt);
            },
            check_changed_csharp_ok_dotrs_err,
        );
    }

    reg.add_with_verifier(
        "System",
        "System.TimeOnly.Iso8601AndParse",
        "parse_1digit_hour_changed",
        CompareMode::Changed,
        "\"9:05\" (C# 受理 vs dotrs 2桁厳密拒否)",
        |w| {
            w.write_u8(0);
            w.write_str("9:05");
        },
        check_changed_csharp_ok_dotrs_err,
    );
    reg.add_with_verifier(
        "System",
        "System.TimeOnly.Iso8601AndParse",
        "parse_ampm_changed",
        CompareMode::Changed,
        "\"09:05 AM\" (C# 受理 vs dotrs ISO専用拒否)",
        |w| {
            w.write_u8(0);
            w.write_str("09:05 AM");
        },
        check_changed_csharp_ok_dotrs_err,
    );
    reg.add_with_verifier(
        "System",
        "System.TimeOnly.Iso8601AndParse",
        "dotrs_parse_9digits",
        CompareMode::DotrsOnly,
        "\"09:05:06.123456789\"",
        |w| {
            w.write_u8(0);
            w.write_str("09:05:06.123456789");
        },
        |resp| check_time_only_inspect(resp, 32_706_123_456_789, 9, 5, 6, 123, 123_456_789),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeOnly.Iso8601AndParse",
        "format_midnight_changed",
        CompareMode::Changed,
        "to_iso8601 整数秒書式",
        |w| {
            w.write_u8(1);
            w.write_str("00:00:00");
        },
        |resp| check_changed_str_pair(resp, "00:00:00.0000000", "00:00:00"),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeOnly.Iso8601AndParse",
        "format_millis_changed",
        CompareMode::Changed,
        "to_iso8601 ミリ秒書式",
        |w| {
            w.write_u8(1);
            w.write_str("08:05:02.007");
        },
        |resp| check_changed_str_pair(resp, "08:05:02.0070000", "08:05:02.007"),
    );

    reg.add_with_verifier(
        "System",
        "System.TimeOnly.DotrsExtras",
        "dotrs_time_constants_and_saturation",
        CompareMode::DotrsOnly,
        "MIDNIGHT, MAX, Default, add_wrapping 飽和",
        |_| {},
        verify_time_dotrs_extras,
    );
}

fn check_date_epoch_and_default(
    resp: &FourEnvResponses,
    exp_csharp_daynum: i32,
    exp_dotrs_epoch_days: i32,
) -> Result<(), String> {
    let orig = expect_ok("csharp", orig_resp(resp)?)?;
    let mut r_c = PayloadReader::new(&orig.payload);
    let c_num = r_c
        .read_i32()
        .map_err(|e| format!("[csharp] デコード: {e}"))?;
    let c_def = r_c
        .read_str()
        .map_err(|e| format!("[csharp] デコード: {e}"))?;
    r_c.ensure_exhausted()
        .map_err(|e| format!("[csharp] 余剰: {e}"))?;
    if c_num != exp_csharp_daynum || c_def != "0001-01-01" {
        return Err(format!(
            "[csharp] DateOnly 期待不一致: num={c_num}, def={c_def}"
        ));
    }

    let payload = check_dotrs_3env_ok(resp)?;
    let mut r_d = PayloadReader::new(payload);
    let d_num = r_d
        .read_i32()
        .map_err(|e| format!("[dotrs] デコード: {e}"))?;
    let d_def = r_d
        .read_str()
        .map_err(|e| format!("[dotrs] デコード: {e}"))?;
    r_d.ensure_exhausted()
        .map_err(|e| format!("[dotrs] 余剰: {e}"))?;
    if d_num != exp_dotrs_epoch_days || d_def != "1970-01-01" {
        return Err(format!(
            "[dotrs] DateOnly 期待不一致: num={d_num}, def={d_def}"
        ));
    }
    Ok(())
}

fn verify_date_and_time_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", orig_resp(resp)?)?;
    let mut r_c = PayloadReader::new(&orig.payload);
    let c_ns = r_c
        .read_u32()
        .map_err(|e| format!("[csharp] デコード: {e}"))?;
    let c_iso = r_c
        .read_str()
        .map_err(|e| format!("[csharp] デコード: {e}"))?;
    if c_ns != 0 || c_iso != "2026-12-01T09:30:00.0000000Z" {
        return Err(format!("[csharp] and_time_utc 不一致: {c_iso}"));
    }

    let payload = check_dotrs_3env_ok(resp)?;
    let mut r_d = PayloadReader::new(payload);
    let d_ns = r_d
        .read_u32()
        .map_err(|e| format!("[dotrs] デコード: {e}"))?;
    let d_iso = r_d
        .read_str()
        .map_err(|e| format!("[dotrs] デコード: {e}"))?;
    if d_ns != 0 || d_iso != "2026-12-01T09:30:00Z" {
        return Err(format!("[dotrs] and_time_utc 不一致: {d_iso}"));
    }
    Ok(())
}

fn check_time_only_inspect(
    resp: &FourEnvResponses,
    exp_nsm: u64,
    exp_h: u8,
    exp_m: u8,
    exp_s: u8,
    exp_ms: u16,
    exp_ns: u32,
) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let nsm = r.read_u64().map_err(|e| format!("デコード: {e}"))?;
    let h = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let m = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let s = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let ms = r.read_u16().map_err(|e| format!("デコード: {e}"))?;
    let ns = r.read_u32().map_err(|e| format!("デコード: {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
    if (nsm, h, m, s, ms, ns) != (exp_nsm, exp_h, exp_m, exp_s, exp_ms, exp_ns) {
        return Err(format!(
            "TimeOnly 分解不一致: ({nsm}, {h}, {m}, {s}, {ms}, {ns})"
        ));
    }
    Ok(())
}

fn verify_time_dotrs_extras(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let def_eq = r.read_bool().map_err(|e| format!("デコード: {e}"))?;
    let mid_ns = r.read_u64().map_err(|e| format!("デコード: {e}"))?;
    let max_ns = r.read_u64().map_err(|e| format!("デコード: {e}"))?;
    let max_iso = r.read_str().map_err(|e| format!("デコード: {e}"))?;
    let sat_ok = r.read_bool().map_err(|e| format!("デコード: {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
    if !def_eq
        || mid_ns != 0
        || max_ns != 86_399_999_999_999
        || max_iso != "23:59:59.999999999"
        || !sat_ok
    {
        return Err(format!(
            "TimeOnly 定数/飽和不一致: max_iso={max_iso}, sat_ok={sat_ok}"
        ));
    }
    Ok(())
}
