use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::helpers::{
    check_changed_csharp_err_dotrs_bool, check_changed_csharp_err_dotrs_i128,
    check_changed_csharp_ok_dotrs_err, check_changed_str_pair, check_dotrs_3env_err,
    check_dotrs_3env_ok, check_dotrs_ok_bool,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    register_utc_date_time(reg);
    register_jst_date_time(reg);
}

fn register_utc_date_time(reg: &mut SuiteRegistry) {
    let unix_cases: &[(u8, i128, &str)] = &[
        (0, 0, "unix_secs_epoch"),
        (0, -1, "unix_secs_neg1"),
        (1, 1_700_000_000_250, "unix_millis_2023"),
        (1, -750, "unix_millis_neg750_pre_epoch"),
    ];
    for &(kind, val, name) in unix_cases {
        reg.add(
            "System",
            "System.UtcDateTime.FromUnix",
            name,
            CompareMode::Exact,
            format!("kind={kind}, val={val}"),
            |w| {
                w.write_u8(kind);
                w.write_i128(val);
            },
        );
    }

    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.FromUnix",
        "dotrs_unix_nanos_42",
        CompareMode::DotrsOnly,
        "nanos=42",
        |w| {
            w.write_u8(2);
            w.write_i128(42);
        },
        |resp| check_utc_nanos_only(resp, 0, 0, 42, 42),
    );
    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.FromUnix",
        "dotrs_unix_nanos_neg1",
        CompareMode::DotrsOnly,
        "nanos=-1 (1969-12-31T23:59:59.999999999Z)",
        |w| {
            w.write_u8(2);
            w.write_i128(-1);
        },
        |resp| check_utc_nanos_only(resp, -1, -1, -1, 999_999_999),
    );

    let ymd_valid: &[(i32, u8, u8, u8, u8, u8, u32, &str)] = &[
        (2024, 2, 29, 12, 0, 0, 0, "ymd_leap_2024_02_29"),
        (2000, 2, 29, 0, 0, 0, 0, "ymd_century_leap_2000"),
        (1900, 3, 1, 0, 0, 0, 0, "ymd_century_1900_03_01"),
        (2100, 3, 1, 0, 0, 0, 0, "ymd_century_2100_03_01"),
        (1, 1, 1, 0, 0, 0, 0, "ymd_min_0001_01_01"),
        (9999, 12, 31, 23, 59, 59, 0, "ymd_max_9999_12_31"),
        (2024, 12, 31, 23, 59, 59, 250_000_000, "ymd_leap_doy_366"),
        (2025, 12, 31, 23, 59, 59, 0, "ymd_normal_doy_365"),
    ];
    for &(y, m, d, h, min, s, ns, name) in ymd_valid {
        reg.add(
            "System",
            "System.UtcDateTime.FromYmdHmsNano",
            name,
            CompareMode::Exact,
            format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}.{ns:09}"),
            |w| {
                w.write_i32(y);
                w.write_u8(m);
                w.write_u8(d);
                w.write_u8(h);
                w.write_u8(min);
                w.write_u8(s);
                w.write_u32(ns);
            },
        );
    }

    let ymd_err: &[(i32, u8, u8, u8, u8, u8, u32, &str)] = &[
        (2023, 2, 29, 0, 0, 0, 0, "err_2023_02_29"),
        (1900, 2, 29, 0, 0, 0, 0, "err_1900_02_29"),
        (2100, 2, 29, 0, 0, 0, 0, "err_2100_02_29"),
        (2026, 4, 31, 0, 0, 0, 0, "err_2026_04_31"),
        (0, 1, 1, 0, 0, 0, 0, "err_year_0"),
        (10000, 1, 1, 0, 0, 0, 0, "err_year_10000"),
        (2026, 13, 1, 0, 0, 0, 0, "err_month_13"),
        (2026, 1, 0, 0, 0, 0, 0, "err_day_0"),
        (2026, 1, 1, 24, 0, 0, 0, "err_hour_24"),
        (2026, 1, 1, 0, 60, 0, 0, "err_minute_60"),
        (2026, 1, 1, 0, 0, 60, 0, "err_second_60"),
        (2026, 1, 1, 0, 0, 0, 1_000_000_000, "err_nano_1e9"),
    ];
    for &(y, m, d, h, min, s, ns, name) in ymd_err {
        reg.add(
            "System",
            "System.UtcDateTime.FromYmdHmsNano",
            name,
            CompareMode::Error,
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
        );
    }

    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.FromYmdHmsNano",
        "dotrs_sub100ns_123456789",
        CompareMode::DotrsOnly,
        "2026-12-01 10:40:30.123456789",
        |w| {
            w.write_i32(2026);
            w.write_u8(12);
            w.write_u8(1);
            w.write_u8(10);
            w.write_u8(40);
            w.write_u8(30);
            w.write_u32(123_456_789);
        },
        |resp| {
            let payload = check_dotrs_3env_ok(resp)?;
            let mut r = PayloadReader::new(payload);
            let _ = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
            let _ = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
            let _ = r.read_i128().map_err(|e| format!("デコード: {e}"))?;
            let sub_ns = r.read_u32().map_err(|e| format!("デコード: {e}"))?;
            if sub_ns != 123_456_789 {
                return Err(format!("subsec_nanos 不一致: {sub_ns}"));
            }
            Ok(())
        },
    );

    let utc_arith: &[(i64, u8, i64, &str)] = &[
        (0, 0, 1, "add_days_1"),
        (0, 0, -1, "add_days_neg1"),
        (0, 1, 9, "add_hours_9"),
        (0, 2, -30, "add_minutes_neg30"),
        (0, 3, 60, "add_secs_60"),
        (0, 4, 500, "add_millis_500"),
        (1_700_000_000_000, 5, 86_400_000, "op_add_span"),
        (1_700_000_000_000, 6, 86_400_000, "op_sub_span"),
        (1_700_000_086_400, 7, 1_700_000_000_000, "op_sub_utc"),
    ];
    for &(base, op, arg, name) in utc_arith {
        reg.add(
            "System",
            "System.UtcDateTime.Arithmetic",
            name,
            CompareMode::Exact,
            format!("base={base}, op={op}, arg={arg}"),
            |w| {
                w.write_i64(base);
                w.write_u8(op);
                w.write_i64(arg);
            },
        );
    }

    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.OverflowEdge",
        "overflow_max_add_days",
        CompareMode::Changed,
        "Max + 1d (C# 例外 vs dotrs 飽和)",
        |w| w.write_u8(0),
        |resp| check_changed_csharp_err_dotrs_i128(resp, i128::MAX),
    );
    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.OverflowEdge",
        "overflow_min_sub_days",
        CompareMode::Changed,
        "Min - 1d (C# 例外 vs dotrs 飽和)",
        |w| w.write_u8(1),
        |resp| check_changed_csharp_err_dotrs_i128(resp, i128::MIN),
    );

    for &(s, name) in &[
        ("2026-12-01T10:40:30Z", "iso_parse_basic"),
        ("2026-12-01t10:40:30z", "iso_parse_lower_tz"),
        ("2026-12-01 10:40:30Z", "iso_parse_space_sep"),
        ("2026-12-01T10:40:30.250Z", "iso_parse_millis"),
        ("1969-12-31T23:59:59.250Z", "iso_parse_neg_epoch"),
        ("2024-02-29T23:59:59Z", "iso_parse_leap"),
    ] {
        reg.add(
            "System",
            "System.UtcDateTime.Iso8601",
            name,
            CompareMode::Exact,
            format!("text=\"{s}\""),
            |w| {
                w.write_u8(0);
                w.write_str(s);
            },
        );
    }

    for &(s, name) in &[
        ("2023-02-29T00:00:00Z", "iso_err_2023_02_29"),
        ("1900-02-29T00:00:00Z", "iso_err_1900_02_29"),
        ("2100-02-29T00:00:00Z", "iso_err_2100_02_29"),
        ("2026-13-01T00:00:00Z", "iso_err_month_13"),
        ("2026-12-01T10:40:30.Z", "iso_err_trailing_dot"),
        ("not-a-date", "iso_err_garbage"),
        ("", "iso_err_empty"),
    ] {
        reg.add(
            "System",
            "System.UtcDateTime.Iso8601",
            name,
            CompareMode::Error,
            format!("text=\"{s}\""),
            |w| {
                w.write_u8(0);
                w.write_str(s);
            },
        );
    }

    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.Iso8601",
        "iso_err_hour_24",
        CompareMode::Changed,
        "\"2026-12-01T24:00:00Z\" (C# 翌日 00:00:00 受理 vs dotrs RFC 3339 00..=23 厳格拒否)",
        |w| {
            w.write_u8(0);
            w.write_str("2026-12-01T24:00:00Z");
        },
        check_changed_csharp_ok_dotrs_err,
    );

    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.Iso8601",
        "iso_err_10_frac",
        CompareMode::Changed,
        "\"2026-12-01T10:40:30.1234567890Z\" (C# 切り捨て受理 vs dotrs 10桁以上拒否)",
        |w| {
            w.write_u8(0);
            w.write_str("2026-12-01T10:40:30.1234567890Z");
        },
        check_changed_csharp_ok_dotrs_err,
    );

    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.Iso8601",
        "dotrs_iso_9_frac_digits",
        CompareMode::DotrsOnly,
        "\"2026-12-01T10:40:30.123456789Z\"",
        |w| {
            w.write_u8(0);
            w.write_str("2026-12-01T10:40:30.123456789Z");
        },
        |resp| {
            let payload = check_dotrs_3env_ok(resp)?;
            let mut r = PayloadReader::new(payload);
            let _ = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
            let sub = r.read_u32().map_err(|e| format!("デコード: {e}"))?;
            if sub != 123_456_789 {
                return Err(format!("subsec_nanos 不一致: {sub}"));
            }
            Ok(())
        },
    );
    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.Iso8601",
        "dotrs_iso_no_trim",
        CompareMode::DotrsOnly,
        "\" 2026-12-01T10:40:30Z \" (トリムなし拒否)",
        |w| {
            w.write_u8(0);
            w.write_str(" 2026-12-01T10:40:30Z ");
        },
        check_dotrs_3env_err,
    );
    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.Iso8601",
        "dotrs_iso_reject_offset",
        CompareMode::DotrsOnly,
        "\"2026-12-01T10:40:30+09:00\" (Z以外拒否)",
        |w| {
            w.write_u8(0);
            w.write_str("2026-12-01T10:40:30+09:00");
        },
        check_dotrs_3env_err,
    );
    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.Iso8601",
        "dotrs_iso_reject_no_z",
        CompareMode::DotrsOnly,
        "\"2026-12-01T10:40:30\" (Z欠落拒否)",
        |w| {
            w.write_u8(0);
            w.write_str("2026-12-01T10:40:30");
        },
        check_dotrs_3env_err,
    );

    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.Iso8601",
        "iso_format_whole_sec_changed",
        CompareMode::Changed,
        "to_iso8601 整数秒書式",
        |w| {
            w.write_u8(1);
            w.write_str("2026-12-01T10:40:30Z");
        },
        |resp| check_changed_str_pair(resp, "2026-12-01T10:40:30.0000000Z", "2026-12-01T10:40:30Z"),
    );
    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.Iso8601",
        "iso_format_millis_changed",
        CompareMode::Changed,
        "to_iso8601 ミリ秒書式",
        |w| {
            w.write_u8(1);
            w.write_str("2026-12-01T10:40:30.250Z");
        },
        |resp| check_changed_str_pair(resp, "2026-12-01T10:40:30.2500000Z", "2026-12-01T10:40:30.250Z"),
    );

    for &(secs, name) in &[
        (0i64, "http_fmt_epoch"),
        (1_700_000_000, "http_fmt_2023"),
        (-86_400, "http_fmt_1969"),
    ] {
        reg.add(
            "System",
            "System.UtcDateTime.HttpDate",
            name,
            CompareMode::Exact,
            format!("secs={secs}"),
            |w| {
                w.write_u8(0);
                w.write_i64(secs);
                w.write_str("");
            },
        );
    }

    for &(txt, name) in &[
        ("Tue, 01 Dec 2026 10:40:30 GMT", "http_parse_2026"),
        ("  Thu, 01 Jan 1970 00:00:00 GMT  ", "http_parse_epoch_trimmed"),
        ("Thu, 29 Feb 2024 12:34:56 GMT", "http_parse_leap"),
    ] {
        reg.add(
            "System",
            "System.UtcDateTime.HttpDate",
            name,
            CompareMode::Exact,
            format!("text=\"{txt}\""),
            |w| {
                w.write_u8(1);
                w.write_i64(0);
                w.write_str(txt);
            },
        );
    }

    for &(txt, name) in &[
        ("Mon, 01 Dec 2026 10:40:30 GMT", "http_err_weekday_mismatch"),
        ("Wed, 29 Feb 2023 00:00:00 GMT", "http_err_non_leap_feb29"),
        ("Tue, 01 Dec 2026 10:40:30 UTC", "http_err_non_gmt"),
        ("2026-12-01T10:40:30Z", "http_err_iso_format"),
        ("", "http_err_empty"),
    ] {
        reg.add(
            "System",
            "System.UtcDateTime.HttpDate",
            name,
            CompareMode::Error,
            format!("text=\"{txt}\""),
            |w| {
                w.write_u8(1);
                w.write_i64(0);
                w.write_str(txt);
            },
        );
    }

    for &yr in &[1900i32, 2000, 2024, 2100, 2023, 2400, 1, 4, 9999] {
        reg.add(
            "System",
            "System.UtcDateTime.IsLeapYear",
            format!("leap_{yr}"),
            CompareMode::Exact,
            format!("year={yr}"),
            |w| w.write_i32(yr),
        );
    }
    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.IsLeapYear",
        "leap_year_0_changed",
        CompareMode::Changed,
        "year=0 (C# 例外 vs dotrs bool)",
        |w| w.write_i32(0),
        |resp| check_changed_csharp_err_dotrs_bool(resp, true),
    );
    reg.add_with_verifier(
        "System",
        "System.UtcDateTime.IsLeapYear",
        "leap_year_10000_changed",
        CompareMode::Changed,
        "year=10000 (C# 例外 vs dotrs bool)",
        |w| w.write_i32(10000),
        |resp| check_changed_csharp_err_dotrs_bool(resp, true),
    );

    for &(off, name) in &[
        (540i32, "to_offset_jst"),
        (-300, "to_offset_ny"),
        (-840, "to_offset_min"),
        (840, "to_offset_max"),
    ] {
        reg.add(
            "System",
            "System.UtcDateTime.ToOffsetAndNow",
            name,
            CompareMode::Exact,
            format!("offset_minutes={off}"),
            |w| {
                w.write_u8(0);
                w.write_i64(0);
                w.write_i32(off);
            },
        );
    }
    for &(off, name) in &[(-841i32, "to_offset_err_neg841"), (841, "to_offset_err_841")] {
        reg.add(
            "System",
            "System.UtcDateTime.ToOffsetAndNow",
            name,
            CompareMode::Error,
            format!("offset_minutes={off}"),
            |w| {
                w.write_u8(0);
                w.write_i64(0);
                w.write_i32(off);
            },
        );
    }
    reg.add(
        "System",
        "System.UtcDateTime.ToOffsetAndNow",
        "utc_now_sanity",
        CompareMode::Exact,
        "UtcDateTime::now() 年範囲確認",
        |w| {
            w.write_u8(1);
            w.write_i64(0);
            w.write_i32(0);
        },
    );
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
        |resp| check_jst_basic(resp, 1970, 1, 1, 9, 0, 0, 4, 4, 1, "1970-01-01T09:00:00+09:00"),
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
        |resp| check_jst_basic(resp, 1970, 1, 1, 5, 0, 0, 4, 4, 1, "1970-01-01T05:00:00+09:00"),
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
            if sub_ns != 123_456_789 || sub_ms != 123 || d_iso != "2024-02-29" || t_iso != "23:59:59.123456789" || j_iso != "2024-02-29T23:59:59.123456789+09:00" {
                return Err(format!("JST 変換値不一致: {j_iso}"));
            }
            Ok(())
        },
    );
    for &(y, m, d, h, min, s, ns, name) in &[
        (2023i32, 2u8, 29u8, 0u8, 0u8, 0u8, 0u32, "jst_err_2023_02_29"),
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

fn check_utc_nanos_only(
    resp: &FourEnvResponses,
    exp_secs: i64,
    exp_millis: i64,
    exp_nanos: i128,
    exp_sub_ns: u32,
) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let secs = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
    let ms = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
    let ns = r.read_i128().map_err(|e| format!("デコード: {e}"))?;
    let sub_ns = r.read_u32().map_err(|e| format!("デコード: {e}"))?;
    if (secs, ms, ns, sub_ns) != (exp_secs, exp_millis, exp_nanos, exp_sub_ns) {
        return Err(format!("UtcDateTime ナノ秒精度不一致: ({secs}, {ms}, {ns}, {sub_ns})"));
    }
    Ok(())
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
        != (exp_y, exp_m, exp_d, exp_h, exp_min, exp_s, exp_sun, exp_iso_w, exp_doy)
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
        return Err(format!("JstDateTime 演算不一致: ({ns}, {iso}) != ({exp_ns}, {exp_iso})"));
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
