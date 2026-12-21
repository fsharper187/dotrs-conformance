use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::helpers::{
    check_changed_csharp_ok_dotrs_err, check_changed_str_pair, check_dotrs_3env_ok, expect_ok,
    orig_resp,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    register_offset_date_time(reg);
    register_day_of_week(reg);
}

fn register_offset_date_time(reg: &mut SuiteRegistry) {
    for &(off, name) in &[
        (0i32, "from_utc_0"),
        (540, "from_utc_jst_540"),
        (-300, "from_utc_ny_neg300"),
        (330, "from_utc_ist_330"),
        (-840, "from_utc_min_neg840"),
        (840, "from_utc_max_840"),
    ] {
        reg.add(
            "System",
            "System.OffsetDateTime.FromUtcAndComponents",
            name,
            CompareMode::Exact,
            format!("unix_millis=1_700_000_000_250, offset={off}"),
            |w| {
                w.write_i64(1_700_000_000_250);
                w.write_i32(off);
            },
        );
    }
    for &(off, name) in &[
        (-841i32, "from_utc_err_neg841"),
        (841, "from_utc_err_841"),
        (1000, "from_utc_err_1000"),
    ] {
        reg.add(
            "System",
            "System.OffsetDateTime.FromUtcAndComponents",
            name,
            CompareMode::Error,
            format!("offset={off} 範囲外"),
            |w| {
                w.write_i64(0);
                w.write_i32(off);
            },
        );
    }

    reg.add(
        "System",
        "System.OffsetDateTime.FromYmdHmsOffset",
        "ymd_hms_offset_jst_ms",
        CompareMode::Exact,
        "2026-12-01 09:00:00.250 +09:00",
        |w| {
            w.write_i32(2026);
            w.write_u8(12);
            w.write_u8(1);
            w.write_u8(9);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u32(250_000_000);
            w.write_i32(540);
        },
    );
    reg.add(
        "System",
        "System.OffsetDateTime.FromYmdHmsOffset",
        "ymd_hms_offset_leap_min",
        CompareMode::Exact,
        "2024-02-29 00:00:00 -14:00",
        |w| {
            w.write_i32(2024);
            w.write_u8(2);
            w.write_u8(29);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u32(0);
            w.write_i32(-840);
        },
    );
    for &(y, m, d, ns, off, name) in &[
        (2023i32, 2u8, 29u8, 0u32, 0i32, "ymd_err_2023_02_29"),
        (2026, 12, 1, 0, 841, "ymd_err_offset_841"),
        (2026, 12, 1, 0, -841, "ymd_err_offset_neg841"),
        (2026, 12, 1, 1_000_000_000, 0, "ymd_err_nano_1e9"),
    ] {
        reg.add(
            "System",
            "System.OffsetDateTime.FromYmdHmsOffset",
            name,
            CompareMode::Error,
            format!("{y:04}-{m:02}-{d:02} ns={ns} off={off}"),
            |w| {
                w.write_i32(y);
                w.write_u8(m);
                w.write_u8(d);
                w.write_u8(9);
                w.write_u8(0);
                w.write_u8(0);
                w.write_u32(ns);
                w.write_i32(off);
            },
        );
    }
    reg.add_with_verifier(
        "System",
        "System.OffsetDateTime.FromYmdHmsOffset",
        "dotrs_ymd_hms_nano_123456789",
        CompareMode::DotrsOnly,
        "2026-12-01 09:00:00.123456789 +09:00",
        |w| {
            w.write_i32(2026);
            w.write_u8(12);
            w.write_u8(1);
            w.write_u8(9);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u32(123_456_789);
            w.write_i32(540);
        },
        |resp| {
            let payload = check_dotrs_3env_ok(resp)?;
            let mut r = PayloadReader::new(payload);
            let _ = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
            let _ = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
            let _ = r.read_i128().map_err(|e| format!("デコード: {e}"))?;
            let sub = r.read_u32().map_err(|e| format!("デコード: {e}"))?;
            let off = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
            if sub != 123_456_789 || off != 540 {
                return Err(format!("OffsetDateTime ナノ秒不一致: sub={sub}, off={off}"));
            }
            Ok(())
        },
    );

    reg.add(
        "System",
        "System.OffsetDateTime.CompareAndWithOffset",
        "utc_eq_different_offset_exact_eq_false",
        CompareMode::Exact,
        "00:00Z vs 09:00+09:00 (Eq=true, exact_eq=false, with_offset(-300))",
        |w| {
            w.write_str("2026-12-01T00:00:00Z");
            w.write_str("2026-12-01T09:00:00+09:00");
            w.write_i32(-300);
        },
    );
    reg.add(
        "System",
        "System.OffsetDateTime.CompareAndWithOffset",
        "same_instant_and_offset_exact_eq_true",
        CompareMode::Exact,
        "00:00Z vs 00:00+00:00 (exact_eq=true)",
        |w| {
            w.write_str("2026-12-01T00:00:00Z");
            w.write_str("2026-12-01T00:00:00+00:00");
            w.write_i32(540);
        },
    );
    reg.add(
        "System",
        "System.OffsetDateTime.CompareAndWithOffset",
        "ord_lt_diff_neg1000ms",
        CompareMode::Exact,
        "00:00:00Z < 00:00:01Z",
        |w| {
            w.write_str("2026-12-01T00:00:00Z");
            w.write_str("2026-12-01T00:00:01Z");
            w.write_i32(0);
        },
    );
    reg.add(
        "System",
        "System.OffsetDateTime.CompareAndWithOffset",
        "with_offset_err_841",
        CompareMode::Error,
        "with_offset(841) 範囲外拒否",
        |w| {
            w.write_str("2026-12-01T00:00:00Z");
            w.write_str("2026-12-01T00:00:00Z");
            w.write_i32(841);
        },
    );

    for &(txt, name) in &[
        ("2026-12-01T09:00:00+09:00", "iso_parse_jst"),
        ("2026-12-01T00:00:00Z", "iso_parse_z"),
        ("2026-12-01T12:34:56.250+05:30", "iso_parse_ist_ms"),
        ("2026-12-01T00:00:00+14:00", "iso_parse_plus14"),
        ("2026-12-01T00:00:00-14:00", "iso_parse_minus14"),
    ] {
        reg.add(
            "System",
            "System.OffsetDateTime.Iso8601",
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
        ("2026-12-01T00:00:00+15:00", "iso_err_plus15"),
        ("2026-12-01T00:00:00-14:01", "iso_err_minus1401"),
        ("2026-12-01T00:00:00+09:60", "iso_err_min60"),
        ("2023-02-29T00:00:00+09:00", "iso_err_2023_02_29"),
        ("", "iso_err_empty"),
        ("invalid", "iso_err_garbage"),
    ] {
        reg.add(
            "System",
            "System.OffsetDateTime.Iso8601",
            name,
            CompareMode::Error,
            format!("text=\"{txt}\""),
            |w| {
                w.write_u8(0);
                w.write_str(txt);
            },
        );
    }

    reg.add_with_verifier(
        "System",
        "System.OffsetDateTime.Iso8601",
        "iso_missing_offset_changed",
        CompareMode::Changed,
        "\"2026-12-01T00:00:00\" (C# ローカル補完 vs dotrs オフセット必須拒否)",
        |w| {
            w.write_u8(0);
            w.write_str("2026-12-01T00:00:00");
        },
        check_changed_csharp_ok_dotrs_err,
    );
    reg.add_with_verifier(
        "System",
        "System.OffsetDateTime.Iso8601",
        "iso_format_zero_offset_z_changed",
        CompareMode::Changed,
        "offset=0 書式 (C# +00:00 vs dotrs Z)",
        |w| {
            w.write_u8(1);
            w.write_str("2026-12-01T00:00:00Z");
        },
        |resp| {
            check_changed_str_pair(
                resp,
                "2026-12-01T00:00:00.0000000+00:00",
                "2026-12-01T00:00:00Z",
            )
        },
    );
    reg.add_with_verifier(
        "System",
        "System.OffsetDateTime.Iso8601",
        "iso_format_jst_changed",
        CompareMode::Changed,
        "offset=+09:00 書式",
        |w| {
            w.write_u8(1);
            w.write_str("2026-12-01T09:00:00+09:00");
        },
        |resp| {
            check_changed_str_pair(
                resp,
                "2026-12-01T09:00:00.0000000+09:00",
                "2026-12-01T09:00:00+09:00",
            )
        },
    );
    reg.add_with_verifier(
        "System",
        "System.OffsetDateTime.Iso8601",
        "iso_format_ms_neg14_changed",
        CompareMode::Changed,
        "offset=-14:00 + 250ms 書式",
        |w| {
            w.write_u8(1);
            w.write_str("2026-12-01T00:00:00.250-14:00");
        },
        |resp| {
            check_changed_str_pair(
                resp,
                "2026-12-01T00:00:00.2500000-14:00",
                "2026-12-01T00:00:00.250-14:00",
            )
        },
    );
    reg.add_with_verifier(
        "System",
        "System.OffsetDateTime.Iso8601",
        "dotrs_iso_compact_offset_and_9ns",
        CompareMode::DotrsOnly,
        "\"2026-12-01t09:00:00.123456789+0900\"",
        |w| {
            w.write_u8(0);
            w.write_str("2026-12-01t09:00:00.123456789+0900");
        },
        |resp| {
            let payload = check_dotrs_3env_ok(resp)?;
            let mut r = PayloadReader::new(payload);
            let _ = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
            let sub = r.read_u32().map_err(|e| format!("デコード: {e}"))?;
            let off = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
            if sub != 123_456_789 || off != 540 {
                return Err(format!("dotrs 拡張 ISO8601 不一致: sub={sub}, off={off}"));
            }
            Ok(())
        },
    );

    for &(op, arg, name) in &[
        (0u8, 1i64, "arith_add_days_1"),
        (1, 3, "arith_add_hours_3"),
        (2, -30, "arith_add_minutes_neg30"),
        (5, 45_000, "arith_op_add_45s"),
        (6, 45_000, "arith_op_sub_45s"),
    ] {
        reg.add(
            "System",
            "System.OffsetDateTime.Arithmetic",
            name,
            CompareMode::Exact,
            format!("base=1_700_000_000_000, off=540, op={op}, arg={arg}"),
            |w| {
                w.write_i64(1_700_000_000_000);
                w.write_i32(540);
                w.write_u8(op);
                w.write_i64(arg);
            },
        );
    }

    reg.add_with_verifier(
        "System",
        "System.OffsetDateTime.LocalOffset",
        "local_utc_offset_os_specific",
        CompareMode::OsSpecific,
        "local_utc_offset_minutes / local_utc_offset OS別検証",
        |_| {},
        verify_local_offset,
    );

    reg.add_with_verifier(
        "System",
        "System.OffsetDateTime.DotrsExtras",
        "dotrs_offset_constants_to_jst_saturation",
        CompareMode::DotrsOnly,
        "MIN/MAX_OFFSET_MINUTES, Default, to_jst, saturation",
        |_| {},
        verify_odt_dotrs_extras,
    );
}

fn register_day_of_week(reg: &mut SuiteRegistry) {
    for d in 0u8..=6u8 {
        reg.add(
            "System",
            "System.DayOfWeek.Inspect",
            format!("dow_exact_{d}"),
            CompareMode::Exact,
            format!("DayOfWeek={d}"),
            |w| {
                w.write_u8(0);
                w.write_u8(d);
            },
        );
        reg.add_with_verifier(
            "System",
            "System.DayOfWeek.Inspect",
            format!("dow_iso_number_{d}"),
            CompareMode::DotrsOnly,
            format!("DayOfWeek={d} ISO 曜日番号"),
            |w| {
                w.write_u8(1);
                w.write_u8(d);
            },
            verify_dow_iso,
        );
    }
}

fn verify_local_offset(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", orig_resp(resp)?)?;
    let win = expect_ok("dotrs-win", &resp.win)?;
    let glibc = expect_ok("dotrs-glibc", &resp.glibc)?;
    let musl = expect_ok("dotrs-musl", &resp.musl)?;

    let o_mins = parse_local_offset_tuple("csharp", &orig.payload)?;
    let w_mins = parse_local_offset_tuple("dotrs-win", &win.payload)?;
    let _g_mins = parse_local_offset_tuple("dotrs-glibc", &glibc.payload)?;
    let _m_mins = parse_local_offset_tuple("dotrs-musl", &musl.payload)?;

    if w_mins != o_mins {
        return Err(format!(
            "Windows ローカルオフセット不一致: dotrs-win={w_mins}, csharp={o_mins}"
        ));
    }
    Ok(())
}

fn parse_local_offset_tuple(env: &str, payload: &[u8]) -> Result<i32, String> {
    let mut r = PayloadReader::new(payload);
    let mins = r.read_i32().map_err(|e| format!("[{env}] デコード: {e}"))?;
    let nanos = r
        .read_i128()
        .map_err(|e| format!("[{env}] デコード: {e}"))?;
    let utc_ok = r
        .read_bool()
        .map_err(|e| format!("[{env}] デコード: {e}"))?;
    let local_eq = r
        .read_bool()
        .map_err(|e| format!("[{env}] デコード: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰: {e}"))?;

    if !(-840..=840).contains(&mins) {
        return Err(format!("[{env}] オフセット範囲外: {mins}"));
    }
    let expected_nanos = i128::from(mins).saturating_mul(60_000_000_000);
    if nanos != expected_nanos || !utc_ok || !local_eq {
        return Err(format!(
            "[{env}] LocalOffset 不整合: mins={mins}, nanos={nanos}, utc_ok={utc_ok}, local_eq={local_eq}"
        ));
    }
    Ok(mins)
}

fn verify_odt_dotrs_extras(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let min_off = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let max_off = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let def_iso = r.read_string().map_err(|e| format!("デコード: {e}"))?;
    let ny_date = r.read_string().map_err(|e| format!("デコード: {e}"))?;
    let ny_time = r.read_string().map_err(|e| format!("デコード: {e}"))?;
    let jst_iso = r.read_string().map_err(|e| format!("デコード: {e}"))?;
    let sat_max = r.read_bool().map_err(|e| format!("デコード: {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;

    if min_off != -840
        || max_off != 840
        || def_iso != "1970-01-01T00:00:00Z"
        || ny_date != "2026-11-30"
        || ny_time != "19:00:00"
        || jst_iso != "2026-12-01T09:00:00+09:00"
        || !sat_max
    {
        return Err(String::from("OffsetDateTime dotrs 拡張検証に失敗しました"));
    }
    Ok(())
}

fn verify_dow_iso(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let sun = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    let iso = r.read_u8().map_err(|e| format!("デコード: {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
    let expected_iso = if sun == 0 { 7 } else { sun };
    if iso != expected_iso {
        return Err(format!(
            "DayOfWeek ISO 曜日番号不一致: sun={sun}, iso={iso}"
        ));
    }
    Ok(())
}
