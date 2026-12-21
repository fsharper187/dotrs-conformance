use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::helpers::{
    check_changed_csharp_err_dotrs_i128, check_changed_csharp_ok_dotrs_err, check_changed_str_pair,
    check_dotrs_3env_err, check_dotrs_3env_ok, check_dotrs_ok_i128, expect_ok, orig_resp,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    let unit_cases: &[(u8, i64, &str)] = &[
        (0, 2_500, "from_micros_2500"),
        (1, -1_500, "from_millis_neg1500"),
        (1, 0, "from_millis_0"),
        (2, 90, "from_secs_90"),
        (3, 90, "from_minutes_90"),
        (4, 26, "from_hours_26"),
        (5, 2, "from_days_2"),
        (5, -100, "from_days_neg100"),
    ];
    for &(kind, val, name) in unit_cases {
        reg.add(
            "System",
            "System.TimeSpan.FromUnit",
            name,
            CompareMode::Exact,
            format!("unit_kind={kind}, value={val}"),
            |w| {
                w.write_u8(kind);
                w.write_i64(val);
            },
        );
    }

    let exact_nanos: &[(i128, &str)] = &[
        (0, "from_nanos_zero"),
        (1_250_000_500, "from_nanos_1250000500"),
        (-93_784_500_000_000, "from_nanos_neg_1d_2h_3m_4s_500ms"),
        (1_002_003_000, "from_nanos_1s_2ms_3us"),
    ];
    for &(ns, name) in exact_nanos {
        reg.add(
            "System",
            "System.TimeSpan.FromNanos",
            name,
            CompareMode::Exact,
            format!("nanos={ns}"),
            |w| w.write_i128(ns),
        );
    }

    reg.add_with_verifier(
        "System",
        "System.TimeSpan.FromNanos",
        "dotrs_sub100ns_42",
        CompareMode::DotrsOnly,
        "nanos=42 (1ns 精度)",
        |w| w.write_i128(42),
        |resp| check_from_nanos(resp, 42, 0, 0, 0, 0, 0, 0, 42, false),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.FromNanos",
        "dotrs_sub100ns_1002003004",
        CompareMode::DotrsOnly,
        "nanos=1_002_003_004",
        |w| w.write_i128(1_002_003_004),
        |resp| check_from_nanos(resp, 1_002_003_004, 0, 0, 0, 1, 2, 3, 4, false),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.FromNanos",
        "dotrs_neg_1ns",
        CompareMode::DotrsOnly,
        "nanos=-1",
        |w| w.write_i128(-1),
        |resp| check_from_nanos(resp, -1, 0, 0, 0, 0, 0, 0, -1, true),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.FromNanos",
        "dotrs_i128_max_min",
        CompareMode::DotrsOnly,
        "nanos=i128::MAX",
        |w| w.write_i128(i128::MAX),
        |resp| {
            let payload = check_dotrs_3env_ok(resp)?;
            let mut r = PayloadReader::new(payload);
            let total = r.read_i128().map_err(|e| format!("デコード失敗: {e}"))?;
            if total != i128::MAX {
                return Err(format!("total_nanos 不一致: {total}"));
            }
            Ok(())
        },
    );

    let arith_cases: &[(u8, i128, i128, &str)] = &[
        (0, 90_000_000_000, 30_000_000_000, "add_90s_30s"),
        (0, -1_500_000_000, 500_000_000, "add_neg1500ms_500ms"),
        (1, 90_000_000_000, 30_000_000_000, "sub_90s_30s"),
        (1, 5_000_000_000, 10_000_000_000, "sub_5s_10s_neg"),
        (2, -250_000_000, 0, "neg_neg250ms"),
        (2, 0, 0, "neg_zero"),
        (3, -250_000_000, 0, "abs_neg250ms"),
        (3, 250_000_000, 0, "abs_pos250ms"),
        (4, -10_000_000_000, 5_000_000_000, "cmp_lt"),
        (4, 5_000_000_000, 5_000_000_000, "cmp_eq"),
        (4, 10_000_000_000, 5_000_000_000, "cmp_gt"),
    ];
    for &(op, a, b, name) in arith_cases {
        reg.add(
            "System",
            "System.TimeSpan.Arithmetic",
            name,
            CompareMode::Exact,
            format!("op={op}, a={a}, b={b}"),
            |w| {
                w.write_u8(op);
                w.write_i128(a);
                w.write_i128(b);
            },
        );
    }

    reg.add_with_verifier(
        "System",
        "System.TimeSpan.SaturationEdge",
        "add_max_saturates_vs_overflow",
        CompareMode::Changed,
        "Max + 1 (C# OverflowException vs dotrs 飽和)",
        |w| w.write_u8(0),
        |resp| check_changed_csharp_err_dotrs_i128(resp, i128::MAX),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.SaturationEdge",
        "sub_min_saturates_vs_overflow",
        CompareMode::Changed,
        "Min - 1 (C# OverflowException vs dotrs 飽和)",
        |w| w.write_u8(1),
        |resp| check_changed_csharp_err_dotrs_i128(resp, i128::MIN),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.SaturationEdge",
        "neg_min_saturates_vs_overflow",
        CompareMode::Changed,
        "-Min (C# OverflowException vs dotrs 飽和)",
        |w| w.write_u8(2),
        |resp| check_changed_csharp_err_dotrs_i128(resp, i128::MAX),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.SaturationEdge",
        "abs_min_saturates_vs_overflow",
        CompareMode::Changed,
        "Min.abs() (C# OverflowException vs dotrs 飽和)",
        |w| w.write_u8(3),
        |resp| check_changed_csharp_err_dotrs_i128(resp, i128::MAX),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.SaturationEdge",
        "add_max_max_saturates_vs_overflow",
        CompareMode::Changed,
        "Max + Max (C# OverflowException vs dotrs 飽和)",
        |w| w.write_u8(4),
        |resp| check_changed_csharp_err_dotrs_i128(resp, i128::MAX),
    );

    let parse_ok: &[(&str, &str)] = &[
        ("01:30:00", "parse_colon_hms"),
        ("-1.02:03:04.500", "parse_colon_neg_days_ms"),
        ("1.02:03:04", "parse_colon_days"),
        ("00:00:01.002003000", "parse_colon_micros"),
        ("23:59", "parse_colon_hm"),
        ("  01:02:03  ", "parse_colon_trimmed"),
        ("00:00:00", "parse_colon_zero"),
    ];
    for &(txt, name) in parse_ok {
        reg.add(
            "System",
            "System.TimeSpan.TryParse",
            name,
            CompareMode::Exact,
            format!("text=\"{txt}\""),
            |w| w.write_str(txt),
        );
    }

    reg.add_with_verifier(
        "System",
        "System.TimeSpan.TryParse",
        "parse_colon_plus",
        CompareMode::Changed,
        "\"+01:02:03\" (C# 先頭+拒否 vs dotrs 許容)",
        |w| w.write_str("+01:02:03"),
        |resp| check_changed_csharp_err_dotrs_i128(resp, 3_723_000_000_000),
    );

    let parse_err: &[(&str, &str)] = &[
        ("", "parse_err_empty"),
        ("   ", "parse_err_spaces"),
        ("+", "parse_err_plus_only"),
        ("-", "parse_err_minus_only"),
        ("00:60:00", "parse_err_minute_60"),
        ("00:00:60", "parse_err_second_60"),
        ("00:00:01.1234567890", "parse_err_10_frac_digits"),
        ("abc", "parse_err_invalid"),
    ];
    for &(txt, name) in parse_err {
        reg.add(
            "System",
            "System.TimeSpan.TryParse",
            name,
            CompareMode::Error,
            format!("text=\"{txt}\""),
            |w| w.write_str(txt),
        );
    }

    reg.add_with_verifier(
        "System",
        "System.TimeSpan.TryParse",
        "parse_err_hour_24",
        CompareMode::Changed,
        "\"24:00:00\" (C# d:hh:mm 解釈 vs dotrs HH=0..=23 拒否)",
        |w| w.write_str("24:00:00"),
        check_changed_csharp_ok_dotrs_err,
    );

    reg.add_with_verifier(
        "System",
        "System.TimeSpan.TryParse",
        "parse_unitless_integer_changed",
        CompareMode::Changed,
        "\"10\" (C# 10日 vs dotrs 単位必須拒否)",
        |w| w.write_str("10"),
        |resp| {
            let orig = expect_ok("csharp", orig_resp(resp)?)?;
            let mut r = PayloadReader::new(&orig.payload);
            let ns = r
                .read_i128()
                .map_err(|e| format!("[csharp] i128 失敗: {e}"))?;
            if ns != 864_000_000_000_000 {
                return Err(format!("[csharp] 10 日期待値不一致: {ns}"));
            }
            check_dotrs_3env_err(resp)
        },
    );

    for &(txt, expected_ns, name) in &[
        ("10s", 10_000_000_000i128, "dotrs_unit_10s"),
        ("500ms", 500_000_000, "dotrs_unit_500ms"),
        ("100µs", 100_000, "dotrs_unit_100micro_sign"),
        ("100us", 100_000, "dotrs_unit_100us"),
        ("100μs", 100_000, "dotrs_unit_100greek_mu"),
        ("250ns", 250, "dotrs_unit_250ns"),
        ("2h", 7_200_000_000_000, "dotrs_unit_2h"),
        ("1.5d", 129_600_000_000_000, "dotrs_unit_1_5d"),
        ("-30m", -1_800_000_000_000, "dotrs_unit_neg30m"),
        (" 5 s ", 5_000_000_000, "dotrs_unit_space_5s"),
        ("00:00:01.002003004", 1_002_003_004, "dotrs_colon_9digits"),
    ] {
        let verifier: crate::engine::VerifyFn = match expected_ns {
            10_000_000_000 => |resp| check_dotrs_ok_i128(resp, 10_000_000_000),
            500_000_000 => |resp| check_dotrs_ok_i128(resp, 500_000_000),
            100_000 => |resp| check_dotrs_ok_i128(resp, 100_000),
            250 => |resp| check_dotrs_ok_i128(resp, 250),
            7_200_000_000_000 => |resp| check_dotrs_ok_i128(resp, 7_200_000_000_000),
            129_600_000_000_000 => |resp| check_dotrs_ok_i128(resp, 129_600_000_000_000),
            -1_800_000_000_000 => |resp| check_dotrs_ok_i128(resp, -1_800_000_000_000),
            5_000_000_000 => |resp| check_dotrs_ok_i128(resp, 5_000_000_000),
            _ => |resp| check_dotrs_ok_i128(resp, 1_002_003_004),
        };
        reg.add_with_verifier(
            "System",
            "System.TimeSpan.TryParse",
            name,
            CompareMode::DotrsOnly,
            format!("\"{txt}\""),
            |w| w.write_str(txt),
            verifier,
        );
    }
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.TryParse",
        "dotrs_unit_err_frac_ns",
        CompareMode::DotrsOnly,
        "\"1.5ns\" (小数ナノ秒拒否)",
        |w| w.write_str("1.5ns"),
        check_dotrs_3env_err,
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.TryParse",
        "dotrs_unit_err_unknown_unit",
        CompareMode::DotrsOnly,
        "\"10w\" (未知単位拒否)",
        |w| w.write_str("10w"),
        check_dotrs_3env_err,
    );

    reg.add_with_verifier(
        "System",
        "System.TimeSpan.Display",
        "display_hms_millis",
        CompareMode::Changed,
        "1h2m3.456s 表示書式",
        |w| w.write_i128(3_723_456_000_000),
        |resp| check_changed_str_pair(resp, "01:02:03.4560000", "01:02:03.456"),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.Display",
        "display_days_exact",
        CompareMode::Changed,
        "2d5h 表示書式",
        |w| w.write_i128(190_800_000_000_000),
        |resp| check_changed_str_pair(resp, "2.05:00:00", "2.05:00:00.000"),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.Display",
        "display_negative",
        CompareMode::Changed,
        "-1.5s 表示書式",
        |w| w.write_i128(-1_500_000_000),
        |resp| check_changed_str_pair(resp, "-00:00:01.5000000", "-00:00:01.500"),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.Display",
        "display_zero",
        CompareMode::Changed,
        "ZERO 表示書式",
        |w| w.write_i128(0),
        |resp| check_changed_str_pair(resp, "00:00:00", "00:00:00.000"),
    );

    reg.add_with_verifier(
        "System",
        "System.TimeSpan.DurationInterop",
        "duration_roundtrip_500ms",
        CompareMode::DotrsOnly,
        "500ms Duration 往復",
        |w| w.write_i128(500_000_000),
        |resp| check_duration_interop(resp, true, 0, 500_000_000, true),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.DurationInterop",
        "duration_neg_none",
        CompareMode::DotrsOnly,
        "-1ns -> None",
        |w| w.write_i128(-1),
        |resp| check_duration_interop(resp, false, 0, 0, false),
    );
    reg.add_with_verifier(
        "System",
        "System.TimeSpan.DurationInterop",
        "duration_overflow_none",
        CompareMode::DotrsOnly,
        "i128::MAX -> None",
        |w| w.write_i128(i128::MAX),
        |resp| check_duration_interop(resp, false, 0, 0, false),
    );
}

fn check_from_nanos(
    resp: &FourEnvResponses,
    exp_total: i128,
    exp_days: i64,
    exp_hours: i32,
    exp_mins: i32,
    exp_secs: i32,
    exp_ms: i32,
    exp_us: i32,
    exp_ns: i32,
    exp_neg: bool,
) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let total = r.read_i128().map_err(|e| format!("デコード: {e}"))?;
    let days = r.read_i64().map_err(|e| format!("デコード: {e}"))?;
    let hours = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let mins = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let secs = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let ms = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let us = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let ns = r.read_i32().map_err(|e| format!("デコード: {e}"))?;
    let neg = r.read_bool().map_err(|e| format!("デコード: {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
    if (total, days, hours, mins, secs, ms, us, ns, neg)
        != (
            exp_total, exp_days, exp_hours, exp_mins, exp_secs, exp_ms, exp_us, exp_ns, exp_neg,
        )
    {
        return Err(String::from("TimeSpan ナノ秒分解値が期待と一致しません"));
    }
    Ok(())
}

fn check_duration_interop(
    resp: &FourEnvResponses,
    exp_has: bool,
    exp_secs: u64,
    exp_sub_ns: u32,
    exp_rt: bool,
) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let has = r.read_bool().map_err(|e| format!("デコード: {e}"))?;
    let secs = r.read_u64().map_err(|e| format!("デコード: {e}"))?;
    let sub = r.read_u32().map_err(|e| format!("デコード: {e}"))?;
    let rt = r.read_bool().map_err(|e| format!("デコード: {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("余剰: {e}"))?;
    if (has, secs, sub, rt) != (exp_has, exp_secs, exp_sub_ns, exp_rt) {
        return Err(format!(
            "Duration 相互変換不一致: ({has}, {secs}, {sub}, {rt})"
        ));
    }
    Ok(())
}
