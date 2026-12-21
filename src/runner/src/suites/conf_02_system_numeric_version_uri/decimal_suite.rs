use alloc::format;
use alloc::string::String;

use super::decimal_verifiers::*;
use super::{NS, ensure_dotrs_three_error};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        NS,
        "System.Decimal.Constants",
        "constants_all",
        CompareMode::DotrsOnly,
        "Decimal 全定数 (MAX_SCALE, ZERO..MIN)",
        |_| {},
        verify_decimal_constants,
    );

    // FromParts
    reg.add(
        NS,
        "System.Decimal.FromParts",
        "positive_12_50",
        CompareMode::Exact,
        "lo=1250, scale=2",
        |w| {
            w.write_i32(1250);
            w.write_i32(0);
            w.write_i32(0);
            w.write_bool(false);
            w.write_u8(2);
        },
    );
    reg.add(
        NS,
        "System.Decimal.FromParts",
        "negative_96bit_parts",
        CompareMode::Exact,
        "lo=-123456, mid=789, hi=1, neg=true, scale=5",
        |w| {
            w.write_i32(-123_456);
            w.write_i32(789);
            w.write_i32(1);
            w.write_bool(true);
            w.write_u8(5);
        },
    );
    reg.add(
        NS,
        "System.Decimal.FromParts",
        "max_96bit",
        CompareMode::Exact,
        "lo=-1, mid=-1, hi=-1, neg=false, scale=0",
        |w| {
            w.write_i32(-1);
            w.write_i32(-1);
            w.write_i32(-1);
            w.write_bool(false);
            w.write_u8(0);
        },
    );
    reg.add(
        NS,
        "System.Decimal.FromParts",
        "min_96bit",
        CompareMode::Exact,
        "lo=-1, mid=-1, hi=-1, neg=true, scale=0",
        |w| {
            w.write_i32(-1);
            w.write_i32(-1);
            w.write_i32(-1);
            w.write_bool(true);
            w.write_u8(0);
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Decimal.FromParts",
        "negative_zero_scale2_changed",
        CompareMode::Changed,
        "lo=0, mid=0, hi=0, neg=true, scale=2",
        |w| {
            w.write_i32(0);
            w.write_i32(0);
            w.write_i32(0);
            w.write_bool(true);
            w.write_u8(2);
        },
        verify_from_parts_neg_zero,
    );
    reg.add(
        NS,
        "System.Decimal.FromParts",
        "scale_over_28_error",
        CompareMode::Error,
        "scale=29 (MAX_SCALE 超過)",
        |w| {
            w.write_i32(1);
            w.write_i32(0);
            w.write_i32(0);
            w.write_bool(false);
            w.write_u8(29);
        },
    );

    // FromBits
    reg.add(
        NS,
        "System.Decimal.FromBits",
        "valid_positive_bits",
        CompareMode::Exact,
        "[1999, 0, 0, 2<<16]",
        |w| w.write_i32_array(&[1999, 0, 0, 2 << 16]),
    );
    reg.add(
        NS,
        "System.Decimal.FromBits",
        "valid_negative_bits",
        CompareMode::Exact,
        "[12345, 0, 0, sign | 2<<16]",
        |w| w.write_i32_array(&[12345, 0, 0, i32::MIN | (2 << 16)]),
    );
    reg.add(
        NS,
        "System.Decimal.FromBits",
        "reserved_bits_nonzero_error",
        CompareMode::Error,
        "[1, 0, 0, 1] (予約ビット非ゼロ)",
        |w| w.write_i32_array(&[1, 0, 0, 1]),
    );
    reg.add(
        NS,
        "System.Decimal.FromBits",
        "scale_29_bits_error",
        CompareMode::Error,
        "[1, 0, 0, 29<<16]",
        |w| w.write_i32_array(&[1, 0, 0, 29 << 16]),
    );

    // DotrsConstructors
    reg.add_with_verifier(
        NS,
        "System.Decimal.DotrsConstructors",
        "dotrs_constructors_and_traits",
        CompareMode::DotrsOnly,
        "from_u32_parts / from_i128 / new / normalize / From / Hash",
        |_| {},
        verify_all_flags_true,
    );

    // Parse
    let parse_ok_cases = [
        ("trailing_zeros", "12.50"),
        ("zero_scaled", "0.00"),
        ("whitespace_negative", "  -123.450  "),
        ("leading_dot", ".5"),
        ("trailing_dot", "100."),
        ("exp_negative", "1.25e-3"),
        ("exp_positive", "-2.5E2"),
        ("max_value", "79228162514264337593543950335"),
        ("min_value", "-79228162514264337593543950335"),
        ("scale_28_smallest", "0.0000000000000000000000000001"),
    ];
    for (name, input) in parse_ok_cases {
        reg.add(
            NS,
            "System.Decimal.Parse",
            name,
            CompareMode::Exact,
            format!("input={input:?}"),
            |w| w.write_str(input),
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Decimal.Parse",
        "underflow_to_zero",
        CompareMode::Changed,
        "input=\"1e-100\" (.NET scale=28 ゼロ vs dotrs Decimal::ZERO)",
        |w| w.write_str("1e-100"),
        verify_parse_underflow_to_zero,
    );

    reg.add_with_verifier(
        NS,
        "System.Decimal.Parse",
        "negative_zero_text_changed",
        CompareMode::Changed,
        "input=\"-0.00\" (dotrs は負符号クリアし \"0.00\" 出力)",
        |w| w.write_str("-0.00"),
        verify_parse_neg_zero,
    );

    let parse_err_cases = [
        ("empty", ""),
        ("whitespace_only", "   \t "),
        ("plus_only", "+"),
        ("minus_only", "-"),
        ("double_dot", "1.2.3"),
        ("incomplete_exp", "1e"),
        ("comma_separator", "1,000"),
        ("alpha_chars", "abc"),
        ("overflow_max", "79228162514264337593543950336"),
        ("overflow_min", "-79228162514264337593543950336"),
    ];
    for (name, input) in parse_err_cases {
        reg.add(
            NS,
            "System.Decimal.Parse",
            name,
            CompareMode::Error,
            format!("input={input:?}"),
            |w| w.write_str(input),
        );
    }

    // ParseVariant (DotrsOnly)
    let parse_variants: &[(&str, &str, bool, &str)] = &[
        ("variant_ok", "12.50", true, "12.50"),
        ("variant_empty", "  ", false, "Empty"),
        ("variant_invalid", "1.2.3", false, "InvalidFormat"),
        (
            "variant_overflow",
            "79228162514264337593543950336",
            false,
            "Overflow",
        ),
    ];
    for &(name, input, expect_ok, expect_str) in parse_variants {
        let verifier: fn(&FourEnvResponses) -> Result<(), String> = match (expect_ok, expect_str) {
            (true, _) => |r| verify_parse_variant_result(r, true, "12.50"),
            (false, "Empty") => |r| verify_parse_variant_result(r, false, "Empty"),
            (false, "InvalidFormat") => |r| verify_parse_variant_result(r, false, "InvalidFormat"),
            _ => |r| verify_parse_variant_result(r, false, "Overflow"),
        };
        reg.add_with_verifier(
            NS,
            "System.Decimal.ParseVariant",
            name,
            CompareMode::DotrsOnly,
            format!("input={input:?}, expected={expect_str}"),
            |w| w.write_str(input),
            verifier,
        );
    }

    // Inspect
    reg.add(
        NS,
        "System.Decimal.Inspect",
        "positive_fraction",
        CompareMode::Exact,
        "12.50",
        |w| {
            w.write_i32(1250);
            w.write_i32(0);
            w.write_i32(0);
            w.write_bool(false);
            w.write_u8(2);
        },
    );
    reg.add(
        NS,
        "System.Decimal.Inspect",
        "negative_fraction",
        CompareMode::Exact,
        "-12.34",
        |w| {
            w.write_i32(1234);
            w.write_i32(0);
            w.write_i32(0);
            w.write_bool(true);
            w.write_u8(2);
        },
    );
    reg.add(
        NS,
        "System.Decimal.Inspect",
        "integer_with_trailing_zeros",
        CompareMode::Exact,
        "2.00 (is_integer=true)",
        |w| {
            w.write_i32(200);
            w.write_i32(0);
            w.write_i32(0);
            w.write_bool(false);
            w.write_u8(2);
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Decimal.Inspect",
        "negative_zero_is_negative_changed",
        CompareMode::Changed,
        "lo=0, neg=true, scale=2 (dotrs is_negative=false vs .NET IsNegative=true)",
        |w| {
            w.write_i32(0);
            w.write_i32(0);
            w.write_i32(0);
            w.write_bool(true);
            w.write_u8(2);
        },
        verify_inspect_neg_zero,
    );

    // Conversions
    reg.add(
        NS,
        "System.Decimal.Conversions",
        "to_i64_ok",
        CompareMode::Exact,
        "-42.9 -> -42",
        |w| {
            w.write_u8(0);
            w.write_str("-42.9");
            w.write_u64(0);
        },
    );
    reg.add(
        NS,
        "System.Decimal.Conversions",
        "to_i64_overflow",
        CompareMode::Error,
        "Decimal::MAX -> to_i64 失敗",
        |w| {
            w.write_u8(0);
            w.write_str("79228162514264337593543950335");
            w.write_u64(0);
        },
    );
    reg.add(
        NS,
        "System.Decimal.Conversions",
        "to_u64_neg_fraction_zero",
        CompareMode::Exact,
        "-0.9 -> trunc -> 0u64",
        |w| {
            w.write_u8(1);
            w.write_str("-0.9");
            w.write_u64(0);
        },
    );
    reg.add(
        NS,
        "System.Decimal.Conversions",
        "to_u64_negative_error",
        CompareMode::Error,
        "-1.0 -> to_u64 失敗",
        |w| {
            w.write_u8(1);
            w.write_str("-1.0");
            w.write_u64(0);
        },
    );
    reg.add(
        NS,
        "System.Decimal.Conversions",
        "to_i128_ok",
        CompareMode::Exact,
        "12345678901234567890.75 -> i128",
        |w| {
            w.write_u8(2);
            w.write_str("12345678901234567890.75");
            w.write_u64(0);
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Decimal.Conversions",
        "from_f64_0_1",
        CompareMode::Changed,
        "0.1_f64 -> Decimal (.NET 28桁近似 vs dotrs 文字列経由 0.1 復元)",
        |w| {
            w.write_u8(3);
            w.write_str("");
            w.write_u64(0.1_f64.to_bits());
        },
        verify_from_f64_0_1,
    );
    reg.add(
        NS,
        "System.Decimal.Conversions",
        "from_f64_neg_zero",
        CompareMode::Exact,
        "-0.0_f64 -> 0",
        |w| {
            w.write_u8(3);
            w.write_str("");
            w.write_u64((-0.0_f64).to_bits());
        },
    );
    reg.add(
        NS,
        "System.Decimal.Conversions",
        "from_f64_nan_error",
        CompareMode::Error,
        "NaN -> None/OverflowException",
        |w| {
            w.write_u8(3);
            w.write_str("");
            w.write_u64(f64::NAN.to_bits());
        },
    );
    reg.add(
        NS,
        "System.Decimal.Conversions",
        "from_f64_inf_error",
        CompareMode::Error,
        "+Infinity -> None/OverflowException",
        |w| {
            w.write_u8(3);
            w.write_str("");
            w.write_u64(f64::INFINITY.to_bits());
        },
    );

    // CheckedArith
    let checked_ok = [
        ("add_0_1_0_2", 0u8, "0.1", "0.2"),
        ("sub_1_00_0_35", 1, "1.00", "0.35"),
        ("mul_2_5_4_0", 2, "2.5", "4.0"),
        ("div_2_by_3", 3, "2", "3"),
        ("rem_neg_10_5_by_3", 4, "-10.5", "3"),
        ("neg_42_5", 5, "-42.5", "0"),
        (
            "add_max_0_4_to_even",
            0,
            "79228162514264337593543950335",
            "0.4",
        ),
    ];
    for (name, op, a, b) in checked_ok {
        reg.add(
            NS,
            "System.Decimal.CheckedArith",
            name,
            CompareMode::Exact,
            format!("op={op}, a={a}, b={b}"),
            |w| {
                w.write_u8(op);
                w.write_str(a);
                w.write_str(b);
            },
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Decimal.CheckedArith",
        "div_exact_strip_zeros",
        CompareMode::Changed,
        "1.000 / 2.5 (.NET 0.40 scale=2 vs dotrs normalize 0.4 scale=1)",
        |w| {
            w.write_u8(3);
            w.write_str("1.000");
            w.write_str("2.5");
        },
        verify_div_exact_strip_zeros,
    );

    reg.add_with_verifier(
        NS,
        "System.Decimal.CheckedArith",
        "rem_max_by_0_1",
        CompareMode::Changed,
        "MAX % 0.1 == 0 (商が96bit超過でも剰余は0)",
        |w| {
            w.write_u8(4);
            w.write_str("79228162514264337593543950335");
            w.write_str("0.1");
        },
        verify_checked_rem_zero,
    );

    let checked_err = [
        (
            "add_max_0_5_overflow",
            0u8,
            "79228162514264337593543950335",
            "0.5",
        ),
        (
            "sub_min_1_overflow",
            1,
            "-79228162514264337593543950335",
            "1",
        ),
        (
            "mul_max_2_overflow",
            2,
            "79228162514264337593543950335",
            "2",
        ),
        ("div_by_zero", 3, "1", "0"),
        (
            "div_max_by_0_1_overflow",
            3,
            "79228162514264337593543950335",
            "0.1",
        ),
        ("rem_by_zero", 4, "1", "0"),
    ];
    for (name, op, a, b) in checked_err {
        reg.add(
            NS,
            "System.Decimal.CheckedArith",
            name,
            CompareMode::Error,
            format!("op={op}, a={a}, b={b}"),
            |w| {
                w.write_u8(op);
                w.write_str(a);
                w.write_str(b);
            },
        );
    }

    // CheckedDivRounding (DotrsOnly)
    reg.add_with_verifier(
        NS,
        "System.Decimal.CheckedDivRounding",
        "two_thirds_to_even",
        CompareMode::DotrsOnly,
        "2 / 3 (ToEven)",
        |w| {
            w.write_str("2");
            w.write_str("3");
            w.write_u8(0);
        },
        |r| verify_dotrs_decimal_str(r, "0.6666666666666666666666666667"),
    );
    reg.add_with_verifier(
        NS,
        "System.Decimal.CheckedDivRounding",
        "two_thirds_to_zero",
        CompareMode::DotrsOnly,
        "2 / 3 (ToZero)",
        |w| {
            w.write_str("2");
            w.write_str("3");
            w.write_u8(2);
        },
        |r| verify_dotrs_decimal_str(r, "0.6666666666666666666666666666"),
    );
    reg.add_with_verifier(
        NS,
        "System.Decimal.CheckedDivRounding",
        "neg_two_thirds_floor",
        CompareMode::DotrsOnly,
        "-2 / 3 (ToNegativeInfinity)",
        |w| {
            w.write_str("-2");
            w.write_str("3");
            w.write_u8(3);
        },
        |r| verify_dotrs_decimal_str(r, "-0.6666666666666666666666666667"),
    );
    reg.add_with_verifier(
        NS,
        "System.Decimal.CheckedDivRounding",
        "neg_two_thirds_ceil",
        CompareMode::DotrsOnly,
        "-2 / 3 (ToPositiveInfinity)",
        |w| {
            w.write_str("-2");
            w.write_str("3");
            w.write_u8(4);
        },
        |r| verify_dotrs_decimal_str(r, "-0.6666666666666666666666666666"),
    );
    reg.add_with_verifier(
        NS,
        "System.Decimal.CheckedDivRounding",
        "div_by_zero_none",
        CompareMode::DotrsOnly,
        "2 / 0 (None -> ExpectedError)",
        |w| {
            w.write_str("2");
            w.write_str("0");
            w.write_u8(1);
        },
        |r| ensure_dotrs_three_error(r, Some("DecimalDivRoundingNone")),
    );

    // SaturatingOrOp (Changed: dotrs saturates/zero-safe vs .NET throws)
    let sat_cases: &[(
        &str,
        u8,
        &str,
        &str,
        fn(&FourEnvResponses) -> Result<(), String>,
    )] = &[
        (
            "op_add_sat_max",
            0,
            "79228162514264337593543950335",
            "1",
            verify_sat_max,
        ),
        (
            "op_sub_sat_min",
            1,
            "-79228162514264337593543950335",
            "1",
            verify_sat_min,
        ),
        (
            "op_mul_sat_max",
            2,
            "79228162514264337593543950335",
            "2",
            verify_sat_max,
        ),
        (
            "op_mul_sat_min",
            2,
            "79228162514264337593543950335",
            "-2",
            verify_sat_min,
        ),
        (
            "op_div_sat_max",
            3,
            "79228162514264337593543950335",
            "0.1",
            verify_sat_max,
        ),
        ("op_div_zero_safe", 3, "1", "0", verify_sat_zero),
        ("op_rem_zero_safe", 4, "1", "0", verify_sat_zero),
        (
            "sat_add_max",
            5,
            "79228162514264337593543950335",
            "1",
            verify_sat_max,
        ),
        (
            "sat_sub_min",
            6,
            "-79228162514264337593543950335",
            "1",
            verify_sat_min,
        ),
        (
            "sat_mul_min",
            7,
            "79228162514264337593543950335",
            "-2",
            verify_sat_min,
        ),
    ];
    for &(name, op, a, b, verifier) in sat_cases {
        reg.add_with_verifier(
            NS,
            "System.Decimal.SaturatingOrOp",
            name,
            CompareMode::Changed,
            format!("op={op}, a={a}, b={b}"),
            |w| {
                w.write_u8(op);
                w.write_str(a);
                w.write_str(b);
            },
            verifier,
        );
    }

    // Round (default + all 5 MidpointRounding modes)
    reg.add(
        NS,
        "System.Decimal.Round",
        "default_to_even_down",
        CompareMode::Exact,
        "12.345 -> decimals=2",
        |w| {
            w.write_str("12.345");
            w.write_u8(2);
            w.write_bool(false);
        },
    );
    reg.add(
        NS,
        "System.Decimal.Round",
        "default_to_even_up",
        CompareMode::Exact,
        "12.355 -> decimals=2",
        |w| {
            w.write_str("12.355");
            w.write_u8(2);
            w.write_bool(false);
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Decimal.Round",
        "neg_small_to_zero_clears_sign",
        CompareMode::Changed,
        "-0.4 -> decimals=0 (.NET -0 負符号保持 vs dotrs +0 クリア)",
        |w| {
            w.write_str("-0.4");
            w.write_u8(0);
            w.write_bool(true);
            w.write_u8(0);
        },
        verify_round_neg_small_to_zero,
    );
    for (mode_idx, mode_name) in [
        (0u8, "to_even"),
        (1, "away_from_zero"),
        (2, "to_zero"),
        (3, "to_neg_inf"),
        (4, "to_pos_inf"),
    ] {
        for (val_name, val) in [("pos_2_5", "2.5"), ("neg_2_5", "-2.5"), ("pos_3_5", "3.5")] {
            reg.add(
                NS,
                "System.Decimal.Round",
                format!("{val_name}_{mode_name}"),
                CompareMode::Exact,
                format!("val={val}, decimals=0, mode={mode_name}"),
                |w| {
                    w.write_str(val);
                    w.write_u8(0);
                    w.write_bool(true);
                    w.write_u8(mode_idx);
                },
            );
        }
    }

    // IntegralOps
    for (name, val) in [
        ("neg_2_75", "-2.75"),
        ("pos_2_75", "2.75"),
        ("zero_scaled", "0.00"),
    ] {
        reg.add(
            NS,
            "System.Decimal.IntegralOps",
            name,
            CompareMode::Exact,
            format!("val={val} (trunc/floor/ceil/fract)"),
            |w| w.write_str(val),
        );
    }

    // Compare
    let cmp_cases = [
        ("eq_diff_scale", "1.50", "1.5"),
        ("eq_neg_zero", "-0.00", "0"),
        ("lt_neg_pos", "-10", "2.5"),
        ("gt_scale", "1.234", "1.23"),
    ];
    for (name, a, b) in cmp_cases {
        reg.add(
            NS,
            "System.Decimal.Compare",
            name,
            CompareMode::Exact,
            format!("a={a}, b={b}"),
            |w| {
                w.write_str(a);
                w.write_str(b);
            },
        );
    }
}
