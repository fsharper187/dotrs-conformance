use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::{NS, ensure_dotrs_three_ok, expect_err_env, expect_ok_env, expect_orig};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    // Math (f64) 定数
    for (name, kind) in [("pi", 0u8), ("e", 1), ("tau", 2)] {
        reg.add(
            NS,
            "System.Math.Constants",
            format!("const_{name}"),
            CompareMode::Exact,
            format!("Math::{name}"),
            |w| w.write_u8(kind),
        );
    }
    let dotrs_f64_consts: &[(&str, u8, fn(&FourEnvResponses) -> Result<(), String>)] = &[
        ("sqrt_2", 3, |r| {
            verify_f64_bits(r, core::f64::consts::SQRT_2.to_bits())
        }),
        ("ln_2", 4, |r| {
            verify_f64_bits(r, core::f64::consts::LN_2.to_bits())
        }),
        ("ln_10", 5, |r| {
            verify_f64_bits(r, core::f64::consts::LN_10.to_bits())
        }),
    ];
    for &(name, kind, verifier) in dotrs_f64_consts {
        reg.add_with_verifier(
            NS,
            "System.Math.Constants",
            format!("const_{name}"),
            CompareMode::DotrsOnly,
            format!("Math::{name}"),
            |w| w.write_u8(kind),
            verifier,
        );
    }

    // Math (f64) 単項演算 Exact
    let f64_just_below_half: f64 = f64::from_bits(0x3FDF_FFFF_FFFF_FFFF);
    let f64_neg_just_below_half: f64 = -f64_just_below_half;
    let f64_unary_exact: &[(&str, u8, f64)] = &[
        ("abs_neg", 0, -3.5),
        ("abs_neg_zero", 0, -0.0),
        ("abs_neg_inf", 0, f64::NEG_INFINITY),
        ("trunc_pos", 1, 2.9),
        ("trunc_neg", 1, -2.9),
        ("trunc_neg_half_keeps_neg_zero", 1, -0.5),
        ("trunc_pos_inf", 1, f64::INFINITY),
        ("trunc_large_pow2_52", 1, 4_503_599_627_370_496.0),
        ("floor_pos", 2, 2.9),
        ("floor_neg", 2, -2.1),
        ("floor_neg_zero", 2, -0.0),
        ("floor_neg_half", 2, -0.5),
        ("ceil_pos", 3, 2.1),
        ("ceil_neg_half_keeps_neg_zero", 3, -0.5),
        ("ceil_neg", 3, -2.9),
        ("ceil_pos_zero", 3, 0.0),
        ("round_0_5_even", 4, 0.5),
        ("round_neg_0_5_even", 4, -0.5),
        ("round_1_5_even", 4, 1.5),
        ("round_2_5_even", 4, 2.5),
        ("round_3_5_even", 4, 3.5),
        ("round_below_half_no_double_round", 4, f64_just_below_half),
        (
            "round_neg_below_half_no_double_round",
            4,
            f64_neg_just_below_half,
        ),
        ("round_inf", 4, f64::INFINITY),
        ("round_away_0_5", 5, 0.5),
        ("round_away_neg_0_5", 5, -0.5),
        ("round_away_2_5", 5, 2.5),
        ("round_away_neg_2_5", 5, -2.5),
        ("round_away_below_half", 5, f64_just_below_half),
        ("round_away_neg_below_half", 5, f64_neg_just_below_half),
        ("sqrt_9", 6, 9.0),
        ("sqrt_2", 6, 2.0),
        ("sqrt_0_25", 6, 0.25),
        ("sqrt_pos_zero", 6, 0.0),
        ("sqrt_neg_zero", 6, -0.0),
        ("sqrt_pos_inf", 6, f64::INFINITY),
        ("sqrt_min_subnormal", 6, f64::from_bits(1)),
        ("sqrt_subnormal_1e_310", 6, 1.0e-310),
    ];
    for &(name, op, x) in f64_unary_exact {
        reg.add(
            NS,
            "System.Math.Unary",
            name,
            CompareMode::Exact,
            format!("op={op}, x={x:?} (bits=0x{:016X})", x.to_bits()),
            |w| {
                w.write_u8(op);
                w.write_u64(x.to_bits());
            },
        );
    }

    // Math (f64) NaN 境界
    let f64_nan_cases: &[(&str, u8, u64)] = &[
        ("abs_neg_nan", 0, 0xFFF8_0000_0000_0001),
        ("trunc_nan", 1, f64::NAN.to_bits()),
        ("floor_nan", 2, f64::NAN.to_bits()),
        ("ceil_nan", 3, f64::NAN.to_bits()),
        ("round_nan", 4, f64::NAN.to_bits()),
        ("round_away_nan", 5, f64::NAN.to_bits()),
        ("sqrt_neg_one_nan", 6, (-1.0_f64).to_bits()),
        ("sqrt_neg_inf_nan", 6, f64::NEG_INFINITY.to_bits()),
        ("sqrt_nan", 6, f64::NAN.to_bits()),
    ];
    for &(name, op, bits) in f64_nan_cases {
        reg.add_with_verifier(
            NS,
            "System.Math.Unary",
            name,
            CompareMode::Changed,
            format!("op={op}, x_bits=0x{bits:016X} (NaN ビット非依存検証)"),
            |w| {
                w.write_u8(op);
                w.write_u64(bits);
            },
            verify_f64_all_nan,
        );
    }

    // Math::copysign
    for (name, x, y) in [
        ("pos_from_neg_zero", 3.0_f64, -0.0_f64),
        ("neg_from_pos_zero", -3.0_f64, 0.0_f64),
        ("neg_from_neg_inf", 5.5_f64, f64::NEG_INFINITY),
        ("zero_from_neg_zero", 0.0_f64, -0.0_f64),
    ] {
        reg.add(
            NS,
            "System.Math.CopySign",
            name,
            CompareMode::Exact,
            format!("x={x}, y={y}"),
            |w| {
                w.write_u64(x.to_bits());
                w.write_u64(y.to_bits());
            },
        );
    }

    // Math::round_with_mode (全 5 モード)
    for (mode_idx, mode_name) in [
        (0u8, "to_even"),
        (1, "away_from_zero"),
        (2, "to_zero"),
        (3, "to_neg_inf"),
        (4, "to_pos_inf"),
    ] {
        for (val_name, x) in [
            ("2_5", 2.5_f64),
            ("neg_2_5", -2.5_f64),
            ("neg_0_5", -0.5_f64),
        ] {
            reg.add(
                NS,
                "System.Math.RoundWithMode",
                format!("{val_name}_{mode_name}"),
                CompareMode::Exact,
                format!("x={x}, mode={mode_name}"),
                |w| {
                    w.write_u64(x.to_bits());
                    w.write_u8(mode_idx);
                },
            );
        }
    }

    // Math::signum (Changed)
    let f64_signum_cases: &[(&str, f64, fn(&FourEnvResponses) -> Result<(), String>)] = &[
        ("pos_42", 42.0, |r| {
            verify_f64_signum(r, 1, 1.0_f64.to_bits())
        }),
        ("neg_42", -42.0, |r| {
            verify_f64_signum(r, -1, (-1.0_f64).to_bits())
        }),
        ("pos_zero", 0.0, |r| {
            verify_f64_signum(r, 0, 1.0_f64.to_bits())
        }),
        ("neg_zero", -0.0, |r| {
            verify_f64_signum(r, 0, (-1.0_f64).to_bits())
        }),
        ("pos_inf", f64::INFINITY, |r| {
            verify_f64_signum(r, 1, 1.0_f64.to_bits())
        }),
        ("neg_inf", f64::NEG_INFINITY, |r| {
            verify_f64_signum(r, -1, (-1.0_f64).to_bits())
        }),
        ("nan", f64::NAN, verify_f64_signum_nan),
    ];
    for &(name, x, verifier) in f64_signum_cases {
        reg.add_with_verifier(
            NS,
            "System.Math.Signum",
            name,
            CompareMode::Changed,
            format!("x={x:?}"),
            |w| w.write_u64(x.to_bits()),
            verifier,
        );
    }

    // Math::fract (DotrsOnly)
    let f64_fract_cases: &[(&str, f64, fn(&FourEnvResponses) -> Result<(), String>)] = &[
        ("pos_3_25", 3.25, |r| verify_f64_bits(r, 0.25_f64.to_bits())),
        ("neg_3_25", -3.25, |r| {
            verify_f64_bits(r, (-0.25_f64).to_bits())
        }),
        ("pos_inf_nan", f64::INFINITY, verify_f64_dotrs_nan),
        ("nan", f64::NAN, verify_f64_dotrs_nan),
    ];
    for &(name, x, verifier) in f64_fract_cases {
        reg.add_with_verifier(
            NS,
            "System.Math.Fract",
            name,
            CompareMode::DotrsOnly,
            format!("x={x:?}"),
            |w| w.write_u64(x.to_bits()),
            verifier,
        );
    }

    // MathF (f32) 定数
    for (name, kind) in [("pi", 0u8), ("e", 1), ("tau", 2)] {
        reg.add(
            NS,
            "System.MathF.Constants",
            format!("const_{name}"),
            CompareMode::Exact,
            format!("MathF::{name}"),
            |w| w.write_u8(kind),
        );
    }
    let dotrs_f32_consts: &[(&str, u8, fn(&FourEnvResponses) -> Result<(), String>)] = &[
        ("sqrt_2", 3, |r| {
            verify_f32_bits(r, core::f32::consts::SQRT_2.to_bits())
        }),
        ("ln_2", 4, |r| {
            verify_f32_bits(r, core::f32::consts::LN_2.to_bits())
        }),
        ("ln_10", 5, |r| {
            verify_f32_bits(r, core::f32::consts::LN_10.to_bits())
        }),
    ];
    for &(name, kind, verifier) in dotrs_f32_consts {
        reg.add_with_verifier(
            NS,
            "System.MathF.Constants",
            format!("const_{name}"),
            CompareMode::DotrsOnly,
            format!("MathF::{name}"),
            |w| w.write_u8(kind),
            verifier,
        );
    }

    // MathF (f32) 単項演算 Exact
    let f32_just_below_half: f32 = f32::from_bits(0x3EFF_FFFF);
    let f32_unary_exact: &[(&str, u8, f32)] = &[
        ("abs_neg", 0, -3.5_f32),
        ("abs_neg_zero", 0, -0.0_f32),
        ("trunc_neg_half", 1, -0.5_f32),
        ("trunc_large_pow2_23", 1, 8_388_608.0_f32),
        ("floor_neg_1_25", 2, -1.25_f32),
        ("ceil_neg_half", 3, -0.5_f32),
        ("round_2_5_even", 4, 2.5_f32),
        ("round_3_5_even", 4, 3.5_f32),
        ("round_below_half", 4, f32_just_below_half),
        ("round_away_neg_2_5", 5, -2.5_f32),
        ("sqrt_9", 6, 9.0_f32),
        ("sqrt_2", 6, 2.0_f32),
        ("sqrt_neg_zero", 6, -0.0_f32),
        ("sqrt_pos_inf", 6, f32::INFINITY),
        ("sqrt_min_subnormal", 6, f32::from_bits(1)),
    ];
    for &(name, op, x) in f32_unary_exact {
        reg.add(
            NS,
            "System.MathF.Unary",
            name,
            CompareMode::Exact,
            format!("op={op}, x={x:?} (bits=0x{:08X})", x.to_bits()),
            |w| {
                w.write_u8(op);
                w.write_u32(x.to_bits());
            },
        );
    }
    reg.add_with_verifier(
        NS,
        "System.MathF.Unary",
        "sqrt_neg_one_nan",
        CompareMode::Changed,
        "MathF::sqrt(-1.0) -> NaN",
        |w| {
            w.write_u8(6);
            w.write_u32((-1.0_f32).to_bits());
        },
        verify_f32_all_nan,
    );

    // MathF::copysign & round_with_mode
    reg.add(
        NS,
        "System.MathF.CopySign",
        "pos_from_neg_zero",
        CompareMode::Exact,
        "copysign(3.0f32, -0.0f32)",
        |w| {
            w.write_u32(3.0_f32.to_bits());
            w.write_u32((-0.0_f32).to_bits());
        },
    );
    for (mode_idx, mode_name) in [
        (0u8, "to_even"),
        (1, "away_from_zero"),
        (2, "to_zero"),
        (3, "to_neg_inf"),
        (4, "to_pos_inf"),
    ] {
        reg.add(
            NS,
            "System.MathF.RoundWithMode",
            format!("neg_2_5_{mode_name}"),
            CompareMode::Exact,
            format!("x=-2.5f32, mode={mode_name}"),
            |w| {
                w.write_u32((-2.5_f32).to_bits());
                w.write_u8(mode_idx);
            },
        );
    }

    // MathF::signum & fract
    reg.add_with_verifier(
        NS,
        "System.MathF.Signum",
        "neg_zero",
        CompareMode::Changed,
        "-0.0f32 (C# 0 vs dotrs -1.0)",
        |w| w.write_u32((-0.0_f32).to_bits()),
        |r| verify_f32_signum(r, 0, (-1.0_f32).to_bits()),
    );
    reg.add_with_verifier(
        NS,
        "System.MathF.Signum",
        "nan",
        CompareMode::Changed,
        "NaN (C# ArithmeticException vs dotrs NaN)",
        |w| w.write_u32(f32::NAN.to_bits()),
        verify_f32_signum_nan,
    );
    reg.add_with_verifier(
        NS,
        "System.MathF.Fract",
        "neg_3_25",
        CompareMode::DotrsOnly,
        "MathF::fract(-3.25f32)",
        |w| w.write_u32((-3.25_f32).to_bits()),
        |r| verify_f32_bits(r, (-0.25_f32).to_bits()),
    );
}

fn verify_f64_bits(resp: &FourEnvResponses, expected_bits: u64) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let actual = r.read_u64()?;
    r.ensure_exhausted()?;
    if actual != expected_bits {
        return Err(format!(
            "f64 ビット不一致: actual=0x{actual:016X}, expected=0x{expected_bits:016X}"
        ));
    }
    Ok(())
}

fn verify_f32_bits(resp: &FourEnvResponses, expected_bits: u32) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let actual = r.read_u32()?;
    r.ensure_exhausted()?;
    if actual != expected_bits {
        return Err(format!(
            "f32 ビット不一致: actual=0x{actual:08X}, expected=0x{expected_bits:08X}"
        ));
    }
    Ok(())
}

fn verify_f64_all_nan(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let o_bits = ro.read_u64()?;
    ro.ensure_exhausted()?;
    if !f64::from_bits(o_bits).is_nan() {
        return Err(format!(
            "[csharp] NaN を期待しましたが 0x{o_bits:016X} でした"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let d_bits = r.read_u64()?;
    r.ensure_exhausted()?;
    if !f64::from_bits(d_bits).is_nan() {
        return Err(format!(
            "[dotrs] NaN を期待しましたが 0x{d_bits:016X} でした"
        ));
    }
    Ok(())
}

fn verify_f32_all_nan(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let o_bits = ro.read_u32()?;
    ro.ensure_exhausted()?;
    if !f32::from_bits(o_bits).is_nan() {
        return Err(format!(
            "[csharp] NaN を期待しましたが 0x{o_bits:08X} でした"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let d_bits = r.read_u32()?;
    r.ensure_exhausted()?;
    if !f32::from_bits(d_bits).is_nan() {
        return Err(format!(
            "[dotrs] NaN を期待しましたが 0x{d_bits:08X} でした"
        ));
    }
    Ok(())
}

fn verify_f64_dotrs_nan(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let bits = r.read_u64()?;
    r.ensure_exhausted()?;
    if !f64::from_bits(bits).is_nan() {
        return Err(format!("[dotrs] NaN を期待しましたが 0x{bits:016X} でした"));
    }
    Ok(())
}

fn verify_f64_signum(
    resp: &FourEnvResponses,
    expected_orig: i32,
    expected_dotrs_bits: u64,
) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let o_sign = ro.read_i32()?;
    ro.ensure_exhausted()?;
    if o_sign != expected_orig {
        return Err(format!(
            "[csharp] Math.Sign 不一致: actual={o_sign}, expected={expected_orig}"
        ));
    }
    verify_f64_bits(resp, expected_dotrs_bits)
}

fn verify_f64_signum_nan(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_err_env("csharp", orig)?;
    verify_f64_dotrs_nan(resp)
}

fn verify_f32_signum(
    resp: &FourEnvResponses,
    expected_orig: i32,
    expected_dotrs_bits: u32,
) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let o_sign = ro.read_i32()?;
    ro.ensure_exhausted()?;
    if o_sign != expected_orig {
        return Err(format!(
            "[csharp] MathF.Sign 不一致: actual={o_sign}, expected={expected_orig}"
        ));
    }
    verify_f32_bits(resp, expected_dotrs_bits)
}

fn verify_f32_signum_nan(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_err_env("csharp", orig)?;
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let bits = r.read_u32()?;
    r.ensure_exhausted()?;
    if !f32::from_bits(bits).is_nan() {
        return Err(format!("[dotrs] NaN を期待しましたが 0x{bits:08X} でした"));
    }
    Ok(())
}
