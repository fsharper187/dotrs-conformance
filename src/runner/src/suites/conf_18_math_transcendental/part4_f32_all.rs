use alloc::format;

use super::NS;
use crate::engine::SuiteRegistry;
use crate::ulp::{PayloadLayout, UlpCategory, UlpSpec};

const TRANS_F32: UlpSpec = UlpSpec {
    category: UlpCategory::MathFF32Trans,
    layout: PayloadLayout::F32(1),
    max_ulp: 1,
    allow_zero_cancel: false,
};

const SINCOS_F32: UlpSpec = UlpSpec {
    category: UlpCategory::MathFF32Trans,
    layout: PayloadLayout::F32(2),
    max_ulp: 1,
    allow_zero_cancel: false,
};

const COMP_F32: UlpSpec = UlpSpec {
    category: UlpCategory::MathFF32Composite,
    layout: PayloadLayout::F32(1),
    max_ulp: 4,
    allow_zero_cancel: false,
};

pub fn register(reg: &mut SuiteRegistry) {
    // 全 24 単一超越関数の代表値 (<= 1 ULP)
    let f32_cases: &[(&str, u8, f32)] = &[
        ("sin_0_7", 0, 0.7),
        ("sin_neg_2_5", 0, -2.5),
        ("sin_large_1e10", 0, 1.0e10),
        ("sin_large_1e25", 0, 1.0e25),
        ("sin_large_1e38", 0, 1.0e38),
        ("cos_0_7", 1, 0.7),
        ("cos_large_1e10", 1, 1.0e10),
        ("cos_large_1e25", 1, 1.0e25),
        ("cos_large_1e38", 1, 1.0e38),
        ("tan_0_7", 2, 0.7),
        ("tan_large_1e10", 2, 1.0e10),
        ("tan_large_1e25", 2, 1.0e25),
        ("tan_large_1e38", 2, 1.0e38),
        ("sin_pi_0_25", 3, 0.25),
        ("sin_pi_neg_0_375", 3, -0.375),
        ("cos_pi_0_25", 4, 0.25),
        ("cos_pi_0_5", 4, 0.5),
        ("tan_pi_0_125", 5, 0.125),
        ("asin_0_5", 6, 0.5),
        ("asin_neg_0_9", 6, -0.9),
        ("acos_0_5", 7, 0.5),
        ("acos_neg_0_75", 7, -0.75),
        ("atan_1_5", 8, 1.5),
        ("atan_neg_100", 8, -100.0),
        ("exp_1_5", 9, 1.5),
        ("exp_neg_20", 9, -20.0),
        ("exp2_3_3", 10, 3.3),
        ("exp10_2_5", 11, 2.5),
        ("expm1_tiny", 12, 1.0e-5),
        ("expm1_neg_tiny", 12, -1.0e-5),
        ("ln_2_5", 13, 2.5),
        ("ln_subnormal", 13, 1.0e-40),
        ("ln1p_tiny", 14, 1.0e-5),
        ("ln1p_neg_half", 14, -0.5),
        ("log2_3", 15, 3.0),
        ("log10_3_5", 16, 3.5),
        ("cbrt_2", 17, 2.0),
        ("cbrt_neg_27", 17, -27.0),
        ("sinh_1_5", 18, 1.5),
        ("sinh_89", 18, 89.0),
        ("sinh_neg_89", 18, -89.0),
        ("sinh_89_3", 18, 89.3),
        ("cosh_1_5", 19, 1.5),
        ("cosh_89", 19, 89.0),
        ("cosh_neg_89", 19, -89.0),
        ("cosh_89_3", 19, 89.3),
        ("tanh_1_5", 20, 1.5),
        ("asinh_2_5", 21, 2.5),
        ("asinh_huge", 21, 1.0e20),
        ("acosh_1_01", 22, 1.01),
        ("acosh_huge", 22, 1.0e20),
        ("atanh_0_5", 23, 0.5),
    ];
    for &(name, op, x) in f32_cases {
        reg.add_ulp(
            NS,
            "System.MathF.TransUnary",
            name,
            TRANS_F32,
            format!("op={op}, x={x:?}f32"),
            |w| {
                w.write_u8(op);
                w.write_u32(x.to_bits());
            },
        );
    }

    // SinCos (<= 1 ULP)
    for &(tag, x) in &[
        ("0_7", 0.7_f32),
        ("neg_2_5", -2.5_f32),
        ("large_1e10", 1.0e10_f32),
        ("large_1e25", 1.0e25_f32),
        ("large_1e38", 1.0e38_f32),
    ] {
        reg.add_ulp(
            NS,
            "System.MathF.SinCos",
            format!("sincos_{tag}"),
            SINCOS_F32,
            format!("sin_cos({x:?}f32)"),
            |w| w.write_u32(x.to_bits()),
        );
    }

    // ±0.0f 符号保持・飽和・特殊値 (0 ULP 厳密)
    let f32_exact: &[(&str, u8, f32)] = &[
        ("sin_neg_zero", 0, -0.0),
        ("tan_neg_zero", 2, -0.0),
        ("sin_pi_neg_zero", 3, -0.0),
        ("tan_pi_neg_zero", 5, -0.0),
        ("asin_neg_zero", 6, -0.0),
        ("asin_oob_nan", 6, 1.01),
        ("atan_neg_zero", 8, -0.0),
        ("expm1_neg_zero", 12, -0.0),
        ("ln1p_neg_zero", 14, -0.0),
        ("ln1p_neg_one", 14, -1.0),
        ("cbrt_neg_zero", 17, -0.0),
        ("sinh_neg_zero", 18, -0.0),
        ("sinh_90_inf", 18, 90.0),
        ("cosh_90_inf", 19, 90.0),
        ("tanh_neg_zero", 20, -0.0),
        ("asinh_neg_zero", 21, -0.0),
        ("acosh_oob_nan", 22, 0.5),
        ("atanh_neg_zero", 23, -0.0),
        ("atanh_one_inf", 23, 1.0),
    ];
    for &(name, op, x) in f32_exact {
        reg.add_exact_ulp(
            NS,
            "System.MathF.TransUnary",
            name,
            UlpCategory::MathFIeeeExact,
            PayloadLayout::F32(1),
            format!("op={op}, x={x:?}f32"),
            |w| {
                w.write_u8(op);
                w.write_u32(x.to_bits());
            },
        );
    }

    // 2 引数関数: atan2 (0), log_with_base (1), pow (2), hypot (3)
    for &(tag, x, y) in &[("q1", 3.0_f32, 4.0_f32), ("q3", -3.0_f32, -4.0_f32)] {
        reg.add_ulp(
            NS,
            "System.MathF.TransBinary",
            format!("atan2_{tag}"),
            TRANS_F32,
            format!("atan2({x:?}f, {y:?}f)"),
            |w| {
                w.write_u8(0);
                w.write_u32(x.to_bits());
                w.write_u32(y.to_bits());
            },
        );
    }
    reg.add_exact_ulp(
        NS,
        "System.MathF.TransBinary",
        "atan2_nz_neg1",
        UlpCategory::MathFIeeeExact,
        PayloadLayout::F32(1),
        "atan2(-0.0f, -1.0f)",
        |w| {
            w.write_u8(0);
            w.write_u32((-0.0_f32).to_bits());
            w.write_u32((-1.0_f32).to_bits());
        },
    );

    reg.add_ulp(
        NS,
        "System.MathF.TransBinary",
        "logbase_100_3",
        COMP_F32,
        "log_with_base(100f, 3f)",
        |w| {
            w.write_u8(1);
            w.write_u32(100.0_f32.to_bits());
            w.write_u32(3.0_f32.to_bits());
        },
    );
    reg.add_exact_ulp(
        NS,
        "System.MathF.TransBinary",
        "logbase_base_1_nan",
        UlpCategory::MathFIeeeExact,
        PayloadLayout::F32(1),
        "log_with_base(10f, 1f) -> NaN",
        |w| {
            w.write_u8(1);
            w.write_u32(10.0_f32.to_bits());
            w.write_u32(1.0_f32.to_bits());
        },
    );

    reg.add_ulp(
        NS,
        "System.MathF.TransBinary",
        "pow_2_5_3_7",
        COMP_F32,
        "pow(2.5f, 3.7f)",
        |w| {
            w.write_u8(2);
            w.write_u32(2.5_f32.to_bits());
            w.write_u32(3.7_f32.to_bits());
        },
    );
    for &(tag, x, y) in &[
        ("1_nan", 1.0_f32, f32::NAN),
        ("nan_n0", f32::NAN, -0.0_f32),
        ("neg2_odd_3", -2.0_f32, 3.0_f32),
        ("n0_neg_odd", -0.0_f32, -3.0_f32),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.MathF.TransBinary",
            format!("pow_spec_{tag}"),
            UlpCategory::MathFIeeeExact,
            PayloadLayout::F32(1),
            format!("pow({x:?}f, {y:?}f)"),
            |w| {
                w.write_u8(2);
                w.write_u32(x.to_bits());
                w.write_u32(y.to_bits());
            },
        );
    }

    for &(tag, x, y) in &[
        ("3_4", 3.0_f32, 4.0_f32),
        ("1e38", 1.0e38_f32, 1.0e38_f32),
        ("1e_neg42", 1.0e-42_f32, 1.0e-42_f32),
    ] {
        reg.add_ulp(
            NS,
            "System.MathF.TransBinary",
            format!("hypot_{tag}"),
            TRANS_F32,
            format!("hypot({x:?}f, {y:?}f)"),
            |w| {
                w.write_u8(3);
                w.write_u32(x.to_bits());
                w.write_u32(y.to_bits());
            },
        );
    }
    reg.add_exact_ulp(
        NS,
        "System.MathF.TransBinary",
        "hypot_inf_nan",
        UlpCategory::MathFIeeeExact,
        PayloadLayout::F32(1),
        "hypot(+inf, NaN) -> +inf",
        |w| {
            w.write_u8(3);
            w.write_u32(f32::INFINITY.to_bits());
            w.write_u32(f32::NAN.to_bits());
        },
    );
}
