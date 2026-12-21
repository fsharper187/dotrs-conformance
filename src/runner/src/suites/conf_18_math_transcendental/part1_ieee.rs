use alloc::format;

use super::NS;
use crate::engine::{CompareMode, SuiteRegistry};
use crate::ulp::{PayloadLayout, UlpCategory};

pub fn register(reg: &mut SuiteRegistry) {
    register_f64_ieee(reg);
    register_int_helpers(reg);
    register_f32_ieee(reg);
}

fn add_f64_op(
    reg: &mut SuiteRegistry,
    name: &str,
    op: u8,
    x: f64,
    y: f64,
    z: f64,
    n: i32,
    summary: &str,
) {
    reg.add_exact_ulp(
        NS,
        "System.Math.IeeeOps",
        name,
        UlpCategory::MathIeeeExact,
        PayloadLayout::F64(1),
        summary,
        |w| {
            w.write_u8(op);
            w.write_u64(x.to_bits());
            w.write_u64(y.to_bits());
            w.write_u64(z.to_bits());
            w.write_i32(n);
        },
    );
}

fn add_f32_op(
    reg: &mut SuiteRegistry,
    name: &str,
    op: u8,
    x: f32,
    y: f32,
    z: f32,
    n: i32,
    summary: &str,
) {
    reg.add_exact_ulp(
        NS,
        "System.MathF.IeeeOps",
        name,
        UlpCategory::MathFIeeeExact,
        PayloadLayout::F32(1),
        summary,
        |w| {
            w.write_u8(op);
            w.write_u32(x.to_bits());
            w.write_u32(y.to_bits());
            w.write_u32(z.to_bits());
            w.write_i32(n);
        },
    );
}

fn register_f64_ieee(reg: &mut SuiteRegistry) {
    // FMA (op=0) — 桁落ち相殺・サブノーマル・丸めタイブレーク・特殊値
    let a = 1.0_f64 + f64::from_bits(0x3E40_0000_0000_0000); // 1 + 2^-27
    let b = 1.0_f64 - f64::from_bits(0x3E40_0000_0000_0000); // 1 - 2^-27
    let f64_fma_cases: &[(&str, f64, f64, f64)] = &[
        ("fma_cancel_exact", a, b, -1.0),
        ("fma_tie_even_up", 1.0 + 1e-16, 1.0 + 1e-16, -1.0),
        (
            "fma_subnormal_add",
            f64::from_bits(1),
            0.5,
            f64::from_bits(1),
        ),
        ("fma_subnormal_prod", f64::MIN_POSITIVE, 0.5, 0.0),
        ("fma_overflow_recover", f64::MAX, 2.0, -f64::MAX),
        ("fma_neg_zero_sum", -0.0, 0.0, -0.0),
        ("fma_pos_zero_sum", -0.0, 0.0, 0.0),
        ("fma_inf_mul_zero_nan", f64::INFINITY, 0.0, 1.0),
        ("fma_nan_addend", 1.0, 2.0, f64::NAN),
        ("fma_neg_inf_add_inf", f64::NEG_INFINITY, 1.0, f64::INFINITY),
        (
            "fma_tie_half_ulp",
            1.5,
            1.5,
            f64::from_bits(0x3CA0_0000_0000_0000),
        ),
        ("fma_max_mul_one", f64::MAX, 1.0, 0.0),
    ];
    for &(name, x, y, z) in f64_fma_cases {
        add_f64_op(
            reg,
            name,
            0,
            x,
            y,
            z,
            0,
            &format!("fma({x:?}, {y:?}, {z:?})"),
        );
    }

    // BitIncrement (op=1) / BitDecrement (op=2)
    let sub_max = f64::from_bits(0x000F_FFFF_FFFF_FFFF);
    let bit_vals: &[(&str, f64)] = &[
        ("pos_zero", 0.0),
        ("neg_zero", -0.0),
        ("min_sub", f64::from_bits(1)),
        ("neg_min_sub", f64::from_bits(0x8000_0000_0000_0001)),
        ("sub_max", sub_max),
        ("min_pos", f64::MIN_POSITIVE),
        ("one", 1.0),
        ("neg_one", -1.0),
        ("max", f64::MAX),
        ("min", f64::MIN),
        ("pos_inf", f64::INFINITY),
        ("neg_inf", f64::NEG_INFINITY),
        ("nan", f64::NAN),
    ];
    for &(tag, x) in bit_vals {
        add_f64_op(
            reg,
            &format!("bit_inc_{tag}"),
            1,
            x,
            0.0,
            0.0,
            0,
            &format!("bit_increment({x:?})"),
        );
        add_f64_op(
            reg,
            &format!("bit_dec_{tag}"),
            2,
            x,
            0.0,
            0.0,
            0,
            &format!("bit_decrement({x:?})"),
        );
    }

    // ILogB
    let ilogb_vals: &[(&str, f64)] = &[
        ("pos_zero", 0.0),
        ("neg_zero", -0.0),
        ("min_sub", f64::from_bits(1)),
        ("sub_max", sub_max),
        ("min_pos", f64::MIN_POSITIVE),
        ("one", 1.0),
        ("neg_eight", -8.0),
        ("max", f64::MAX),
        ("pos_inf", f64::INFINITY),
        ("neg_inf", f64::NEG_INFINITY),
        ("nan", f64::NAN),
    ];
    for &(tag, x) in ilogb_vals {
        reg.add_exact_ulp(
            NS,
            "System.Math.ILogB",
            format!("ilogb_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::RawExact,
            format!("ilog_b({x:?})"),
            |w| w.write_u64(x.to_bits()),
        );
    }

    // ScaleB (op=3)
    let scaleb_cases: &[(&str, f64, i32)] = &[
        ("scaleb_normal", 1.5, 10),
        ("scaleb_overflow", 1.0, 2000),
        ("scaleb_underflow_pos", 1.0, -2000),
        ("scaleb_underflow_neg", -1.0, -2000),
        ("scaleb_to_subnormal", 1.0, -1074),
        ("scaleb_sub_to_normal", f64::from_bits(1), 1074),
        ("scaleb_neg_zero", -0.0, 5),
        ("scaleb_inf", f64::INFINITY, -100),
        ("scaleb_nan", f64::NAN, 3),
    ];
    for &(name, x, n) in scaleb_cases {
        add_f64_op(
            reg,
            name,
            3,
            x,
            0.0,
            0.0,
            n,
            &format!("scale_b({x:?}, {n})"),
        );
    }

    // CopySign (op=4)
    for &(name, x, y) in &[
        ("copysign_pos_to_neg_zero", 3.5, -0.0),
        ("copysign_neg_to_pos_zero", -3.5, 0.0),
        ("copysign_zero_to_neg", 0.0, -1.0),
    ] {
        add_f64_op(
            reg,
            name,
            4,
            x,
            y,
            0.0,
            0,
            &format!("copy_sign({x:?}, {y:?})"),
        );
    }

    // IEEERemainder (op=5)
    let rem_cases: &[(&str, f64, f64)] = &[
        ("rem_tie_3_2", 3.0, 2.0),
        ("rem_tie_5_2", 5.0, 2.0),
        ("rem_tie_neg_3_2", -3.0, 2.0),
        ("rem_neg_zero_5", -0.0, 5.0),
        ("rem_div_zero_nan", 1.0, 0.0),
        ("rem_inf_nan", f64::INFINITY, 2.0),
        ("rem_by_inf", 2.5, f64::INFINITY),
        ("rem_frac", 10.5, 3.0),
        ("rem_subnormal", 1.0, f64::MIN_POSITIVE),
    ];
    for &(name, x, y) in rem_cases {
        add_f64_op(
            reg,
            name,
            5,
            x,
            y,
            0.0,
            0,
            &format!("ieee_remainder({x:?}, {y:?})"),
        );
    }

    // Min / Max / MinMagnitude / MaxMagnitude (op=6..=9)
    let minmax_pairs: &[(&str, f64, f64)] = &[
        ("neg_pos_zero", -0.0, 0.0),
        ("pos_neg_zero", 0.0, -0.0),
        ("nan_left", f64::NAN, 1.0),
        ("nan_right", 1.0, f64::NAN),
        ("tie_mag", -3.5, 3.5),
        ("diff_mag", -5.0, 2.0),
    ];
    for &(tag, x, y) in minmax_pairs {
        add_f64_op(
            reg,
            &format!("min_{tag}"),
            6,
            x,
            y,
            0.0,
            0,
            &format!("min({x:?}, {y:?})"),
        );
        add_f64_op(
            reg,
            &format!("max_{tag}"),
            7,
            x,
            y,
            0.0,
            0,
            &format!("max({x:?}, {y:?})"),
        );
        add_f64_op(
            reg,
            &format!("min_mag_{tag}"),
            8,
            x,
            y,
            0.0,
            0,
            &format!("min_magnitude({x:?}, {y:?})"),
        );
        add_f64_op(
            reg,
            &format!("max_mag_{tag}"),
            9,
            x,
            y,
            0.0,
            0,
            &format!("max_magnitude({x:?}, {y:?})"),
        );
    }

    // Clamp (op=10)
    add_f64_op(reg, "clamp_in", 10, 5.0, 1.0, 10.0, 0, "clamp(5, 1, 10)");
    add_f64_op(reg, "clamp_low", 10, -2.0, 1.0, 10.0, 0, "clamp(-2, 1, 10)");
    add_f64_op(
        reg,
        "clamp_high",
        10,
        15.0,
        1.0,
        10.0,
        0,
        "clamp(15, 1, 10)",
    );
    add_f64_op(
        reg,
        "clamp_neg_zero",
        10,
        -0.0,
        -0.0,
        0.0,
        0,
        "clamp(-0.0, -0.0, +0.0)",
    );
    reg.add(
        NS,
        "System.Math.IeeeOps",
        "clamp_err_min_gt_max",
        CompareMode::Error,
        "clamp(5.0, 10.0, 1.0) -> Error",
        |w| {
            w.write_u8(10);
            w.write_u64(5.0_f64.to_bits());
            w.write_u64(10.0_f64.to_bits());
            w.write_u64(1.0_f64.to_bits());
            w.write_i32(0);
        },
    );
}

fn register_int_helpers(reg: &mut SuiteRegistry) {
    let i32_cases: &[(&str, i32, i32)] = &[
        ("pp", 17, 5),
        ("np", -17, 5),
        ("pn", 17, -5),
        ("nn", -17, -5),
    ];
    for &(tag, a, b) in i32_cases {
        reg.add_exact_ulp(
            NS,
            "System.Math.IntHelpers",
            format!("div_rem_i32_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::RawExact,
            format!("div_rem_i32({a}, {b})"),
            |w| {
                w.write_u8(0);
                w.write_i32(a);
                w.write_i32(b);
            },
        );
    }
    for &(tag, a, b) in &[("div_zero", 10, 0), ("overflow", i32::MIN, -1)] {
        reg.add(
            NS,
            "System.Math.IntHelpers",
            format!("div_rem_i32_err_{tag}"),
            CompareMode::Error,
            format!("div_rem_i32({a}, {b}) -> Error"),
            |w| {
                w.write_u8(0);
                w.write_i32(a);
                w.write_i32(b);
            },
        );
    }

    for &(tag, a, b) in &[
        ("pp", 1_000_000_007_i64, 123_456_i64),
        ("np", -1_000_000_007_i64, 123_456_i64),
        ("pn", 1_000_000_007_i64, -123_456_i64),
        ("nn", -1_000_000_007_i64, -123_456_i64),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Math.IntHelpers",
            format!("div_rem_i64_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::RawExact,
            format!("div_rem_i64({a}, {b})"),
            |w| {
                w.write_u8(1);
                w.write_i64(a);
                w.write_i64(b);
            },
        );
    }
    for &(tag, a, b) in &[("div_zero", 10_i64, 0_i64), ("overflow", i64::MIN, -1)] {
        reg.add(
            NS,
            "System.Math.IntHelpers",
            format!("div_rem_i64_err_{tag}"),
            CompareMode::Error,
            format!("div_rem_i64({a}, {b}) -> Error"),
            |w| {
                w.write_u8(1);
                w.write_i64(a);
                w.write_i64(b);
            },
        );
    }

    for &(tag, a, b) in &[
        ("pp", 123456789012345678901_i128, 9876543210_i128),
        ("np", -123456789012345678901_i128, 9876543210_i128),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Math.IntHelpers",
            format!("div_rem_i128_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::RawExact,
            format!("div_rem_i128({a}, {b})"),
            |w| {
                w.write_u8(2);
                w.write_i128(a);
                w.write_i128(b);
            },
        );
    }
    reg.add(
        NS,
        "System.Math.IntHelpers",
        "div_rem_i128_err_overflow",
        CompareMode::Error,
        "div_rem_i128(MIN, -1) -> Error",
        |w| {
            w.write_u8(2);
            w.write_i128(i128::MIN);
            w.write_i128(-1);
        },
    );

    for &(tag, a, b) in &[
        ("min_min", i64::MIN, i64::MIN),
        ("max_min", i64::MAX, i64::MIN),
        ("max_max", i64::MAX, i64::MAX),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Math.IntHelpers",
            format!("big_mul_i64_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::RawExact,
            format!("big_mul({a}, {b})"),
            |w| {
                w.write_u8(3);
                w.write_i64(a);
                w.write_i64(b);
            },
        );
    }
    for &(tag, a, b) in &[
        ("max_max", u64::MAX, u64::MAX),
        ("mid_zero", 0x1234_5678_9ABC_DEF0_u64, 0),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Math.IntHelpers",
            format!("big_mul_u64_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::RawExact,
            format!("big_mul_u64({a}, {b})"),
            |w| {
                w.write_u8(4);
                w.write_u64(a);
                w.write_u64(b);
            },
        );
    }
}

fn register_f32_ieee(reg: &mut SuiteRegistry) {
    let a = 1.0_f32 + f32::from_bits(0x3980_0000); // 1 + 2^-12
    let b = 1.0_f32 - f32::from_bits(0x3980_0000); // 1 - 2^-12
    for &(name, x, y, z) in &[
        ("fma_cancel_exact", a, b, -1.0_f32),
        (
            "fma_subnormal",
            f32::from_bits(1),
            0.5_f32,
            f32::from_bits(1),
        ),
        ("fma_overflow_recover", f32::MAX, 2.0_f32, -f32::MAX),
        ("fma_neg_zero", -0.0_f32, 0.0_f32, -0.0_f32),
        ("fma_inf_zero_nan", f32::INFINITY, 0.0_f32, 1.0_f32),
    ] {
        add_f32_op(
            reg,
            name,
            0,
            x,
            y,
            z,
            0,
            &format!("fma_f32({x:?}, {y:?}, {z:?})"),
        );
    }

    let sub_max = f32::from_bits(0x007F_FFFF);
    for &(tag, x) in &[
        ("pos_zero", 0.0_f32),
        ("neg_zero", -0.0_f32),
        ("min_sub", f32::from_bits(1)),
        ("sub_max", sub_max),
        ("min_pos", f32::MIN_POSITIVE),
        ("max", f32::MAX),
        ("pos_inf", f32::INFINITY),
        ("neg_inf", f32::NEG_INFINITY),
        ("nan", f32::NAN),
    ] {
        add_f32_op(
            reg,
            &format!("bit_inc_{tag}"),
            1,
            x,
            0.0,
            0.0,
            0,
            &format!("bit_inc({x:?})"),
        );
        add_f32_op(
            reg,
            &format!("bit_dec_{tag}"),
            2,
            x,
            0.0,
            0.0,
            0,
            &format!("bit_dec({x:?})"),
        );
        reg.add_exact_ulp(
            NS,
            "System.MathF.ILogB",
            format!("ilogb_{tag}"),
            UlpCategory::MathFIeeeExact,
            PayloadLayout::RawExact,
            format!("ilog_b({x:?})"),
            |w| w.write_u32(x.to_bits()),
        );
    }

    for &(name, x, n) in &[
        ("scaleb_overflow", 1.0_f32, 200),
        ("scaleb_to_subnormal", 1.0_f32, -149),
        ("scaleb_sub_to_normal", f32::from_bits(1), 149),
        ("scaleb_neg_underflow", -1.0_f32, -300),
    ] {
        add_f32_op(
            reg,
            name,
            3,
            x,
            0.0,
            0.0,
            n,
            &format!("scale_b({x:?}, {n})"),
        );
    }

    add_f32_op(
        reg,
        "copysign_neg_zero",
        4,
        2.5_f32,
        -0.0_f32,
        0.0,
        0,
        "copy_sign(2.5f, -0.0f)",
    );
    add_f32_op(
        reg,
        "rem_tie_3_2",
        5,
        3.0_f32,
        2.0_f32,
        0.0,
        0,
        "ieee_remainder(3f, 2f)",
    );
    add_f32_op(
        reg,
        "rem_neg_zero",
        5,
        -0.0_f32,
        4.0_f32,
        0.0,
        0,
        "ieee_remainder(-0.0f, 4f)",
    );
    add_f32_op(
        reg,
        "rem_div_zero_nan",
        5,
        1.0_f32,
        0.0_f32,
        0.0,
        0,
        "ieee_remainder(1f, 0f)",
    );
    add_f32_op(
        reg,
        "min_neg_pos_zero",
        6,
        -0.0_f32,
        0.0_f32,
        0.0,
        0,
        "min(-0.0f, +0.0f)",
    );
    add_f32_op(
        reg,
        "max_neg_pos_zero",
        7,
        -0.0_f32,
        0.0_f32,
        0.0,
        0,
        "max(-0.0f, +0.0f)",
    );
    add_f32_op(
        reg,
        "min_mag_tie",
        8,
        -3.0_f32,
        3.0_f32,
        0.0,
        0,
        "min_magnitude(-3f, 3f)",
    );
    add_f32_op(
        reg,
        "max_mag_tie",
        9,
        -3.0_f32,
        3.0_f32,
        0.0,
        0,
        "max_magnitude(-3f, 3f)",
    );
    add_f32_op(
        reg,
        "clamp_in",
        10,
        5.0_f32,
        1.0_f32,
        10.0_f32,
        0,
        "clamp(5f, 1f, 10f)",
    );
    reg.add(
        NS,
        "System.MathF.IeeeOps",
        "clamp_err_min_gt_max",
        CompareMode::Error,
        "clamp(5f, 10f, 1f) -> Error",
        |w| {
            w.write_u8(10);
            w.write_u32(5.0_f32.to_bits());
            w.write_u32(10.0_f32.to_bits());
            w.write_u32(1.0_f32.to_bits());
            w.write_i32(0);
        },
    );
}
