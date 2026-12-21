use alloc::format;

use super::NS;
use crate::engine::SuiteRegistry;
use crate::ulp::{PayloadLayout, UlpCategory, UlpSpec};

const TRANS_SPEC: UlpSpec = UlpSpec {
    category: UlpCategory::MathF64Trans,
    layout: PayloadLayout::F64(1),
    max_ulp: 2,
    allow_zero_cancel: false,
};

const SINCOS_SPEC: UlpSpec = UlpSpec {
    category: UlpCategory::MathF64Trans,
    layout: PayloadLayout::F64(2),
    max_ulp: 2,
    allow_zero_cancel: false,
};

pub fn register(reg: &mut SuiteRegistry) {
    // 通常・全象限代表角
    let angles: &[(&str, f64)] = &[
        ("0_1", 0.1),
        ("neg_0_1", -0.1),
        ("pi_6", core::f64::consts::FRAC_PI_6),
        ("pi_4", core::f64::consts::FRAC_PI_4),
        ("pi_3", core::f64::consts::FRAC_PI_3),
        ("pi_2", core::f64::consts::FRAC_PI_2),
        ("neg_pi_2", -core::f64::consts::FRAC_PI_2),
        ("2_5", 2.5),
        ("neg_4_0", -4.0),
        ("5_5", 5.5),
    ];
    for &(tag, x) in angles {
        add_unary_ulp(reg, &format!("sin_{tag}"), 0, x, &format!("sin({x:?})"));
        add_unary_ulp(reg, &format!("cos_{tag}"), 1, x, &format!("cos({x:?})"));
        add_unary_ulp(reg, &format!("tan_{tag}"), 2, x, &format!("tan({x:?})"));
        reg.add_ulp(
            NS,
            "System.Math.SinCos",
            format!("sincos_{tag}"),
            SINCOS_SPEC,
            format!("sin_cos({x:?})"),
            |w| w.write_u64(x.to_bits()),
        );
    }

    // Payne-Hanek 大引数（2^20 以上を含む）
    let large_args: &[(&str, f64)] = &[
        ("1e7", 1.0e7),
        ("1e12", 1.0e12),
        ("1e20", 1.0e20),
        ("1e50", 1.0e50),
        ("1e150", 1.0e150),
        ("1e300", 1.0e300),
        ("neg_1e200", -1.0e200),
        ("f64_max", f64::MAX),
    ];
    for &(tag, x) in large_args {
        add_unary_ulp(
            reg,
            &format!("sin_large_{tag}"),
            0,
            x,
            &format!("sin({x:?})"),
        );
        add_unary_ulp(
            reg,
            &format!("cos_large_{tag}"),
            1,
            x,
            &format!("cos({x:?})"),
        );
        add_unary_ulp(
            reg,
            &format!("tan_large_{tag}"),
            2,
            x,
            &format!("tan({x:?})"),
        );
        reg.add_ulp(
            NS,
            "System.Math.SinCos",
            format!("sincos_large_{tag}"),
            SINCOS_SPEC,
            format!("sin_cos({x:?})"),
            |w| w.write_u64(x.to_bits()),
        );
    }

    // sin_pi / cos_pi / tan_pi
    let pi_turns: &[(&str, f64)] = &[
        ("0_125", 0.125),
        ("0_25", 0.25),
        ("neg_0_375", -0.375),
        ("0_5", 0.5),
        ("neg_0_5", -0.5),
        ("1_0", 1.0),
        ("neg_1_0", -1.0),
        ("1_5", 1.5),
        ("2_0", 2.0),
        ("large_half", 1.0e15 + 0.5),
    ];
    for &(tag, x) in pi_turns {
        add_unary_ulp(
            reg,
            &format!("sin_pi_{tag}"),
            3,
            x,
            &format!("sin_pi({x:?})"),
        );
        add_unary_ulp(
            reg,
            &format!("cos_pi_{tag}"),
            4,
            x,
            &format!("cos_pi({x:?})"),
        );
        add_unary_ulp(
            reg,
            &format!("tan_pi_{tag}"),
            5,
            x,
            &format!("tan_pi({x:?})"),
        );
    }

    // 逆三角 asin / acos / atan
    for &(tag, x) in &[
        ("neg_0_9", -0.9),
        ("neg_0_5", -0.5),
        ("0_25", 0.25),
        ("0_75", 0.75),
        ("1_0", 1.0),
        ("neg_1_0", -1.0),
    ] {
        add_unary_ulp(reg, &format!("asin_{tag}"), 6, x, &format!("asin({x:?})"));
        add_unary_ulp(reg, &format!("acos_{tag}"), 7, x, &format!("acos({x:?})"));
    }
    for &(tag, x) in &[
        ("neg_100", -100.0),
        ("neg_1_5", -1.5),
        ("0_2", 0.2),
        ("1_0", 1.0),
        ("3_5", 3.5),
        ("1e20", 1.0e20),
    ] {
        add_unary_ulp(reg, &format!("atan_{tag}"), 8, x, &format!("atan({x:?})"));
    }

    // ±0.0 符号保持・非有限・定義域外（すべて 0 ULP 厳密検証）
    let exact_specials: &[(&str, u8, f64)] = &[
        ("sin_pos_zero", 0, 0.0),
        ("sin_neg_zero", 0, -0.0),
        ("sin_inf_nan", 0, f64::INFINITY),
        ("cos_pos_zero", 1, 0.0),
        ("cos_neg_inf_nan", 1, f64::NEG_INFINITY),
        ("tan_pos_zero", 2, 0.0),
        ("tan_neg_zero", 2, -0.0),
        ("tan_inf_nan", 2, f64::INFINITY),
        ("sin_pi_pos_zero", 3, 0.0),
        ("sin_pi_neg_zero", 3, -0.0),
        ("sin_pi_inf_nan", 3, f64::INFINITY),
        ("cos_pi_pos_zero", 4, 0.0),
        ("tan_pi_pos_zero", 5, 0.0),
        ("tan_pi_neg_zero", 5, -0.0),
        ("asin_pos_zero", 6, 0.0),
        ("asin_neg_zero", 6, -0.0),
        ("asin_oob_pos", 6, 1.000_000_1),
        ("asin_oob_neg", 6, -1.000_000_1),
        ("acos_oob_pos", 7, 1.000_000_1),
        ("acos_one", 7, 1.0),
        ("atan_pos_zero", 8, 0.0),
        ("atan_neg_zero", 8, -0.0),
        ("atan_pos_inf", 8, f64::INFINITY),
        ("atan_neg_inf", 8, f64::NEG_INFINITY),
    ];
    for &(name, op, x) in exact_specials {
        reg.add_exact_ulp(
            NS,
            "System.Math.TrigUnary",
            name,
            UlpCategory::MathIeeeExact,
            PayloadLayout::F64(1),
            format!("op={op}, x={x:?}"),
            |w| {
                w.write_u8(op);
                w.write_u64(x.to_bits());
            },
        );
    }

    // Atan2 特殊値 (0 ULP) ＆ 一般・極大極小比 (<= 2 ULP)
    let atan2_exact: &[(&str, f64, f64)] = &[
        ("pz_pz", 0.0, 0.0),
        ("nz_pz", -0.0, 0.0),
        ("pz_nz", 0.0, -0.0),
        ("nz_nz", -0.0, -0.0),
        ("pz_neg1", 0.0, -1.0),
        ("nz_neg1", -0.0, -1.0),
        ("pos_pz", 1.0, 0.0),
        ("neg_pz", -1.0, 0.0),
        ("pinf_pinf", f64::INFINITY, f64::INFINITY),
        ("pinf_ninf", f64::INFINITY, f64::NEG_INFINITY),
        ("ninf_pinf", f64::NEG_INFINITY, f64::INFINITY),
        ("ninf_ninf", f64::NEG_INFINITY, f64::NEG_INFINITY),
        ("nan_x", f64::NAN, 1.0),
    ];
    for &(tag, y, x) in atan2_exact {
        reg.add_exact_ulp(
            NS,
            "System.Math.Atan2",
            format!("atan2_spec_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::F64(1),
            format!("atan2({y:?}, {x:?})"),
            |w| {
                w.write_u64(y.to_bits());
                w.write_u64(x.to_bits());
            },
        );
    }
    for &(tag, y, x) in &[
        ("q1", 3.0_f64, 4.0_f64),
        ("q2", 3.0, -4.0),
        ("q3", -3.0, -4.0),
        ("q4", -3.0, 4.0),
        ("huge_tiny", 1.0e300, 1.0e-300),
        ("tiny_huge", 1.0e-300, 1.0e300),
    ] {
        reg.add_ulp(
            NS,
            "System.Math.Atan2",
            format!("atan2_{tag}"),
            TRANS_SPEC,
            format!("atan2({y:?}, {x:?})"),
            |w| {
                w.write_u64(y.to_bits());
                w.write_u64(x.to_bits());
            },
        );
    }
}

fn add_unary_ulp(reg: &mut SuiteRegistry, name: &str, op: u8, x: f64, summary: &str) {
    reg.add_ulp(
        NS,
        "System.Math.TrigUnary",
        name,
        TRANS_SPEC,
        summary,
        |w| {
            w.write_u8(op);
            w.write_u64(x.to_bits());
        },
    );
}
