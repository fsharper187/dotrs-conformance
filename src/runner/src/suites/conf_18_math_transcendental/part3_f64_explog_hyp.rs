use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use super::NS;
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry, VerifyFn};
use crate::ulp::{PayloadLayout, UlpCategory, UlpSpec, f64_ulp_distance};

const TRANS_SPEC: UlpSpec = UlpSpec {
    category: UlpCategory::MathF64Trans,
    layout: PayloadLayout::F64(1),
    max_ulp: 2,
    allow_zero_cancel: false,
};

const COMP_SPEC: UlpSpec = UlpSpec {
    category: UlpCategory::MathF64Composite,
    layout: PayloadLayout::F64(1),
    max_ulp: 4,
    allow_zero_cancel: false,
};

pub fn register(reg: &mut SuiteRegistry) {
    // 単一超越関数一般値 (<= 2 ULP)
    let unary_ulp_cases: &[(&str, u8, f64)] = &[
        ("exp_neg_2_5", 0, -2.5),
        ("exp_0_7", 0, 0.7),
        ("exp_100", 0, 100.0),
        ("exp_neg_700", 0, -700.0),
        ("exp2_frac_pos", 1, 3.3),
        ("exp2_frac_neg", 1, -10.75),
        ("exp10_frac", 2, 2.5),
        ("exp10_neg", 2, -5.25),
        ("expm1_mid", 3, 0.5),
        ("expm1_large", 3, 5.0),
        ("ln_e_approx", 4, 2.718_281_828_459_045),
        ("ln_subnormal", 4, 1.0e-310),
        ("ln_huge", 4, 1.0e300),
        ("ln1p_half", 5, 0.5),
        ("ln1p_neg_half", 5, -0.5),
        ("log2_3", 6, 3.0),
        ("log2_subnormal", 6, 1.0e-315),
        ("log10_3_5", 7, 3.5),
        ("log10_huge", 7, 1.23e250),
        ("cbrt_pos", 8, 2.0),
        ("cbrt_neg_27", 8, -27.0),
        ("cbrt_subnormal", 8, f64::from_bits(1)),
        ("sinh_tiny", 9, 1.0e-10),
        ("sinh_mid", 9, 2.5),
        ("sinh_neg_mid", 9, -2.5),
        ("sinh_710", 9, 710.0),
        ("sinh_neg_710", 9, -710.0),
        ("sinh_710_4", 9, 710.4),
        ("cosh_mid", 10, 2.5),
        ("cosh_710", 10, 710.0),
        ("cosh_neg_710", 10, -710.0),
        ("cosh_710_4", 10, 710.4),
        ("tanh_tiny", 11, 1.0e-10),
        ("tanh_1_5", 11, 1.5),
        ("tanh_neg_1_5", 11, -1.5),
        ("asinh_tiny", 12, 1.0e-10),
        ("asinh_mid", 12, 1.5),
        ("asinh_huge", 12, 1.0e150),
        ("acosh_near_1", 13, 1.000_1),
        ("acosh_mid", 13, 3.5),
        ("acosh_huge", 13, 1.0e150),
        ("atanh_tiny", 14, 1.0e-10),
        ("atanh_half", 14, 0.5),
        ("atanh_neg_0_9", 14, -0.9),
    ];
    for &(name, op, x) in unary_ulp_cases {
        reg.add_ulp(
            NS,
            "System.Math.ExpLogHypUnary",
            name,
            TRANS_SPEC,
            format!("op={op}, x={x:?}"),
            |w| {
                w.write_u8(op);
                w.write_u64(x.to_bits());
            },
        );
    }

    // 厳密 0 ULP 特殊値・整数べき・負ゼロ符号保持
    let unary_exact_cases: &[(&str, u8, f64)] = &[
        ("exp_zero", 0, 0.0),
        ("exp_overflow", 0, 711.0),
        ("exp_neg_inf", 0, f64::NEG_INFINITY),
        ("exp2_int_10", 1, 10.0),
        ("exp2_int_neg_1022", 1, -1022.0),
        ("exp10_int_12", 2, 12.0),
        ("expm1_pos_zero", 3, 0.0),
        ("ln_zero", 4, 0.0),
        ("ln_neg_nan", 4, -1.0),
        ("ln_one", 4, 1.0),
        ("ln1p_pos_zero", 5, 0.0),
        ("ln1p_neg_one", 5, -1.0),
        ("ln1p_oob_nan", 5, -1.5),
        ("log2_pow2_50", 6, 1_125_899_906_842_624.0),
        ("log10_1000", 7, 1000.0),
        ("cbrt_pos_zero", 8, 0.0),
        ("cbrt_neg_zero", 8, -0.0),
        ("cbrt_neg_inf", 8, f64::NEG_INFINITY),
        ("sinh_pos_zero", 9, 0.0),
        ("sinh_neg_zero", 9, -0.0),
        ("sinh_overflow", 9, 711.0),
        ("cosh_zero", 10, 0.0),
        ("cosh_overflow", 10, 711.0),
        ("tanh_pos_zero", 11, 0.0),
        ("tanh_neg_zero", 11, -0.0),
        ("tanh_50", 11, 50.0),
        ("tanh_neg_50", 11, -50.0),
        ("asinh_neg_zero", 12, -0.0),
        ("acosh_one", 13, 1.0),
        ("acosh_oob_nan", 13, 0.5),
        ("atanh_neg_zero", 14, -0.0),
        ("atanh_one_inf", 14, 1.0),
        ("atanh_neg_one_ninf", 14, -1.0),
        ("atanh_oob_nan", 14, 1.5),
    ];
    for &(name, op, x) in unary_exact_cases {
        reg.add_exact_ulp(
            NS,
            "System.Math.ExpLogHypUnary",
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

    // .NET 11 側 ExpM1/LogP1 が微小領域桁落ち・-0.0->+0.0 化する 6 件は、
    // dotrs の IEEE 754 高精度維持仕様として 3 環境 0 ULP 一致＆真値厳密検証 (Changed) で判定する。
    let changed_true_cases: &[(&str, u8, f64, VerifyFn)] = &[
        ("expm1_tiny_pos", 3, 1.0e-12, verify_expm1_tiny_pos),
        ("expm1_tiny_neg", 3, -1.0e-12, verify_expm1_tiny_neg),
        ("ln1p_tiny_pos", 5, 1.0e-12, verify_ln1p_tiny_pos),
        ("ln1p_tiny_neg", 5, -1.0e-12, verify_ln1p_tiny_neg),
        ("expm1_neg_zero", 3, -0.0, verify_f64_neg_zero),
        ("ln1p_neg_zero", 5, -0.0, verify_f64_neg_zero),
    ];
    for &(name, op, x, verifier) in changed_true_cases {
        reg.add_with_verifier(
            NS,
            "System.Math.ExpLogHypUnary",
            name,
            CompareMode::Changed,
            format!("op={op}, x={x:?} (IEEE 754 高精度維持・真値検証)"),
            |w| {
                w.write_u8(op);
                w.write_u64(x.to_bits());
            },
            verifier,
        );
    }

    // log_with_base (op=0): 特殊値 (0 ULP) + 一般値 (<= 4 ULP)
    let log_base_exact: &[(&str, f64, f64)] = &[
        ("base_1_nan", 10.0, 1.0),
        ("x_1_base_inf_nan", 1.0, f64::INFINITY),
        ("x_1_base_0_nan", 1.0, 0.0),
        ("x_neg_nan", -2.0, 2.0),
        ("base_neg_nan", 2.0, -2.0),
        ("x_0_base_half", 0.0, 0.5),
        ("x_0_base_2", 0.0, 2.0),
        ("x_inf_base_2", f64::INFINITY, 2.0),
        ("x_inf_base_half", f64::INFINITY, 0.5),
    ];
    for &(tag, x, base) in log_base_exact {
        reg.add_exact_ulp(
            NS,
            "System.Math.ExpLogHypBinary",
            format!("logbase_spec_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::F64(1),
            format!("log_with_base({x:?}, {base:?})"),
            |w| {
                w.write_u8(0);
                w.write_u64(x.to_bits());
                w.write_u64(base.to_bits());
            },
        );
    }
    for &(tag, x, base) in &[
        ("100_3", 100.0_f64, 3.0_f64),
        ("2_5_10", 2.5, 10.0),
        ("8_2", 8.0, 2.0),
    ] {
        reg.add_ulp(
            NS,
            "System.Math.ExpLogHypBinary",
            format!("logbase_{tag}"),
            COMP_SPEC,
            format!("log_with_base({x:?}, {base:?})"),
            |w| {
                w.write_u8(0);
                w.write_u64(x.to_bits());
                w.write_u64(base.to_bits());
            },
        );
    }

    // pow (op=1): IEEE 754 特殊値マトリクス (0 ULP) + 一般実数 (<= 4 ULP)
    let pow_exact: &[(&str, f64, f64)] = &[
        ("1_nan", 1.0, f64::NAN),
        ("1_pinf", 1.0, f64::INFINITY),
        ("1_ninf", 1.0, f64::NEG_INFINITY),
        ("nan_p0", f64::NAN, 0.0),
        ("nan_n0", f64::NAN, -0.0),
        ("neg1_pinf", -1.0, f64::INFINITY),
        ("neg1_ninf", -1.0, f64::NEG_INFINITY),
        ("n0_odd_pos", -0.0, 3.0),
        ("n0_even_pos", -0.0, 4.0),
        ("n0_odd_neg", -0.0, -3.0),
        ("n0_even_neg", -0.0, -4.0),
        ("neg2_odd_3", -2.0, 3.0),
        ("neg2_5_even_4", -2.5, 4.0),
        ("neg2_frac_nan", -2.0, 2.5),
        ("ninf_odd_3", f64::NEG_INFINITY, 3.0),
        ("ninf_neg_odd", f64::NEG_INFINITY, -3.0),
        ("half_pinf", 0.5, f64::INFINITY),
        ("half_ninf", 0.5, f64::NEG_INFINITY),
    ];
    for &(tag, x, y) in pow_exact {
        reg.add_exact_ulp(
            NS,
            "System.Math.ExpLogHypBinary",
            format!("pow_spec_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::F64(1),
            format!("pow({x:?}, {y:?})"),
            |w| {
                w.write_u8(1);
                w.write_u64(x.to_bits());
                w.write_u64(y.to_bits());
            },
        );
    }
    for &(tag, x, y) in &[
        ("2_5_3_7", 2.5, 3.7),
        ("1_01_100", 1.01, 100.0),
        ("10_neg_2_5", 10.0, -2.5),
        ("e_pi", core::f64::consts::E, core::f64::consts::PI),
    ] {
        reg.add_ulp(
            NS,
            "System.Math.ExpLogHypBinary",
            format!("pow_{tag}"),
            COMP_SPEC,
            format!("pow({x:?}, {y:?})"),
            |w| {
                w.write_u8(1);
                w.write_u64(x.to_bits());
                w.write_u64(y.to_bits());
            },
        );
    }

    // hypot (op=2): 特殊値 (0 ULP) + 一般・大極値 (<= 2 ULP)
    for &(tag, x, y) in &[
        ("inf_nan", f64::INFINITY, f64::NAN),
        ("nan_ninf", f64::NAN, f64::NEG_INFINITY),
        ("zero_zero", -0.0, -0.0),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Math.ExpLogHypBinary",
            format!("hypot_spec_{tag}"),
            UlpCategory::MathIeeeExact,
            PayloadLayout::F64(1),
            format!("hypot({x:?}, {y:?})"),
            |w| {
                w.write_u8(2);
                w.write_u64(x.to_bits());
                w.write_u64(y.to_bits());
            },
        );
    }
    for &(tag, x, y) in &[
        ("3_4", 3.0_f64, 4.0_f64),
        ("1e308", 1.0e308, 1.0e308),
        ("1e_neg320", 1.0e-320, 1.0e-320),
        ("asym", 1.5, 1.0e-20),
    ] {
        reg.add_ulp(
            NS,
            "System.Math.ExpLogHypBinary",
            format!("hypot_{tag}"),
            TRANS_SPEC,
            format!("hypot({x:?}, {y:?})"),
            |w| {
                w.write_u8(2);
                w.write_u64(x.to_bits());
                w.write_u64(y.to_bits());
            },
        );
    }
}

fn read_single_f64_ok(env: &str, res: &Result<RpcOutcome, String>) -> Result<u64, String> {
    let out = match res {
        Ok(o) if o.status == RpcStatus::Ok => o,
        Ok(o) => {
            return Err(format!(
                "[{env}] Status=0 (Ok) を期待しましたが {:?} でした",
                o.status
            ));
        }
        Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
    };
    let mut reader = PayloadReader::new(&out.payload);
    let bits = reader
        .read_u64()
        .map_err(|e| format!("[{env}] f64 ペイロードデコード失敗: {e}"))?;
    reader
        .ensure_exhausted()
        .map_err(|e| format!("[{env}] f64 ペイロード末尾余剰: {e}"))?;
    Ok(bits)
}

fn verify_f64_true_value(
    resp: &FourEnvResponses,
    expected_bits: u64,
    max_ulp: u64,
) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original (.NET 11) 応答が欠落しています"))?;
    let _ = read_single_f64_ok("csharp", orig)?;
    let wb = read_single_f64_ok("dotrs-win", &resp.win)?;
    let gb = read_single_f64_ok("dotrs-glibc", &resp.glibc)?;
    let mb = read_single_f64_ok("dotrs-musl", &resp.musl)?;
    if wb != gb || wb != mb {
        return Err(format!(
            "dotrs 3 環境間 0 ULP 不一致: win=0x{wb:016X}, glibc=0x{gb:016X}, musl=0x{mb:016X}"
        ));
    }
    if ((wb ^ expected_bits) & (1u64 << 63)) != 0 {
        return Err(format!(
            "IEEE 754 符号ビット不一致: actual=0x{wb:016X}, expected=0x{expected_bits:016X}"
        ));
    }
    if max_ulp == 0 {
        if wb != expected_bits {
            return Err(format!(
                "IEEE 754 真値ビット不一致: actual=0x{wb:016X}, expected=0x{expected_bits:016X}"
            ));
        }
        return Ok(());
    }
    let ulp = f64_ulp_distance(wb, expected_bits);
    if ulp > max_ulp {
        return Err(format!(
            "IEEE 754 真値に対する誤差 {ulp} ULP が上限 {max_ulp} ULP を超過: actual=0x{wb:016X}, expected=0x{expected_bits:016X}"
        ));
    }
    Ok(())
}

fn verify_expm1_tiny_pos(resp: &FourEnvResponses) -> Result<(), String> {
    verify_f64_true_value(resp, 0x3D71_9799_812D_F3BD, 1)
}

fn verify_expm1_tiny_neg(resp: &FourEnvResponses) -> Result<(), String> {
    verify_f64_true_value(resp, 0xBD71_9799_812D_E065, 1)
}

fn verify_ln1p_tiny_pos(resp: &FourEnvResponses) -> Result<(), String> {
    verify_f64_true_value(resp, 0x3D71_9799_812D_E065, 1)
}

fn verify_ln1p_tiny_neg(resp: &FourEnvResponses) -> Result<(), String> {
    verify_f64_true_value(resp, 0xBD71_9799_812D_F3BD, 1)
}

fn verify_f64_neg_zero(resp: &FourEnvResponses) -> Result<(), String> {
    verify_f64_true_value(resp, 0x8000_0000_0000_0000, 0)
}
