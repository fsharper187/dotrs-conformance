use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use super::NS;
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};
use crate::ulp::{PayloadLayout, UlpCategory, UlpSpec};

const COMPLEX_PAIR_SPEC: UlpSpec = UlpSpec {
    category: UlpCategory::NumericsComplex,
    layout: PayloadLayout::F64(2),
    max_ulp: 4,
    allow_zero_cancel: true,
};

pub fn register(reg: &mut SuiteRegistry) {
    register_bitops(reg);
    register_complex(reg);
}

fn register_bitops(reg: &mut SuiteRegistry) {
    let u32_vals: &[u32] = &[0, 1, 2, 3, 0x1234_5678, 0x8000_0000, 0x8000_0001, u32::MAX];
    for &val in u32_vals {
        for &(op, op_name) in &[
            (0u8, "lzc"),
            (1, "tzc"),
            (2, "popcnt"),
            (5, "is_pow2"),
            (6, "log2"),
            (7, "round_up_pow2"),
        ] {
            reg.add_exact_ulp(
                NS,
                "System.Numerics.BitOperations.U32",
                format!("{op_name}_{val:#x}"),
                UlpCategory::NumericsBitOps,
                PayloadLayout::RawExact,
                format!("BitOperations u32 {op_name}({val:#x})"),
                |w| {
                    w.write_u8(op);
                    w.write_u32(val);
                    w.write_i32(0);
                },
            );
        }
    }
    for &offset in &[0i32, 1, 31, 32, -5] {
        for &(op, op_name) in &[(3u8, "rotl"), (4, "rotr")] {
            reg.add_exact_ulp(
                NS,
                "System.Numerics.BitOperations.U32",
                format!("{op_name}_off_{offset}"),
                UlpCategory::NumericsBitOps,
                PayloadLayout::RawExact,
                format!("BitOperations u32 {op_name}(0xDEAD_BEEF, {offset})"),
                |w| {
                    w.write_u8(op);
                    w.write_u32(0xDEAD_BEEF);
                    w.write_i32(offset);
                },
            );
        }
    }

    let u64_vals: &[u64] = &[
        0,
        1,
        2,
        3,
        0x0123_4567_89AB_CDEF,
        1u64 << 63,
        (1u64 << 63) + 1,
        u64::MAX,
    ];
    for &val in u64_vals {
        for &(op, op_name) in &[
            (0u8, "lzc"),
            (1, "tzc"),
            (2, "popcnt"),
            (5, "is_pow2"),
            (6, "log2"),
            (7, "round_up_pow2"),
        ] {
            reg.add_exact_ulp(
                NS,
                "System.Numerics.BitOperations.U64",
                format!("{op_name}_{val:#x}"),
                UlpCategory::NumericsBitOps,
                PayloadLayout::RawExact,
                format!("BitOperations u64 {op_name}({val:#x})"),
                |w| {
                    w.write_u8(op);
                    w.write_u64(val);
                    w.write_i32(0);
                },
            );
        }
    }
    for &offset in &[0i32, 1, 63, 64, -7] {
        for &(op, op_name) in &[(3u8, "rotl"), (4, "rotr")] {
            reg.add_exact_ulp(
                NS,
                "System.Numerics.BitOperations.U64",
                format!("{op_name}_off_{offset}"),
                UlpCategory::NumericsBitOps,
                PayloadLayout::RawExact,
                format!("BitOperations u64 {op_name}(0x0123_4567_89AB_CDEF, {offset})"),
                |w| {
                    w.write_u8(op);
                    w.write_u64(0x0123_4567_89AB_CDEF);
                    w.write_i32(offset);
                },
            );
        }
    }

    for &(tag, v32, v64) in &[
        ("neg_4", -4i32, -4i64),
        ("min", i32::MIN, i64::MIN),
        ("zero", 0, 0),
        ("one", 1, 1),
        ("pow2", 1024, 1i64 << 62),
        ("non_pow2", 1023, (1i64 << 62) - 1),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BitOperations.SignedIsPow2",
            format!("signed_is_pow2_{tag}"),
            UlpCategory::NumericsBitOps,
            PayloadLayout::RawExact,
            format!("IsPow2({v32}, {v64})"),
            |w| {
                w.write_i32(v32);
                w.write_i64(v64);
            },
        );
    }
}

fn register_complex(reg: &mut SuiteRegistry) {
    let bin_cases: &[(&str, u8, f64, f64, f64, f64)] = &[
        ("add", 0, 3.0, 4.0, -1.5, 2.5),
        ("sub", 1, 3.0, 4.0, -1.5, 2.5),
        ("mul", 2, 3.0, 4.0, -1.5, 2.5),
        ("div_basic", 3, 3.0, 4.0, -1.5, 2.5),
        ("div_huge_scale", 3, 1.0e300, 2.0e300, 3.0e300, -4.0e300),
        ("div_tiny_scale", 3, 1.0e-300, 2.0e-300, 3.0e-300, 4.0e-300),
        ("pow_complex", 4, 2.0, 1.5, 0.5, -0.75),
        ("pow_neg_real", 4, -2.0, 0.5, 1.5, 0.25),
        ("pow_real_exp", 5, 1.5, 2.0, 2.5, 0.0),
        ("log_base", 6, 3.0, 4.0, 10.0, 0.0),
        ("from_polar", 7, 5.0, 0.927_295_218_001_612_2, 0.0, 0.0),
    ];
    for &(name, op, ar, ai, br, bi) in bin_cases {
        reg.add_ulp(
            NS,
            "System.Numerics.Complex.Binary",
            name,
            COMPLEX_PAIR_SPEC,
            format!("Complex bin op={op} a=({ar},{ai}) b=({br},{bi})"),
            |w| {
                w.write_u8(op);
                w.write_u64(ar.to_bits());
                w.write_u64(ai.to_bits());
                w.write_u64(br.to_bits());
                w.write_u64(bi.to_bits());
            },
        );
    }

    let unary_cases: &[(&str, u8, f64, f64)] = &[
        ("neg", 0, 3.5, -4.25),
        ("conjugate", 1, 3.5, -4.25),
        ("reciprocal_basic", 2, 3.0, 4.0),
        ("reciprocal_huge", 2, 1.0e300, -1.0e300),
        ("sqrt_q1", 3, 3.0, 4.0),
        ("sqrt_neg_real", 3, -9.0, 0.0),
        ("sqrt_q3", 3, -3.0, -4.0),
        ("exp", 4, 1.25, -2.5),
        ("ln", 5, 3.0, 4.0),
        ("log10", 6, 3.0, 4.0),
        ("sin", 7, 0.7, -1.2),
        ("cos", 8, 0.7, -1.2),
        ("tan", 9, 0.7, -1.2),
        ("tan_large_im", 9, 0.5, 25.0),
        ("sinh", 10, 1.2, -0.7),
        ("cosh", 11, 1.2, -0.7),
        ("tanh", 12, 1.2, -0.7),
        ("tanh_large_re", 12, 25.0, 0.5),
        ("asin", 13, 0.5, 0.75),
        ("asin_large", 13, 10.0, -5.0),
        ("acos", 14, 0.5, 0.75),
        ("acos_neg", 14, -0.5, -0.75),
        ("atan", 15, 0.5, 0.25),
    ];
    for &(name, op, ar, ai) in unary_cases {
        reg.add_ulp(
            NS,
            "System.Numerics.Complex.Unary",
            name,
            COMPLEX_PAIR_SPEC,
            format!("Complex unary op={op} z=({ar},{ai})"),
            |w| {
                w.write_u8(op);
                w.write_u64(ar.to_bits());
                w.write_u64(ai.to_bits());
            },
        );
    }

    // Complex.Reciprocal(0): .NET は Zero (0, 0)、dotrs は INFINITY (+inf, +inf) の意図的仕様差を両方検証
    reg.add_with_verifier(
        NS,
        "System.Numerics.Complex.Unary",
        "reciprocal_zero_spec_diff",
        CompareMode::Changed,
        "Complex.Reciprocal(0, 0) (.NET: Zero / dotrs: INFINITY)",
        |w| {
            w.write_u8(2);
            w.write_u64(0.0_f64.to_bits());
            w.write_u64(0.0_f64.to_bits());
        },
        verify_complex_recip_zero_diff,
    );

    for &(tag, ar, ai) in &[
        ("3_4", 3.0_f64, 4.0_f64),
        ("neg_q3", -3.0, -4.0),
        ("huge_1e300", 1.0e300, 1.0e300),
    ] {
        reg.add_ulp(
            NS,
            "System.Numerics.Complex.ScalarProps",
            format!("abs_phase_{tag}"),
            COMPLEX_PAIR_SPEC,
            format!("Complex (Abs, Phase) z=({ar},{ai})"),
            |w| {
                w.write_u64(ar.to_bits());
                w.write_u64(ai.to_bits());
            },
        );
    }
}

fn verify_complex_recip_zero_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let (or, oi) = decode_pair("csharp", orig)?;
    if or != 0.0 || oi != 0.0 {
        return Err(format!(
            "[csharp] Complex.Reciprocal(0) に (0, 0) を期待しましたが ({or:?}, {oi:?}) でした"
        ));
    }
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let (dr, di) = decode_pair(env, res)?;
        if dr.to_bits() != f64::INFINITY.to_bits() || di.to_bits() != f64::INFINITY.to_bits() {
            return Err(format!(
                "[{env}] Complex::reciprocal(0) に (+inf, +inf) を期待しましたが ({dr:?}, {di:?}) でした"
            ));
        }
    }
    Ok(())
}

fn decode_pair(env: &str, res: &Result<RpcOutcome, String>) -> Result<(f64, f64), String> {
    let out = match res {
        Ok(o) if o.status == RpcStatus::Ok => o,
        Ok(o) => return Err(format!("[{env}] Ok 以外のステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
    };
    let mut r = PayloadReader::new(&out.payload);
    let a = f64::from_bits(r.read_u64()?);
    let b = f64::from_bits(r.read_u64()?);
    r.ensure_exhausted()?;
    Ok((a, b))
}
