use alloc::format;
use alloc::string::String;

use super::NS;
use crate::engine::{CompareMode, SuiteRegistry};
use crate::ulp::{PayloadLayout, UlpCategory, UlpSpec};

const LOG_SPEC: UlpSpec = UlpSpec {
    category: UlpCategory::NumericsBigIntegerLog,
    layout: PayloadLayout::F64(1),
    max_ulp: 4,
    allow_zero_cancel: false,
};

fn repeat_digits(seed: &str, repeats: usize) -> String {
    let mut out = String::with_capacity(seed.len().saturating_mul(repeats));
    for _ in 0..repeats {
        out.push_str(seed);
    }
    out
}

pub fn register(reg: &mut SuiteRegistry) {
    let big_pos_40 = repeat_digits("1234567890", 40); // 約 1328 bit (> 40 リム Karatsuba 領域)
    let big_pos_80 = repeat_digits("9876543210", 80); // 約 2657 bit (> 80 リム Karatsuba 領域)
    let big_neg_40 = format!("-{big_pos_40}");
    let big_512 = "13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084097";
    let mod_512 = "115792089237316195423570985008687907853269984665640564039457584007913129639747";
    let exp_512 = "65537";
    let mod_1024 = format!(
        "179769313486231590772930519078902473361797697894230657273430081157732675805500963132708477322407536021120113879871393357658789768814416622492847430639474124377767893424865485276302219601246094119453082952085005768838150682342462881473913110540827237163350510684586298239947245938479716304835356329624224137219"
    );

    register_primitives(reg);
    register_inspect(reg, &big_pos_40, &big_neg_40);
    register_bytes(reg, big_512);
    register_arith(
        reg,
        &big_pos_40,
        &big_pos_80,
        &big_neg_40,
        big_512,
        mod_512,
        exp_512,
        &mod_1024,
    );
    register_bitwise(reg, &big_pos_40, &big_neg_40);
    register_format(reg, &big_pos_40, &big_neg_40);
    register_logs(reg, &big_pos_80);
}

fn register_primitives(reg: &mut SuiteRegistry) {
    reg.add_exact_ulp(
        NS,
        "System.Numerics.BigInteger.Primitives",
        "from_i64_min",
        UlpCategory::NumericsBigInteger,
        PayloadLayout::RawExact,
        "from_i64(MIN)",
        |w| {
            w.write_u8(0);
            w.write_i64(i64::MIN);
        },
    );
    reg.add_exact_ulp(
        NS,
        "System.Numerics.BigInteger.Primitives",
        "from_u64_max",
        UlpCategory::NumericsBigInteger,
        PayloadLayout::RawExact,
        "from_u64(MAX)",
        |w| {
            w.write_u8(1);
            w.write_u64(u64::MAX);
        },
    );
    reg.add_exact_ulp(
        NS,
        "System.Numerics.BigInteger.Primitives",
        "from_i128_min",
        UlpCategory::NumericsBigInteger,
        PayloadLayout::RawExact,
        "from_i128(MIN)",
        |w| {
            w.write_u8(2);
            w.write_i128(i128::MIN);
        },
    );
    reg.add_exact_ulp(
        NS,
        "System.Numerics.BigInteger.Primitives",
        "from_u128_max",
        UlpCategory::NumericsBigInteger,
        PayloadLayout::RawExact,
        "from_u128(MAX)",
        |w| {
            w.write_u8(3);
            w.write_u128(u128::MAX);
        },
    );
    for &(tag, op, s) in &[
        ("to_i64_min", 4u8, "-9223372036854775808"),
        ("to_u64_max", 5, "18446744073709551615"),
        ("to_i128_min", 6, "-170141183460469231731687303715884105728"),
        ("to_u128_max", 7, "340282366920938463463374607431768211455"),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BigInteger.Primitives",
            tag,
            UlpCategory::NumericsBigInteger,
            PayloadLayout::RawExact,
            format!("op={op} {s}"),
            |w| {
                w.write_u8(op);
                w.write_str(s);
            },
        );
    }
    for &(tag, op, s) in &[
        ("to_i64_overflow", 4u8, "9223372036854775808"),
        ("to_u64_neg", 5, "-1"),
    ] {
        reg.add(
            NS,
            "System.Numerics.BigInteger.Primitives",
            tag,
            CompareMode::Error,
            format!("overflow {s}"),
            |w| {
                w.write_u8(op);
                w.write_str(s);
            },
        );
    }

    let mut big_1024 = String::from(
        "179769313486231590772930519078902473361797697894230657273430081157732675805500963132708477322407536021120113879871393357658789768814416622492847430639474124377767893424865485276302219601246094119453082952085005768838150682342462881473913110540827237163350510684586298239947245938479716304835356329624224137216",
    );
    let neg_big_1024 = format!("-{big_1024}");
    big_1024.push('0');
    for &(tag, s) in &[
        ("f64_zero", "0"),
        ("f64_i64_max", "9223372036854775807"),
        ("f64_u128_max", "340282366920938463463374607431768211455"),
        ("f64_tie_even", "1267650600228229548966041780224"),
        ("f64_pos_inf", big_1024.as_str()),
        ("f64_neg_inf", neg_big_1024.as_str()),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BigInteger.Primitives",
            tag,
            UlpCategory::NumericsBigInteger,
            PayloadLayout::F64(1),
            format!("to_f64({tag})"),
            |w| {
                w.write_u8(8);
                w.write_str(s);
            },
        );
    }
}

fn register_inspect(reg: &mut SuiteRegistry, big_pos: &str, big_neg: &str) {
    let vals: &[(&str, &str)] = &[
        ("0", "0"),
        ("1", "1"),
        ("neg1", "-1"),
        ("2", "2"),
        ("neg2", "-2"),
        ("127", "127"),
        ("128", "128"),
        ("255", "255"),
        ("256", "256"),
        ("neg128", "-128"),
        ("neg129", "-129"),
        ("neg256", "-256"),
        ("neg257", "-257"),
        ("pow2_100", "1267650600228229401496703205376"),
        ("neg_pow2_100", "-1267650600228229401496703205376"),
        ("big_pos_40", big_pos),
        ("big_neg_40", big_neg),
    ];
    for &(tag, s) in vals {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BigInteger.Inspect",
            format!("inspect_{tag}"),
            UlpCategory::NumericsBigInteger,
            PayloadLayout::RawExact,
            format!("Inspect({tag})"),
            |w| w.write_str(s),
        );
    }

    let bc_nonneg: &[(&str, &str)] = &[
        ("0", "0"),
        ("127", "127"),
        ("128", "128"),
        ("255", "255"),
        ("256", "256"),
        ("big_pos_40", big_pos),
    ];
    for &(tag, s) in bc_nonneg {
        for &(is_unsigned, u_tag) in &[(false, "signed"), (true, "unsigned")] {
            reg.add_exact_ulp(
                NS,
                "System.Numerics.BigInteger.GetByteCount",
                format!("byte_count_{u_tag}_{tag}"),
                UlpCategory::NumericsBigInteger,
                PayloadLayout::RawExact,
                format!("GetByteCount({tag}, isUnsigned={is_unsigned})"),
                |w| {
                    w.write_str(s);
                    w.write_bool(is_unsigned);
                },
            );
        }
    }
    // 負数に対する GetByteCount(isUnsigned=true): .NET 11 は OverflowException、dotrs は mag_bit_length.div_ceil(8)
    for &(tag, s) in &[("neg1", "-1"), ("neg129", "-129")] {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BigInteger.GetByteCount",
            format!("byte_count_unsigned_{tag}"),
            UlpCategory::NumericsBigInteger,
            PayloadLayout::RawExact,
            format!("GetByteCount({tag}, isUnsigned=true)"),
            |w| {
                w.write_str(s);
                w.write_bool(true);
            },
        );
    }
}

fn register_bytes(reg: &mut SuiteRegistry, big_512: &str) {
    let vals: &[(&str, &str)] = &[
        ("0", "0"),
        ("127", "127"),
        ("128", "128"),
        ("255", "255"),
        ("neg1", "-1"),
        ("neg128", "-128"),
        ("neg129", "-129"),
        ("big_512", big_512),
    ];
    for &(tag, s) in vals {
        for &(is_be, endian_tag) in &[(false, "le"), (true, "be")] {
            reg.add_exact_ulp(
                NS,
                "System.Numerics.BigInteger.Bytes",
                format!("signed_{endian_tag}_{tag}"),
                UlpCategory::NumericsBigInteger,
                PayloadLayout::RawExact,
                format!("ToByteArray(unsigned=false, be={is_be}) {tag}"),
                |w| {
                    w.write_u8(0);
                    w.write_bool(false);
                    w.write_bool(is_be);
                    w.write_str(s);
                },
            );
        }
    }
    for &(tag, s) in &[
        ("0", "0"),
        ("128", "128"),
        ("255", "255"),
        ("big_512", big_512),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BigInteger.Bytes",
            format!("unsigned_le_{tag}"),
            UlpCategory::NumericsBigInteger,
            PayloadLayout::RawExact,
            format!("ToByteArray(unsigned=true, be=false) {tag}"),
            |w| {
                w.write_u8(0);
                w.write_bool(true);
                w.write_bool(false);
                w.write_str(s);
            },
        );
    }
    reg.add(
        NS,
        "System.Numerics.BigInteger.Bytes",
        "unsigned_err_neg",
        CompareMode::Error,
        "負数の ToByteArray(isUnsigned=true) -> Error",
        |w| {
            w.write_u8(0);
            w.write_bool(true);
            w.write_bool(false);
            w.write_str("-1");
        },
    );
    reg.add_exact_ulp(
        NS,
        "System.Numerics.BigInteger.Bytes",
        "from_bytes_empty",
        UlpCategory::NumericsBigInteger,
        PayloadLayout::RawExact,
        "from_bytes_le(&[], false)",
        |w| {
            w.write_u8(1);
            w.write_bool(false);
            w.write_bool(false);
            w.write_bytes(&[]);
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn register_arith(
    reg: &mut SuiteRegistry,
    big_pos_40: &str,
    big_pos_80: &str,
    big_neg_40: &str,
    big_512: &str,
    mod_512: &str,
    exp_512: &str,
    mod_1024: &str,
) {
    let cases: &[(&str, u8, &str, &str, &str, u32)] = &[
        ("add_big", 0, big_pos_40, big_neg_40, "1", 0),
        ("add_carry", 0, big_pos_80, big_pos_40, "1", 0),
        ("sub_big", 1, big_pos_40, big_pos_80, "1", 0),
        (
            "mul_schoolbook",
            2,
            "123456789012345678901234567890",
            "-9876543210987654321",
            "1",
            0,
        ),
        ("mul_karatsuba_40", 2, big_pos_40, big_pos_40, "1", 0),
        ("mul_karatsuba_80", 2, big_pos_80, big_neg_40, "1", 0),
        ("neg_big", 3, big_neg_40, "0", "1", 0),
        ("abs_neg", 4, big_neg_40, "0", "1", 0),
        ("divrem_pp", 5, big_pos_80, big_pos_40, "1", 0),
        ("divrem_np", 5, big_neg_40, "9876543210123456789", "1", 0),
        ("divrem_pn", 5, big_pos_40, "-9876543210123456789", "1", 0),
        ("divrem_nn", 5, big_neg_40, "-9876543210123456789", "1", 0),
        ("div_small", 6, "-17", "5", "1", 0),
        ("rem_small", 7, "-17", "5", "1", 0),
        ("pow_13_50", 8, "13", "0", "1", 50),
        ("pow_neg3_19", 8, "-3", "0", "1", 19),
        ("modpow_512", 9, big_512, exp_512, mod_512, 0),
        ("modpow_1024", 9, big_pos_80, mod_512, mod_1024, 0),
        ("modpow_mod_1", 9, big_512, exp_512, "1", 0),
        ("modpow_exp_0", 9, big_512, "0", mod_512, 0),
        ("modpow_neg_base", 9, "-3", "5", "13", 0),
        ("gcd_neg", 10, "-48", "-18", "1", 0),
        ("gcd_zero_neg", 10, "0", "-42", "1", 0),
        ("gcd_big", 10, big_pos_80, big_neg_40, "1", 0),
    ];
    for &(name, op, a, b, c, exp) in cases {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BigInteger.Arith",
            name,
            UlpCategory::NumericsBigInteger,
            PayloadLayout::RawExact,
            format!("BigInteger arith {name}"),
            |w| {
                w.write_u8(op);
                w.write_str(a);
                w.write_str(b);
                w.write_str(c);
                w.write_u32(exp);
            },
        );
    }

    for &(name, op, a, b, c) in &[
        ("divrem_err_zero", 5u8, "10", "0", "1"),
        ("div_err_zero", 6, "10", "0", "1"),
        ("rem_err_zero", 7, "10", "0", "1"),
        ("modpow_err_neg_exp", 9, "5", "-1", "7"),
        ("modpow_err_zero_mod", 9, "5", "3", "0"),
    ] {
        reg.add(
            NS,
            "System.Numerics.BigInteger.Arith",
            name,
            CompareMode::Error,
            format!("BigInteger arith error {name}"),
            |w| {
                w.write_u8(op);
                w.write_str(a);
                w.write_str(b);
                w.write_str(c);
                w.write_u32(0);
            },
        );
    }
}

fn register_bitwise(reg: &mut SuiteRegistry, big_pos_40: &str, big_neg_40: &str) {
    let cases: &[(&str, u8, &str, &str, i32)] = &[
        ("and_neg_pos", 0, big_neg_40, big_pos_40, 0),
        (
            "and_neg_neg",
            0,
            "-12345678901234567890123456789",
            "-9999999999999999999999",
            0,
        ),
        ("or_neg_pos", 1, big_neg_40, big_pos_40, 0),
        ("xor_neg_pos", 2, big_neg_40, big_pos_40, 0),
        ("not_zero", 3, "0", "0", 0),
        ("not_neg1", 3, "-1", "0", 0),
        ("not_big_neg", 3, big_neg_40, "0", 0),
        ("shl_pos_100", 4, big_pos_40, "0", 100),
        ("shl_neg_65", 4, big_neg_40, "0", 65),
        ("shr_pos_100", 5, big_pos_40, "0", 100),
        ("shr_neg_1", 5, "-1", "0", 500),
        ("shr_neg_big_converge", 5, "-1234567890", "0", 500),
    ];
    for &(name, op, a, b, shift) in cases {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BigInteger.Bitwise",
            name,
            UlpCategory::NumericsBigInteger,
            PayloadLayout::RawExact,
            format!("BigInteger bitwise {name}"),
            |w| {
                w.write_u8(op);
                w.write_str(a);
                w.write_str(b);
                w.write_i32(shift);
            },
        );
    }
}

fn register_format(reg: &mut SuiteRegistry, big_pos_40: &str, big_neg_40: &str) {
    for &(name, op, text) in &[
        ("dec_ws_plus", 0u8, "  +12345678901234567890  "),
        ("dec_neg_zero", 0, "-0"),
        ("hex_0", 1, "0"),
        ("hex_7f", 1, "7F"),
        ("hex_080", 1, "080"),
        ("hex_80_neg", 1, "80"),
        ("hex_0ff", 1, "0FF"),
        ("hex_ff_neg1", 1, "FF"),
        ("hex_f_neg1", 1, "F"),
        ("hex_ff7f_neg129", 1, "FF7F"),
        ("to_hex_neg1", 2, "-1"),
        ("to_hex_neg128", 2, "-128"),
        ("to_hex_neg129", 2, "-129"),
        ("to_hex_big_pos", 2, big_pos_40),
        ("to_hex_big_neg", 2, big_neg_40),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BigInteger.Format",
            name,
            UlpCategory::NumericsBigInteger,
            PayloadLayout::RawExact,
            format!("BigInteger format {name}"),
            |w| {
                w.write_u8(op);
                w.write_str(text);
            },
        );
    }
    for &(name, op, text) in &[
        ("dec_err_alpha", 0u8, "123abc"),
        ("dec_err_empty", 0, ""),
        ("hex_err_prefix", 1, "0x12"),
        ("hex_err_invalid", 1, "12G4"),
    ] {
        reg.add(
            NS,
            "System.Numerics.BigInteger.Format",
            name,
            CompareMode::Error,
            format!("BigInteger format error {name}"),
            |w| {
                w.write_u8(op);
                w.write_str(text);
            },
        );
    }
}

fn register_logs(reg: &mut SuiteRegistry, big_pos_80: &str) {
    for &(name, op, s, base) in &[
        ("ln_huge_2600bit", 0u8, big_pos_80, 0.0_f64),
        ("log_base10_huge", 1, big_pos_80, 10.0),
        ("log_base3_huge", 1, big_pos_80, 3.0),
        ("log10_huge_2600bit", 2, big_pos_80, 0.0),
        ("log2_huge_2600bit", 3, big_pos_80, 0.0),
    ] {
        reg.add_ulp(
            NS,
            "System.Numerics.BigInteger.Logs",
            name,
            LOG_SPEC,
            format!("BigInteger log {name}"),
            |w| {
                w.write_u8(op);
                w.write_str(s);
                w.write_u64(base.to_bits());
            },
        );
    }
    for &(name, op, s) in &[
        ("ln_1", 0u8, "1"),
        ("ln_0_ninf", 0, "0"),
        ("ln_neg_nan", 0, "-5"),
        ("log10_0_ninf", 2, "0"),
        ("log2_neg_nan", 3, "-1"),
    ] {
        reg.add_exact_ulp(
            NS,
            "System.Numerics.BigInteger.Logs",
            name,
            UlpCategory::NumericsBigInteger,
            PayloadLayout::F64(1),
            format!("BigInteger log spec {name}"),
            |w| {
                w.write_u8(op);
                w.write_str(s);
                w.write_u64(0.0_f64.to_bits());
            },
        );
    }
}
