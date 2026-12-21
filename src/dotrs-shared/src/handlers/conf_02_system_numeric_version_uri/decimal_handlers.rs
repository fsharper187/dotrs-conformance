use alloc::format;
use alloc::string::{String, ToString};
use dotrs::System::Collections::{Dictionary, HashSet};
use dotrs::System::{Decimal, DecimalParseError, MidpointRounding};

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Decimal.Constants", handle_constants);
    reg.register("System.Decimal.FromParts", handle_from_parts);
    reg.register("System.Decimal.FromBits", handle_from_bits);
    reg.register(
        "System.Decimal.DotrsConstructors",
        handle_dotrs_constructors,
    );
    reg.register("System.Decimal.Parse", handle_parse);
    reg.register("System.Decimal.ParseVariant", handle_parse_variant);
    reg.register("System.Decimal.Inspect", handle_inspect);
    reg.register("System.Decimal.Conversions", handle_conversions);
    reg.register("System.Decimal.CheckedArith", handle_checked_arith);
    reg.register(
        "System.Decimal.CheckedDivRounding",
        handle_checked_div_rounding,
    );
    reg.register("System.Decimal.SaturatingOrOp", handle_saturating_or_op);
    reg.register("System.Decimal.Round", handle_round);
    reg.register("System.Decimal.IntegralOps", handle_integral_ops);
    reg.register("System.Decimal.Compare", handle_compare);
}

pub fn parse_rounding_mode(raw: u8) -> Result<MidpointRounding, String> {
    match raw {
        0 => Ok(MidpointRounding::ToEven),
        1 => Ok(MidpointRounding::AwayFromZero),
        2 => Ok(MidpointRounding::ToZero),
        3 => Ok(MidpointRounding::ToNegativeInfinity),
        4 => Ok(MidpointRounding::ToPositiveInfinity),
        _ => Err(format!("不正な MidpointRounding 値です: {raw}")),
    }
}

fn write_decimal(w: &mut PayloadWriter, value: &Decimal) {
    w.write_i32_array(&value.to_bits());
    w.write_str(&value.to_string());
}

fn decimal_err_name(err: DecimalParseError) -> &'static str {
    match err {
        DecimalParseError::Empty => "Empty",
        DecimalParseError::InvalidFormat => "InvalidFormat",
        DecimalParseError::Overflow => "Overflow",
    }
}

fn handle_constants(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let list = [
        Decimal::ZERO,
        Decimal::ONE,
        Decimal::MINUS_ONE,
        Decimal::TWO,
        Decimal::TEN,
        Decimal::ONE_HUNDRED,
        Decimal::ONE_THOUSAND,
        Decimal::MAX,
        Decimal::MIN,
    ];
    RpcOutcome::ok_with(|w| {
        w.write_u8(Decimal::MAX_SCALE);
        for d in &list {
            write_decimal(w, d);
        }
    })
}

fn handle_from_parts(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let lo = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mid = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hi = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_neg = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let scale = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let Some(d) = Decimal::from_parts(lo, mid, hi, is_neg, scale) else {
        return RpcOutcome::expected_error("DecimalFromPartsFailed");
    };
    let (out_lo, out_mid, out_hi, out_neg, out_scale) = d.to_parts();
    RpcOutcome::ok_with(|w| {
        w.write_i32(out_lo);
        w.write_i32(out_mid);
        w.write_i32(out_hi);
        w.write_bool(out_neg);
        w.write_u8(out_scale);
        w.write_str(&d.to_string());
    })
}

fn handle_from_bits(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let bits_vec = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let Ok(bits) = <[i32; 4]>::try_from(bits_vec.as_slice()) else {
        return RpcOutcome::fatal("FromBits の配列長は 4 である必要があります");
    };

    let Some(d) = Decimal::from_bits(bits) else {
        return RpcOutcome::expected_error("DecimalFromBitsFailed");
    };
    RpcOutcome::ok_with(|w| write_decimal(w, &d))
}

fn handle_dotrs_constructors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let u32_ok = match Decimal::from_u32_parts(u32::MAX, 42, 7, false, 28) {
        Some(d) => d.to_u32_parts() == (u32::MAX, 42, 7, false, 28),
        None => false,
    };
    let u32_invalid = Decimal::from_u32_parts(1, 0, 0, false, 29).is_none();

    let i128_ok = Decimal::from_i128_with_scale(-123_456, 3)
        .map(|d| d.to_string() == "-123.456" && d.mantissa_i128() == -123_456)
        .unwrap_or(false);
    let i128_over = Decimal::from_i128_with_scale(1i128 << 96, 0).is_none();

    let u128_ok = Decimal::from_u128_with_scale(987_654, true, 2)
        .map(|d| d.to_string() == "-9876.54" && d.mantissa_u128() == 987_654)
        .unwrap_or(false);
    let u128_over = Decimal::from_u128_with_scale(1u128 << 96, false, 0).is_none();

    let new_ok = Decimal::new(1250, 2)
        .map(|d| {
            d.to_string() == "12.50"
                && d.scale() == 2
                && d.normalize().scale() == 1
                && d.normalize().to_string() == "12.5"
        })
        .unwrap_or(false);
    let new_over = Decimal::new(1, 29).is_none();

    let i64_min = Decimal::from_i64(i64::MIN).to_string() == "-9223372036854775808";
    let u64_max = Decimal::from_u64(u64::MAX).to_string() == "18446744073709551615";

    let from_traits = Decimal::default() == Decimal::ZERO
        && Decimal::from(-42_i8) == Decimal::from_i64(-42)
        && Decimal::from(42_u16) == Decimal::from_u64(42)
        && Decimal::try_from(-123_i128).is_ok()
        && Decimal::try_from(1u128 << 96).is_err();

    let norm_hash_ok = match (
        Decimal::new(150, 2),
        Decimal::new(15, 1),
        Decimal::from_parts(0, 0, 0, true, 2),
    ) {
        (Some(d150), Some(d15), Some(neg_zero)) => {
            let mut dict: Dictionary<Decimal, &str> = Dictionary::new();
            let _ = dict.insert(d150, "a");
            let mut set: HashSet<Decimal> = HashSet::new();
            let _ = set.insert(neg_zero);
            dict.get(&d15) == Some(&"a")
                && set.contains(&Decimal::ZERO)
                && neg_zero.normalize().to_bits() == Decimal::ZERO.to_bits()
        }
        _ => false,
    };

    let dbg_ok = Decimal::new(1250, 2)
        .map(|d| format!("{d:?}") == "Decimal(12.50)")
        .unwrap_or(false);

    let ops_ref_ok = (&Decimal::TEN + &Decimal::TWO) == Decimal::from_i64(12)
        && (-Decimal::TEN) == Decimal::from_i64(-10);

    let flags = [
        u32_ok,
        u32_invalid,
        i128_ok,
        i128_over,
        u128_ok,
        u128_over,
        new_ok,
        new_over,
        i64_min,
        u64_max,
        from_traits,
        norm_hash_ok,
        dbg_ok,
        ops_ref_ok,
    ];
    RpcOutcome::ok_with(|w| {
        w.write_array(&flags, |wr, b| wr.write_bool(*b));
    })
}

fn handle_parse(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match Decimal::parse(text) {
        Ok(d) => RpcOutcome::ok_with(|w| {
            w.write_i32_array(&d.to_bits());
            w.write_u8(d.scale());
            w.write_str(&d.to_string());
        }),
        Err(err) => RpcOutcome::expected_error(decimal_err_name(err)),
    }
}

fn handle_parse_variant(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let parse_res = Decimal::parse(text);
    let try_res = Decimal::try_parse(text);
    let from_str_res = text.parse::<Decimal>();

    RpcOutcome::ok_with(|w| match parse_res {
        Ok(d) => {
            w.write_bool(true);
            w.write_str(&d.to_string());
            w.write_bool(try_res == Some(d));
            w.write_bool(from_str_res == Ok(d));
        }
        Err(e) => {
            w.write_bool(false);
            w.write_str(decimal_err_name(e));
            w.write_bool(try_res.is_none());
            w.write_bool(from_str_res == Err(e));
        }
    })
}

fn handle_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let lo = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mid = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hi = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_neg = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let scale = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let Some(d) = Decimal::from_parts(lo, mid, hi, is_neg, scale) else {
        return RpcOutcome::expected_error("DecimalFromPartsFailed");
    };
    RpcOutcome::ok_with(|w| {
        w.write_u8(d.scale());
        w.write_bool(d.is_zero());
        w.write_bool(d.is_negative());
        w.write_bool(d.is_integer());
        w.write_i32(d.signum());
        w.write_i32_array(&d.abs().to_bits());
        w.write_u64(d.to_f64().to_bits());
    })
}

fn handle_conversions(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let f64_bits = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if op == 3 {
        let dbl = f64::from_bits(f64_bits);
        let Some(d) = Decimal::try_from_f64(dbl) else {
            return RpcOutcome::expected_error("DecimalFromF64Failed");
        };
        return RpcOutcome::ok_with(|w| write_decimal(w, &d));
    }

    let d = match Decimal::parse(text) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    match op {
        0 => match d.to_i64() {
            Some(v) => RpcOutcome::ok_with(|w| w.write_i64(v)),
            None => RpcOutcome::expected_error("ToI64Overflow"),
        },
        1 => match d.to_u64() {
            Some(v) => RpcOutcome::ok_with(|w| w.write_u64(v)),
            None => RpcOutcome::expected_error("ToU64Overflow"),
        },
        2 => match d.to_i128() {
            Some(v) => RpcOutcome::ok_with(|w| w.write_i128(v)),
            None => RpcOutcome::expected_error("ToI128Overflow"),
        },
        _ => RpcOutcome::fatal(&format!("不正な変換 op です: {op}")),
    }
}

fn handle_checked_arith(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = match Decimal::parse(a_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    let b = match Decimal::parse(b_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };

    let res = match op {
        0 => a.checked_add(b),
        1 => a.checked_sub(b),
        2 => a.checked_mul(b),
        3 => a.checked_div(b),
        4 => a.checked_rem(b),
        5 => a.checked_neg(),
        _ => return RpcOutcome::fatal(&format!("不正な演算 op です: {op}")),
    };
    match res {
        Some(d) => RpcOutcome::ok_with(|w| write_decimal(w, &d)),
        None => RpcOutcome::expected_error("DecimalCheckedArithNone"),
    }
}

fn handle_checked_div_rounding(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mode_raw = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let mode = match parse_rounding_mode(mode_raw) {
        Ok(m) => m,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let a = match Decimal::parse(a_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    let b = match Decimal::parse(b_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    match a.checked_div_with_rounding(b, mode) {
        Some(d) => RpcOutcome::ok_with(|w| write_decimal(w, &d)),
        None => RpcOutcome::expected_error("DecimalDivRoundingNone"),
    }
}

fn handle_saturating_or_op(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = match Decimal::parse(a_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    let b = match Decimal::parse(b_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    let res = match op {
        0 => a + b,
        1 => a - b,
        2 => a * b,
        3 => a / b,
        4 => a % b,
        5 => a.saturating_add(b),
        6 => a.saturating_sub(b),
        7 => a.saturating_mul(b),
        _ => return RpcOutcome::fatal(&format!("不正な演算 op です: {op}")),
    };
    RpcOutcome::ok_with(|w| write_decimal(w, &res))
}

fn handle_round(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let decimals = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mode_raw = match reader.read_option(|r| r.read_u8()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mode = match mode_raw {
        Some(m) => match parse_rounding_mode(m) {
            Ok(val) => Some(val),
            Err(e) => return RpcOutcome::fatal(&e),
        },
        None => None,
    };

    let d = match Decimal::parse(text) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    let res = match mode {
        Some(m) => d.round_with_mode(decimals, m),
        None => d.round(decimals),
    };
    RpcOutcome::ok_with(|w| write_decimal(w, &res))
}

fn handle_integral_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let d = match Decimal::parse(text) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    let tr = d.trunc();
    let fl = d.floor();
    let ce = d.ceil();
    let fr = d.fract();
    RpcOutcome::ok_with(|w| {
        write_decimal(w, &tr);
        write_decimal(w, &fl);
        write_decimal(w, &ce);
        write_decimal(w, &fr);
    })
}

fn handle_compare(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = match Decimal::parse(a_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    let b = match Decimal::parse(b_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(decimal_err_name(e)),
    };
    let cmp = match a.cmp(&b) {
        core::cmp::Ordering::Less => -1i32,
        core::cmp::Ordering::Equal => 0i32,
        core::cmp::Ordering::Greater => 1i32,
    };
    RpcOutcome::ok_with(|w| {
        w.write_bool(a == b);
        w.write_i32(cmp);
    })
}
