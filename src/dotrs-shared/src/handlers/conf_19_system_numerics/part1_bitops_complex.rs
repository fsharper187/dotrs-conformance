use alloc::format;
use dotrs::System::Numerics::{BitOperations, Complex};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Numerics.BitOperations.U32", handle_bitops_u32);
    reg.register("System.Numerics.BitOperations.U64", handle_bitops_u64);
    reg.register(
        "System.Numerics.BitOperations.SignedIsPow2",
        handle_signed_is_pow2,
    );
    reg.register("System.Numerics.Complex.Binary", handle_complex_binary);
    reg.register("System.Numerics.Complex.Unary", handle_complex_unary);
    reg.register(
        "System.Numerics.Complex.ScalarProps",
        handle_complex_scalar_props,
    );
}

fn handle_bitops_u32(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let val = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let offset = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match op {
        0 => RpcOutcome::ok_with(|w| w.write_i32(BitOperations::leading_zero_count_u32(val))),
        1 => RpcOutcome::ok_with(|w| w.write_i32(BitOperations::trailing_zero_count_u32(val))),
        2 => RpcOutcome::ok_with(|w| w.write_i32(BitOperations::pop_count_u32(val))),
        3 => RpcOutcome::ok_with(|w| w.write_u32(BitOperations::rotate_left_u32(val, offset))),
        4 => RpcOutcome::ok_with(|w| w.write_u32(BitOperations::rotate_right_u32(val, offset))),
        5 => RpcOutcome::ok_with(|w| w.write_bool(BitOperations::is_pow2_u32(val))),
        6 => RpcOutcome::ok_with(|w| w.write_i32(BitOperations::log2_u32(val))),
        7 => RpcOutcome::ok_with(|w| w.write_u32(BitOperations::round_up_to_power_of_2_u32(val))),
        _ => RpcOutcome::fatal(&format!("不正な BitOperations.U32 op です: {op}")),
    }
}

fn handle_bitops_u64(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let val = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let offset = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match op {
        0 => RpcOutcome::ok_with(|w| w.write_i32(BitOperations::leading_zero_count_u64(val))),
        1 => RpcOutcome::ok_with(|w| w.write_i32(BitOperations::trailing_zero_count_u64(val))),
        2 => RpcOutcome::ok_with(|w| w.write_i32(BitOperations::pop_count_u64(val))),
        3 => RpcOutcome::ok_with(|w| w.write_u64(BitOperations::rotate_left_u64(val, offset))),
        4 => RpcOutcome::ok_with(|w| w.write_u64(BitOperations::rotate_right_u64(val, offset))),
        5 => RpcOutcome::ok_with(|w| w.write_bool(BitOperations::is_pow2_u64(val))),
        6 => RpcOutcome::ok_with(|w| w.write_i32(BitOperations::log2_u64(val))),
        7 => RpcOutcome::ok_with(|w| w.write_u64(BitOperations::round_up_to_power_of_2_u64(val))),
        _ => RpcOutcome::fatal(&format!("不正な BitOperations.U64 op です: {op}")),
    }
}

fn handle_signed_is_pow2(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let v32 = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v64 = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(BitOperations::is_pow2_i32(v32));
        w.write_bool(BitOperations::is_pow2_i64(v64));
    })
}

fn handle_complex_binary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ar = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ai = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let br = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let bi = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = Complex::new(ar, ai);
    let b = Complex::new(br, bi);
    let res = match op {
        0 => a + b,
        1 => a - b,
        2 => a * b,
        3 => a / b,
        4 => a.pow(b),
        5 => a.pow_f64(br),
        6 => a.log_with_base(br),
        7 => Complex::from_polar_coordinates(ar, ai),
        _ => return RpcOutcome::fatal(&format!("不正な Complex.Binary op です: {op}")),
    };
    RpcOutcome::ok_with(|w| {
        w.write_u64(res.real.to_bits());
        w.write_u64(res.imaginary.to_bits());
    })
}

fn handle_complex_unary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ar = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ai = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = Complex::new(ar, ai);
    let res = match op {
        0 => -a,
        1 => a.conjugate(),
        2 => a.reciprocal(),
        3 => a.sqrt(),
        4 => a.exp(),
        5 => a.ln(),
        6 => a.log10(),
        7 => a.sin(),
        8 => a.cos(),
        9 => a.tan(),
        10 => a.sinh(),
        11 => a.cosh(),
        12 => a.tanh(),
        13 => a.asin(),
        14 => a.acos(),
        15 => a.atan(),
        _ => return RpcOutcome::fatal(&format!("不正な Complex.Unary op です: {op}")),
    };
    RpcOutcome::ok_with(|w| {
        w.write_u64(res.real.to_bits());
        w.write_u64(res.imaginary.to_bits());
    })
}

fn handle_complex_scalar_props(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ar = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ai = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = Complex::new(ar, ai);
    RpcOutcome::ok_with(|w| {
        w.write_u64(a.abs().to_bits());
        w.write_u64(a.phase().to_bits());
    })
}
