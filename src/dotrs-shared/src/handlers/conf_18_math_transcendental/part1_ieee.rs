use alloc::format;
use dotrs::System::{Math, MathF};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Math.IeeeOps", handle_math_ieee_ops);
    reg.register("System.Math.ILogB", handle_math_ilog_b);
    reg.register("System.Math.IntHelpers", handle_math_int_helpers);
    reg.register("System.MathF.IeeeOps", handle_mathf_ieee_ops);
    reg.register("System.MathF.ILogB", handle_mathf_ilog_b);
}

fn handle_math_ieee_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let x = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let y = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let z = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let n = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match op {
        0 => Math::fused_multiply_add(x, y, z),
        1 => Math::bit_increment(x),
        2 => Math::bit_decrement(x),
        3 => Math::scale_b(x, n),
        4 => Math::copy_sign(x, y),
        5 => Math::ieee_remainder(x, y),
        6 => Math::min(x, y),
        7 => Math::max(x, y),
        8 => Math::min_magnitude(x, y),
        9 => Math::max_magnitude(x, y),
        10 => match Math::try_clamp(x, y, z) {
            Ok(v) => v,
            Err(err) => return RpcOutcome::expected_error(err.message()),
        },
        _ => return RpcOutcome::fatal(&format!("不正な Math.IeeeOps op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}

fn handle_math_ilog_b(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    RpcOutcome::ok_with(|w| w.write_i32(Math::ilog_b(x)))
}

fn handle_math_int_helpers(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    match op {
        0 => {
            let a = match reader.read_i32() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let b = match reader.read_i32() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = reader.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            match Math::div_rem_i32(a, b) {
                Ok((q, r)) => RpcOutcome::ok_with(|w| {
                    w.write_i32(q);
                    w.write_i32(r);
                }),
                Err(err) => RpcOutcome::expected_error(err.message()),
            }
        }
        1 => {
            let a = match reader.read_i64() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let b = match reader.read_i64() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = reader.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            match Math::div_rem_i64(a, b) {
                Ok((q, r)) => RpcOutcome::ok_with(|w| {
                    w.write_i64(q);
                    w.write_i64(r);
                }),
                Err(err) => RpcOutcome::expected_error(err.message()),
            }
        }
        2 => {
            let a = match reader.read_i128() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let b = match reader.read_i128() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = reader.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            match Math::div_rem_i128(a, b) {
                Ok((q, r)) => RpcOutcome::ok_with(|w| {
                    w.write_i128(q);
                    w.write_i128(r);
                }),
                Err(err) => RpcOutcome::expected_error(err.message()),
            }
        }
        3 => {
            let a = match reader.read_i64() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let b = match reader.read_i64() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = reader.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| w.write_i128(Math::big_mul(a, b)))
        }
        4 => {
            let a = match reader.read_u64() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let b = match reader.read_u64() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = reader.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| w.write_u128(Math::big_mul_u64(a, b)))
        }
        _ => RpcOutcome::fatal(&format!("不正な Math.IntHelpers op です: {op}")),
    }
}

fn handle_mathf_ieee_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let x = match reader.read_u32() {
        Ok(v) => f32::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let y = match reader.read_u32() {
        Ok(v) => f32::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let z = match reader.read_u32() {
        Ok(v) => f32::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let n = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match op {
        0 => MathF::fused_multiply_add(x, y, z),
        1 => MathF::bit_increment(x),
        2 => MathF::bit_decrement(x),
        3 => MathF::scale_b(x, n),
        4 => MathF::copy_sign(x, y),
        5 => MathF::ieee_remainder(x, y),
        6 => MathF::min(x, y),
        7 => MathF::max(x, y),
        8 => MathF::min_magnitude(x, y),
        9 => MathF::max_magnitude(x, y),
        10 => match MathF::try_clamp(x, y, z) {
            Ok(v) => v,
            Err(err) => return RpcOutcome::expected_error(err.message()),
        },
        _ => return RpcOutcome::fatal(&format!("不正な MathF.IeeeOps op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u32(res.to_bits()))
}

fn handle_mathf_ilog_b(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x = match reader.read_u32() {
        Ok(v) => f32::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    RpcOutcome::ok_with(|w| w.write_i32(MathF::ilog_b(x)))
}
