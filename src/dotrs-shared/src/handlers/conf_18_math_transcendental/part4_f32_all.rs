use alloc::format;
use dotrs::System::MathF;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.MathF.TransUnary", handle_trans_unary);
    reg.register("System.MathF.SinCos", handle_sin_cos);
    reg.register("System.MathF.TransBinary", handle_trans_binary);
}

fn handle_trans_unary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let x = match reader.read_u32() {
        Ok(v) => f32::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match op {
        0 => MathF::sin(x),
        1 => MathF::cos(x),
        2 => MathF::tan(x),
        3 => MathF::sin_pi(x),
        4 => MathF::cos_pi(x),
        5 => MathF::tan_pi(x),
        6 => MathF::asin(x),
        7 => MathF::acos(x),
        8 => MathF::atan(x),
        9 => MathF::exp(x),
        10 => MathF::exp2(x),
        11 => MathF::exp10(x),
        12 => MathF::exp_m1(x),
        13 => MathF::ln(x),
        14 => MathF::ln_1p(x),
        15 => MathF::log2(x),
        16 => MathF::log10(x),
        17 => MathF::cbrt(x),
        18 => MathF::sinh(x),
        19 => MathF::cosh(x),
        20 => MathF::tanh(x),
        21 => MathF::asinh(x),
        22 => MathF::acosh(x),
        23 => MathF::atanh(x),
        _ => return RpcOutcome::fatal(&format!("不正な MathF.TransUnary op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u32(res.to_bits()))
}

fn handle_sin_cos(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x = match reader.read_u32() {
        Ok(v) => f32::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let (s, c) = MathF::sin_cos(x);
    RpcOutcome::ok_with(|w| {
        w.write_u32(s.to_bits());
        w.write_u32(c.to_bits());
    })
}

fn handle_trans_binary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match op {
        0 => MathF::atan2(x, y),
        1 => MathF::log_with_base(x, y),
        2 => MathF::pow(x, y),
        3 => MathF::hypot(x, y),
        _ => return RpcOutcome::fatal(&format!("不正な MathF.TransBinary op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u32(res.to_bits()))
}
