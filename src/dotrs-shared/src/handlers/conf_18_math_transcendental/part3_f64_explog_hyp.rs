use alloc::format;
use dotrs::System::Math;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Math.ExpLogHypUnary", handle_unary);
    reg.register("System.Math.ExpLogHypBinary", handle_binary);
}

fn handle_unary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let x = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match op {
        0 => Math::exp(x),
        1 => Math::exp2(x),
        2 => Math::exp10(x),
        3 => Math::exp_m1(x),
        4 => Math::ln(x),
        5 => Math::ln_1p(x),
        6 => Math::log2(x),
        7 => Math::log10(x),
        8 => Math::cbrt(x),
        9 => Math::sinh(x),
        10 => Math::cosh(x),
        11 => Math::tanh(x),
        12 => Math::asinh(x),
        13 => Math::acosh(x),
        14 => Math::atanh(x),
        _ => return RpcOutcome::fatal(&format!("不正な Math.ExpLogHypUnary op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}

fn handle_binary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match op {
        0 => Math::log_with_base(x, y),
        1 => Math::pow(x, y),
        2 => Math::hypot(x, y),
        _ => return RpcOutcome::fatal(&format!("不正な Math.ExpLogHypBinary op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}
