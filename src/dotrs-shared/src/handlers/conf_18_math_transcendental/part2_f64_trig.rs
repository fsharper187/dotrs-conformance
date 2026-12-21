use alloc::format;
use dotrs::System::Math;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Math.TrigUnary", handle_trig_unary);
    reg.register("System.Math.SinCos", handle_sin_cos);
    reg.register("System.Math.Atan2", handle_atan2);
}

fn handle_trig_unary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
        0 => Math::sin(x),
        1 => Math::cos(x),
        2 => Math::tan(x),
        3 => Math::sin_pi(x),
        4 => Math::cos_pi(x),
        5 => Math::tan_pi(x),
        6 => Math::asin(x),
        7 => Math::acos(x),
        8 => Math::atan(x),
        _ => return RpcOutcome::fatal(&format!("不正な Math.TrigUnary op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}

fn handle_sin_cos(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let (s, c) = Math::sin_cos(x);
    RpcOutcome::ok_with(|w| {
        w.write_u64(s.to_bits());
        w.write_u64(c.to_bits());
    })
}

fn handle_atan2(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let y = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let x = match reader.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = Math::atan2(y, x);
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}
