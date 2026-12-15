use alloc::format;
use dotrs::System::{Math, MathF};

use super::decimal_handlers::parse_rounding_mode;
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Math.Constants", handle_math_constants);
    reg.register("System.Math.Unary", handle_math_unary);
    reg.register("System.Math.CopySign", handle_math_copysign);
    reg.register("System.Math.RoundWithMode", handle_math_round_with_mode);
    reg.register("System.Math.Signum", handle_math_signum);
    reg.register("System.Math.Fract", handle_math_fract);

    reg.register("System.MathF.Constants", handle_mathf_constants);
    reg.register("System.MathF.Unary", handle_mathf_unary);
    reg.register("System.MathF.CopySign", handle_mathf_copysign);
    reg.register("System.MathF.RoundWithMode", handle_mathf_round_with_mode);
    reg.register("System.MathF.Signum", handle_mathf_signum);
    reg.register("System.MathF.Fract", handle_mathf_fract);
}

fn handle_math_constants(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let val = match kind {
        0 => Math::PI,
        1 => Math::E,
        2 => Math::TAU,
        3 => Math::SQRT_2,
        4 => Math::LN_2,
        5 => Math::LN_10,
        _ => return RpcOutcome::fatal(&format!("不正な Math 定数種別です: {kind}")),
    };
    RpcOutcome::ok_with(|w| w.write_u64(val.to_bits()))
}

fn handle_math_unary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let x_bits = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let x = f64::from_bits(x_bits);
    let res = match op {
        0 => Math::abs(x),
        1 => Math::trunc(x),
        2 => Math::floor(x),
        3 => Math::ceil(x),
        4 => Math::round(x),
        5 => Math::round_away_from_zero(x),
        6 => Math::sqrt(x),
        _ => return RpcOutcome::fatal(&format!("不正な Math op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}

fn handle_math_copysign(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x_bits = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let y_bits = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = Math::copysign(f64::from_bits(x_bits), f64::from_bits(y_bits));
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}

fn handle_math_round_with_mode(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x_bits = match reader.read_u64() {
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

    let res = Math::round_with_mode(f64::from_bits(x_bits), mode);
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}

fn handle_math_signum(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x_bits = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = Math::signum(f64::from_bits(x_bits));
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}

fn handle_math_fract(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x_bits = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = Math::fract(f64::from_bits(x_bits));
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}

fn handle_mathf_constants(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let val = match kind {
        0 => MathF::PI,
        1 => MathF::E,
        2 => MathF::TAU,
        3 => MathF::SQRT_2,
        4 => MathF::LN_2,
        5 => MathF::LN_10,
        _ => return RpcOutcome::fatal(&format!("不正な MathF 定数種別です: {kind}")),
    };
    RpcOutcome::ok_with(|w| w.write_u32(val.to_bits()))
}

fn handle_mathf_unary(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let x_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let x = f32::from_bits(x_bits);
    let res = match op {
        0 => MathF::abs(x),
        1 => MathF::trunc(x),
        2 => MathF::floor(x),
        3 => MathF::ceil(x),
        4 => MathF::round(x),
        5 => MathF::round_away_from_zero(x),
        6 => MathF::sqrt(x),
        _ => return RpcOutcome::fatal(&format!("不正な MathF op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u32(res.to_bits()))
}

fn handle_mathf_copysign(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let y_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = MathF::copysign(f32::from_bits(x_bits), f32::from_bits(y_bits));
    RpcOutcome::ok_with(|w| w.write_u32(res.to_bits()))
}

fn handle_mathf_round_with_mode(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x_bits = match reader.read_u32() {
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

    let res = MathF::round_with_mode(f32::from_bits(x_bits), mode);
    RpcOutcome::ok_with(|w| w.write_u32(res.to_bits()))
}

fn handle_mathf_signum(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = MathF::signum(f32::from_bits(x_bits));
    RpcOutcome::ok_with(|w| w.write_u32(res.to_bits()))
}

fn handle_mathf_fract(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let x_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = MathF::fract(f32::from_bits(x_bits));
    RpcOutcome::ok_with(|w| w.write_u32(res.to_bits()))
}
