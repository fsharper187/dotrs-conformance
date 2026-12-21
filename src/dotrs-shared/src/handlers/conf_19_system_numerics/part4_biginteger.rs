use alloc::format;
use alloc::string::ToString;
use dotrs::System::Numerics::BigInteger;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Numerics.BigInteger.Primitives", handle_primitives);
    reg.register("System.Numerics.BigInteger.Inspect", handle_inspect);
    reg.register(
        "System.Numerics.BigInteger.GetByteCount",
        handle_get_byte_count,
    );
    reg.register("System.Numerics.BigInteger.Bytes", handle_bytes);
    reg.register("System.Numerics.BigInteger.Arith", handle_arith);
    reg.register("System.Numerics.BigInteger.Bitwise", handle_bitwise);
    reg.register("System.Numerics.BigInteger.Format", handle_format);
    reg.register("System.Numerics.BigInteger.Logs", handle_logs);
}

fn handle_primitives(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    match op {
        0 => {
            let v = match r.read_i64() {
                Ok(x) => x,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| w.write_str(&BigInteger::from_i64(v).to_string()))
        }
        1 => {
            let v = match r.read_u64() {
                Ok(x) => x,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| w.write_str(&BigInteger::from_u64(v).to_string()))
        }
        2 => {
            let v = match r.read_i128() {
                Ok(x) => x,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| w.write_str(&BigInteger::from_i128(v).to_string()))
        }
        3 => {
            let v = match r.read_u128() {
                Ok(x) => x,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| w.write_str(&BigInteger::from_u128(v).to_string()))
        }
        4..=8 => {
            let s = match r.read_str() {
                Ok(x) => x,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            let bi = match BigInteger::parse(s) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            match op {
                4 => match bi.try_to_i64() {
                    Some(v) => RpcOutcome::ok_with(|w| w.write_i64(v)),
                    None => RpcOutcome::expected_error("i64 範囲外"),
                },
                5 => match bi.try_to_u64() {
                    Some(v) => RpcOutcome::ok_with(|w| w.write_u64(v)),
                    None => RpcOutcome::expected_error("u64 範囲外"),
                },
                6 => match bi.try_to_i128() {
                    Some(v) => RpcOutcome::ok_with(|w| w.write_i128(v)),
                    None => RpcOutcome::expected_error("i128 範囲外"),
                },
                7 => match bi.try_to_u128() {
                    Some(v) => RpcOutcome::ok_with(|w| w.write_u128(v)),
                    None => RpcOutcome::expected_error("u128 範囲外"),
                },
                _ => RpcOutcome::ok_with(|w| w.write_u64(bi.to_f64().to_bits())),
            }
        }
        _ => RpcOutcome::fatal(&format!("不正な BigInteger.Primitives op です: {op}")),
    }
}

fn handle_inspect(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let s = match r.read_str() {
        Ok(x) => x,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let bi = match BigInteger::parse(s) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let byte_count = match bi.get_byte_count(false) {
        Ok(c) => c as u64,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    RpcOutcome::ok_with(|w| {
        w.write_i32(bi.sign());
        w.write_bool(bi.is_zero());
        w.write_bool(bi.is_one());
        w.write_bool(bi.is_even());
        w.write_bool(bi.is_power_of_two());
        w.write_u64(byte_count);
        w.write_u64(bi.get_bit_length() as u64);
    })
}

fn handle_get_byte_count(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let s = match r.read_str() {
        Ok(x) => x,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_unsigned = match r.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let bi = match BigInteger::parse(s) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match bi.get_byte_count(is_unsigned) {
        Ok(c) => RpcOutcome::ok_with(|w| w.write_u64(c as u64)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_bytes(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_unsigned = match r.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_big_endian = match r.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    match op {
        0 => {
            let s = match r.read_str() {
                Ok(x) => x,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            let bi = match BigInteger::parse(s) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            let bytes = if is_big_endian {
                bi.try_to_bytes_be(is_unsigned)
            } else {
                bi.try_to_bytes_le(is_unsigned)
            };
            let bytes = match bytes {
                Ok(b) => b,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            let round_trip = if is_big_endian {
                BigInteger::from_bytes_be(&bytes, is_unsigned)
            } else {
                BigInteger::from_bytes_le(&bytes, is_unsigned)
            };
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&bytes);
                w.write_str(&round_trip.to_string());
            })
        }
        1 => {
            let bytes = match r.read_bytes() {
                Ok(b) => b,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            let bi = if is_big_endian {
                BigInteger::from_bytes_be(bytes, is_unsigned)
            } else {
                BigInteger::from_bytes_le(bytes, is_unsigned)
            };
            RpcOutcome::ok_with(|w| w.write_str(&bi.to_string()))
        }
        _ => RpcOutcome::fatal(&format!("不正な BigInteger.Bytes op です: {op}")),
    }
}

fn handle_arith(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a_str = match r.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b_str = match r.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let c_str = match r.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let u_exp = match r.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = match BigInteger::parse(a_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let b = match BigInteger::parse(b_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };

    match op {
        0 => RpcOutcome::ok_with(|w| w.write_str(&(&a + &b).to_string())),
        1 => RpcOutcome::ok_with(|w| w.write_str(&(&a - &b).to_string())),
        2 => RpcOutcome::ok_with(|w| w.write_str(&(&a * &b).to_string())),
        3 => RpcOutcome::ok_with(|w| w.write_str(&(-&a).to_string())),
        4 => RpcOutcome::ok_with(|w| w.write_str(&a.abs().to_string())),
        5 => match a.div_rem(&b) {
            Ok((q, rem)) => RpcOutcome::ok_with(|w| {
                w.write_str(&q.to_string());
                w.write_str(&rem.to_string());
            }),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        6 => match a.checked_div(&b) {
            Some(q) => RpcOutcome::ok_with(|w| w.write_str(&q.to_string())),
            None => RpcOutcome::expected_error("BigInteger ゼロ除算"),
        },
        7 => match a.checked_rem(&b) {
            Some(rem) => RpcOutcome::ok_with(|w| w.write_str(&rem.to_string())),
            None => RpcOutcome::expected_error("BigInteger ゼロ剰余"),
        },
        8 => match a.pow(u_exp) {
            Ok(v) => RpcOutcome::ok_with(|w| w.write_str(&v.to_string())),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        9 => {
            let c = match BigInteger::parse(c_str) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            match BigInteger::mod_pow(&a, &b, &c) {
                Ok(v) => RpcOutcome::ok_with(|w| w.write_str(&v.to_string())),
                Err(e) => RpcOutcome::expected_error(e.message()),
            }
        }
        10 => RpcOutcome::ok_with(|w| {
            w.write_str(&BigInteger::greatest_common_divisor(&a, &b).to_string())
        }),
        _ => RpcOutcome::fatal(&format!("不正な BigInteger.Arith op です: {op}")),
    }
}

fn handle_bitwise(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a_str = match r.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b_str = match r.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let shift = match r.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = match BigInteger::parse(a_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let b = match BigInteger::parse(b_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let shift_usize = if shift < 0 {
        return RpcOutcome::fatal("負のビットシフトは未サポートです");
    } else {
        shift as usize
    };

    let res = match op {
        0 => &a & &b,
        1 => &a | &b,
        2 => &a ^ &b,
        3 => !&a,
        4 => &a << shift_usize,
        5 => &a >> shift_usize,
        _ => return RpcOutcome::fatal(&format!("不正な BigInteger.Bitwise op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_str(&res.to_string()))
}

fn handle_format(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match r.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match op {
        0 => match BigInteger::parse(text) {
            Ok(bi) => RpcOutcome::ok_with(|w| w.write_str(&bi.to_string())),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        1 => match BigInteger::parse_hex(text, false) {
            Ok(bi) => RpcOutcome::ok_with(|w| {
                w.write_str(&bi.to_string());
                w.write_str(&bi.to_hex_string(false));
            }),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        2 => match BigInteger::parse(text) {
            Ok(bi) => RpcOutcome::ok_with(|w| w.write_str(&bi.to_hex_string(false))),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        _ => RpcOutcome::fatal(&format!("不正な BigInteger.Format op です: {op}")),
    }
}

fn handle_logs(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a_str = match r.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let base_val = match r.read_u64() {
        Ok(v) => f64::from_bits(v),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = match BigInteger::parse(a_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let res = match op {
        0 => a.ln(),
        1 => a.log(base_val),
        2 => a.log10(),
        3 => a.log2(),
        _ => return RpcOutcome::fatal(&format!("不正な BigInteger.Logs op です: {op}")),
    };
    RpcOutcome::ok_with(|w| w.write_u64(res.to_bits()))
}
