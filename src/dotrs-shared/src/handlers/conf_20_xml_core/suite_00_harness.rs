use alloc::format;

use crate::handlers::conf_20_xml_core::common::fnv1a_64;
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 00 (Harness): 通信基盤疎通・ペイロード往復・16 並列負荷ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Xml._Meta.EchoRawBytes", handle_echo_raw_bytes);
    reg.register("Xml._Meta.EchoPrimitives", handle_echo_primitives);
    reg.register("Xml._Meta.ParallelStress", handle_parallel_stress);
}

fn handle_echo_raw_bytes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    RpcOutcome::ok_with(|w| w.write_bytes(data))
}

fn handle_echo_primitives(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let b = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let u8_val = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let i32_val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let u32_val = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let i64_val = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let u64_val = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let i128_val = match reader.read_i128() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let f64_val = match reader.read_f64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let arr = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(b);
        w.write_u8(u8_val);
        w.write_i32(i32_val);
        w.write_u32(u32_val);
        w.write_i64(i64_val);
        w.write_u64(u64_val);
        w.write_i128(i128_val);
        w.write_f64(f64_val);
        w.write_str(text);
        w.write_i32_array(&arr);
    })
}

fn handle_parallel_stress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_id = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let payload = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let expect_error = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if expect_error {
        return RpcOutcome::expected_error(&format!("StressExpectedError:{case_id}"));
    }

    let hash = fnv1a_64(payload);
    let len = match u32::try_from(payload.len()) {
        Ok(v) => v,
        Err(_) => u32::MAX,
    };
    RpcOutcome::ok_with(|w| {
        w.write_u32(case_id);
        w.write_u32(len);
        w.write_u64(hash);
    })
}
