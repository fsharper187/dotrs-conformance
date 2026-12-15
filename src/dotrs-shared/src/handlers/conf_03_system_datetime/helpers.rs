use alloc::string::String;

use crate::protocol::{PayloadReader, RpcOutcome};

pub fn read_u8(r: &mut PayloadReader<'_>) -> Result<u8, RpcOutcome> {
    r.read_u8().map_err(|e| RpcOutcome::fatal(&e))
}

pub fn read_u16(r: &mut PayloadReader<'_>) -> Result<u16, RpcOutcome> {
    r.read_u16().map_err(|e| RpcOutcome::fatal(&e))
}

pub fn read_i32(r: &mut PayloadReader<'_>) -> Result<i32, RpcOutcome> {
    r.read_i32().map_err(|e| RpcOutcome::fatal(&e))
}

pub fn read_u32(r: &mut PayloadReader<'_>) -> Result<u32, RpcOutcome> {
    r.read_u32().map_err(|e| RpcOutcome::fatal(&e))
}

pub fn read_i64(r: &mut PayloadReader<'_>) -> Result<i64, RpcOutcome> {
    r.read_i64().map_err(|e| RpcOutcome::fatal(&e))
}

pub fn read_u64(r: &mut PayloadReader<'_>) -> Result<u64, RpcOutcome> {
    r.read_u64().map_err(|e| RpcOutcome::fatal(&e))
}

pub fn read_i128(r: &mut PayloadReader<'_>) -> Result<i128, RpcOutcome> {
    r.read_i128().map_err(|e| RpcOutcome::fatal(&e))
}

pub fn read_string(r: &mut PayloadReader<'_>) -> Result<String, RpcOutcome> {
    r.read_string().map_err(|e| RpcOutcome::fatal(&e))
}

pub fn finish(r: &PayloadReader<'_>) -> Result<(), RpcOutcome> {
    r.ensure_exhausted().map_err(|e| RpcOutcome::fatal(&e))
}
