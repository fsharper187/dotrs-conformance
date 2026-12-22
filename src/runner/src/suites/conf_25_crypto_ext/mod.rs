mod part1_sha3_shake_hmac;
mod part2_aes_cbc;
mod part3_keccak_blake2b_argon2;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

pub(super) const NS: &str = "System.Security.Cryptography";

/// v1.3 ユニット `conf_25`（SHA-3 / SHAKE / HMAC-SHA3 / Keccak256 / BLAKE2b / Argon2id / AES-CBC）を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1_sha3_shake_hmac::register(reg);
    part2_aes_cbc::register(reg);
    part3_keccak_blake2b_argon2::register(reg);
}

pub(super) fn make_seq(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i & 0xFF) as u8).collect()
}

pub(super) fn make_pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let v = i
                .wrapping_mul(37)
                .wrapping_add((seed as usize).wrapping_mul(13));
            (v & 0xFF) as u8
        })
        .collect()
}

pub(super) fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let raw = hex.as_bytes();
    if raw.len().checked_rem(2) != Some(0) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut i = 0usize;
    while i < raw.len() {
        let hi = hex_nibble(*raw.get(i)?)?;
        let lo = hex_nibble(*raw.get(i.saturating_add(1))?)?;
        out.push((hi << 4) | lo);
        i = i.saturating_add(2);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn expect_ok_outcome<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    let out = res
        .as_ref()
        .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
    if out.status != RpcStatus::Ok {
        let detail = String::from_utf8_lossy(&out.payload);
        return Err(format!(
            "[{env}] Status=0 (Ok) を期待しましたが {:?} でした: {detail}",
            out.status
        ));
    }
    Ok(out)
}

pub(super) fn expect_err_outcome(
    env: &str,
    res: &Result<RpcOutcome, String>,
) -> Result<(), String> {
    let out = res
        .as_ref()
        .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
    if out.status != RpcStatus::ExpectedError {
        return Err(format!(
            "[{env}] Status=1 (ExpectedError) を期待しましたが {:?} (payload {}B) でした",
            out.status,
            out.payload.len()
        ));
    }
    Ok(())
}

pub(super) fn verify_csharp_missing_and_dotrs_bytes(
    resp: &FourEnvResponses,
    expected_hex: Option<&str>,
) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答が欠落しています"))?;
    expect_err_outcome("csharp", orig)?;

    let w = read_single_bytes("dotrs-win", expect_ok_outcome("dotrs-win", &resp.win)?)?;
    let g = read_single_bytes(
        "dotrs-glibc",
        expect_ok_outcome("dotrs-glibc", &resp.glibc)?,
    )?;
    let m = read_single_bytes("dotrs-musl", expect_ok_outcome("dotrs-musl", &resp.musl)?)?;
    if g != w || m != w {
        return Err(String::from("dotrs 3 環境間でバイト列が一致しません"));
    }
    if let Some(hex) = expected_hex {
        let exp = decode_hex(hex).ok_or_else(|| format!("期待 Hex 不正: {hex}"))?;
        if w != exp {
            return Err(format!(
                "期待テストベクタ不一致 (actual={}B, expected={}B)",
                w.len(),
                exp.len()
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_csharp_missing_and_dotrs_err(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答が欠落しています"))?;
    expect_err_outcome("csharp", orig)?;
    expect_err_outcome("dotrs-win", &resp.win)?;
    expect_err_outcome("dotrs-glibc", &resp.glibc)?;
    expect_err_outcome("dotrs-musl", &resp.musl)?;
    Ok(())
}

pub(super) fn read_single_bytes(env: &str, out: &RpcOutcome) -> Result<Vec<u8>, String> {
    let mut r = PayloadReader::new(&out.payload);
    let data = r
        .read_bytes()
        .map_err(|e| format!("[{env}] bytes デコード失敗: {e}"))?
        .to_vec();
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
    Ok(data)
}

pub(super) fn read_single_bool(env: &str, out: &RpcOutcome) -> Result<bool, String> {
    let mut r = PayloadReader::new(&out.payload);
    let val = r
        .read_bool()
        .map_err(|e| format!("[{env}] bool デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
    Ok(val)
}

pub(super) fn read_flagged_bytes(env: &str, out: &RpcOutcome) -> Result<Option<Vec<u8>>, String> {
    let mut r = PayloadReader::new(&out.payload);
    let supported = r
        .read_bool()
        .map_err(|e| format!("[{env}] supported フラグ読取失敗: {e}"))?;
    let val = if supported {
        Some(
            r.read_bytes()
                .map_err(|e| format!("[{env}] bytes 読取失敗: {e}"))?
                .to_vec(),
        )
    } else {
        None
    };
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
    Ok(val)
}

pub(super) fn read_flagged_bytes_array(
    env: &str,
    out: &RpcOutcome,
) -> Result<Option<Vec<Vec<u8>>>, String> {
    let mut r = PayloadReader::new(&out.payload);
    let supported = r
        .read_bool()
        .map_err(|e| format!("[{env}] supported フラグ読取失敗: {e}"))?;
    let val = if supported {
        Some(
            r.read_bytes_array()
                .map_err(|e| format!("[{env}] bytes[] 読取失敗: {e}"))?,
        )
    } else {
        None
    };
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
    Ok(val)
}
