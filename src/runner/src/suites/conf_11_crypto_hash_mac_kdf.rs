use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

mod part1;
mod part1b;
mod part2;
mod part2b;

pub(super) const NS: &str = "System.Security.Cryptography";
pub(super) const ALG_SHA256: u8 = 0;
pub(super) const ALG_SHA384: u8 = 1;
pub(super) const ALG_SHA512: u8 = 2;
pub(super) const ALG_SHA1: u8 = 3;

/// フェーズ 2 ユニット `conf-11`（`System.Security.Cryptography` 前半：CSPRNG・ゼロ化・ハッシュ・MAC・KDF）のテストスイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register(reg);
    part1b::register(reg);
    part2::register(reg);
    part2b::register(reg);
}

pub(super) fn write_opt_bytes(w: &mut PayloadWriter, opt: Option<&[u8]>) {
    w.write_option(opt.as_ref(), |w2, b| w2.write_bytes(b));
}

pub(super) fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let raw = hex.as_bytes();
    if raw.len() % 2 != 0 {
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

pub(super) fn expect_ok_bytes(
    env: &str,
    res: &Result<RpcOutcome, String>,
) -> Result<Vec<u8>, String> {
    let out = match res {
        Ok(o) => o,
        Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
    };
    if out.status != RpcStatus::Ok {
        let detail = String::from_utf8_lossy(&out.payload);
        return Err(format!(
            "[{env}] Status=0 (Ok) を期待しましたが {:?} でした: {detail}",
            out.status
        ));
    }
    let mut reader = PayloadReader::new(&out.payload);
    let bytes = reader
        .read_bytes()
        .map_err(|e| format!("[{env}] バイト列デコード失敗: {e}"))?
        .to_vec();
    reader
        .ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト検出: {e}"))?;
    Ok(bytes)
}

pub(super) fn verify_exact_and_hex(
    resp: &FourEnvResponses,
    expected_hex: &str,
) -> Result<(), String> {
    let expected = decode_hex(expected_hex)
        .ok_or_else(|| format!("期待 Hex 文字列が不正です: {expected_hex}"))?;
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;

    let o = expect_ok_bytes("csharp", orig)?;
    let w = expect_ok_bytes("dotrs-win", &resp.win)?;
    let g = expect_ok_bytes("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_bytes("dotrs-musl", &resp.musl)?;

    for (env, actual) in [
        ("csharp", &o),
        ("dotrs-win", &w),
        ("dotrs-glibc", &g),
        ("dotrs-musl", &m),
    ] {
        if actual != &expected {
            return Err(format!(
                "[{env}] 期待テストベクタ不一致 (actual len={}, expected len={})",
                actual.len(),
                expected.len()
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_dotrs_bytes_and_hex(
    resp: &FourEnvResponses,
    expected_hex: &str,
) -> Result<(), String> {
    let expected = decode_hex(expected_hex)
        .ok_or_else(|| format!("期待 Hex 文字列が不正です: {expected_hex}"))?;
    let w = expect_ok_bytes("dotrs-win", &resp.win)?;
    let g = expect_ok_bytes("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_bytes("dotrs-musl", &resp.musl)?;

    for (env, actual) in [("dotrs-win", &w), ("dotrs-glibc", &g), ("dotrs-musl", &m)] {
        if actual != &expected {
            return Err(format!(
                "[{env}] 期待テストベクタ不一致 (actual len={}, expected len={})",
                actual.len(),
                expected.len()
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_dotrs_bool_true(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = match res {
            Ok(o) => o,
            Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
        };
        if out.status != RpcStatus::Ok {
            let detail = String::from_utf8_lossy(&out.payload);
            return Err(format!(
                "[{env}] Status=0 を期待しましたが {:?}: {detail}",
                out.status
            ));
        }
        let mut r = PayloadReader::new(&out.payload);
        let ok = r
            .read_bool()
            .map_err(|e| format!("[{env}] bool デコード失敗: {e}"))?;
        r.ensure_exhausted()
            .map_err(|e| format!("[{env}] 余剰バイト検出: {e}"))?;
        if !ok {
            return Err(format!("[{env}] 検証フラグが false を返しました"));
        }
    }
    Ok(())
}
