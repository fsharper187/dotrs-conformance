use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

mod encoding_ext_tests;
mod encoding_tests;
mod fixed_field_tests;
mod glob_width_kana_tests;
mod kv_tests;
mod stream_tests;

/// フェーズ 2 ユニット `conf-13`（`System.Text`）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    kv_tests::register(reg);
    glob_width_kana_tests::register(reg);
    encoding_tests::register(reg);
    encoding_ext_tests::register(reg);
    fixed_field_tests::register(reg);
    stream_tests::register(reg);
}

pub(crate) fn expect_ok_outcome<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(out) if out.status == RpcStatus::Ok => Ok(out),
        Ok(out) => {
            let detail = String::from_utf8_lossy(&out.payload);
            Err(format!(
                "[{env}] Ok を期待しましたが {:?} でした: {detail}",
                out.status
            ))
        }
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(crate) fn expect_expected_error_outcome(
    env: &str,
    res: &Result<RpcOutcome, String>,
) -> Result<(), String> {
    match res {
        Ok(out) if out.status == RpcStatus::ExpectedError => Ok(()),
        Ok(out) => Err(format!(
            "[{env}] ExpectedError を期待しましたが {:?} ({} bytes) でした",
            out.status,
            out.payload.len()
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(crate) fn expect_orig_outcome<'a>(
    resp: &'a FourEnvResponses,
) -> Result<&'a RpcOutcome, String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    match orig {
        Ok(out) if out.status == RpcStatus::Ok || out.status == RpcStatus::ExpectedError => Ok(out),
        Ok(out) => Err(format!("[csharp] 予期しないステータス: {:?}", out.status)),
        Err(e) => Err(format!("[csharp] 通信エラー: {e}")),
    }
}

pub(crate) fn verify_dotrs_three_ok(resp: &FourEnvResponses) -> Result<&[u8], String> {
    let w = expect_ok_outcome("dotrs-win", &resp.win)?;
    let g = expect_ok_outcome("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_outcome("dotrs-musl", &resp.musl)?;
    if g.payload != w.payload {
        return Err(format!(
            "[dotrs-glibc] win とのペイロード不一致 (glibc={}B, win={}B)",
            g.payload.len(),
            w.payload.len()
        ));
    }
    if m.payload != w.payload {
        return Err(format!(
            "[dotrs-musl] win とのペイロード不一致 (musl={}B, win={}B)",
            m.payload.len(),
            w.payload.len()
        ));
    }
    Ok(&w.payload)
}

pub(crate) fn verify_dotrs_three_expected_error(resp: &FourEnvResponses) -> Result<(), String> {
    expect_expected_error_outcome("dotrs-win", &resp.win)?;
    expect_expected_error_outcome("dotrs-glibc", &resp.glibc)?;
    expect_expected_error_outcome("dotrs-musl", &resp.musl)?;
    Ok(())
}

pub(crate) fn read_single_bool(payload: &[u8]) -> Result<bool, String> {
    let mut r = PayloadReader::new(payload);
    let v = r.read_bool()?;
    r.ensure_exhausted()?;
    Ok(v)
}

pub(crate) fn read_single_u32(payload: &[u8]) -> Result<u32, String> {
    let mut r = PayloadReader::new(payload);
    let v = r.read_u32()?;
    r.ensure_exhausted()?;
    Ok(v)
}

pub(crate) fn read_single_str(payload: &[u8]) -> Result<&str, String> {
    let mut r = PayloadReader::new(payload);
    let v = r.read_str()?;
    r.ensure_exhausted()?;
    Ok(v)
}

pub(crate) fn read_single_bytes(payload: &[u8]) -> Result<&[u8], String> {
    let mut r = PayloadReader::new(payload);
    let v = r.read_bytes()?;
    r.ensure_exhausted()?;
    Ok(v)
}

pub(crate) fn check_eq<T: PartialEq + core::fmt::Debug>(
    label: &str,
    actual: T,
    expected: T,
) -> Result<(), String> {
    if actual != expected {
        return Err(format!(
            "{label} 不一致: actual={actual:?}, expected={expected:?}"
        ));
    }
    Ok(())
}

pub(crate) fn verify_changed_bool(
    resp: &FourEnvResponses,
    expected_csharp: bool,
    expected_dotrs: bool,
) -> Result<(), String> {
    let orig = expect_orig_outcome(resp)?;
    if orig.status != RpcStatus::Ok {
        return Err(format!(
            "[csharp] Ok を期待しましたが {:?} でした",
            orig.status
        ));
    }
    let csharp_val = read_single_bool(&orig.payload)?;
    check_eq("csharp bool", csharp_val, expected_csharp)?;

    let dotrs_payload = verify_dotrs_three_ok(resp)?;
    let dotrs_val = read_single_bool(dotrs_payload)?;
    check_eq("dotrs bool", dotrs_val, expected_dotrs)?;
    Ok(())
}
