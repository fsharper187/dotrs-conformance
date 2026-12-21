use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

pub fn expect_ok<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok => Ok(o),
        Ok(o) => {
            let msg = String::from_utf8_lossy(&o.payload);
            Err(format!(
                "[{env}] Ok を期待しましたが {:?} でした: {msg}",
                o.status
            ))
        }
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub fn expect_err(env: &str, res: &Result<RpcOutcome, String>) -> Result<(), String> {
    match res {
        Ok(o) if o.status == RpcStatus::ExpectedError => Ok(()),
        Ok(o) => Err(format!(
            "[{env}] ExpectedError を期待しましたが {:?} でした",
            o.status
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub fn orig_resp(resp: &FourEnvResponses) -> Result<&Result<RpcOutcome, String>, String> {
    resp.original
        .as_ref()
        .ok_or_else(|| String::from("csharp (Original) 応答が欠落しています"))
}

pub fn check_dotrs_3env_ok<'a>(resp: &'a FourEnvResponses) -> Result<&'a [u8], String> {
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    if w.payload != g.payload {
        return Err(String::from(
            "dotrs-win と dotrs-glibc のペイロードが不一致です",
        ));
    }
    if w.payload != m.payload {
        return Err(String::from(
            "dotrs-win と dotrs-musl のペイロードが不一致です",
        ));
    }
    Ok(&w.payload)
}

pub fn check_dotrs_3env_err(resp: &FourEnvResponses) -> Result<(), String> {
    expect_err("dotrs-win", &resp.win)?;
    expect_err("dotrs-glibc", &resp.glibc)?;
    expect_err("dotrs-musl", &resp.musl)?;
    Ok(())
}

pub fn check_csharp_ok_str(resp: &FourEnvResponses, expected: &str) -> Result<(), String> {
    let orig = expect_ok("csharp", orig_resp(resp)?)?;
    let mut r = PayloadReader::new(&orig.payload);
    let actual = r
        .read_str()
        .map_err(|e| format!("[csharp] str デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[csharp] 余剰バイト: {e}"))?;
    if actual != expected {
        return Err(format!(
            "[csharp] 文字列不一致: actual={actual}, expected={expected}"
        ));
    }
    Ok(())
}

pub fn check_dotrs_ok_str(resp: &FourEnvResponses, expected: &str) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let actual = r
        .read_str()
        .map_err(|e| format!("[dotrs] str デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[dotrs] 余剰バイト: {e}"))?;
    if actual != expected {
        return Err(format!(
            "[dotrs] 文字列不一致: actual={actual}, expected={expected}"
        ));
    }
    Ok(())
}

pub fn check_dotrs_ok_i128(resp: &FourEnvResponses, expected: i128) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let actual = r
        .read_i128()
        .map_err(|e| format!("[dotrs] i128 デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[dotrs] 余剰バイト: {e}"))?;
    if actual != expected {
        return Err(format!(
            "[dotrs] i128 不一致: actual={actual}, expected={expected}"
        ));
    }
    Ok(())
}

pub fn check_dotrs_ok_bool(resp: &FourEnvResponses, expected: bool) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let actual = r
        .read_bool()
        .map_err(|e| format!("[dotrs] bool デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[dotrs] 余剰バイト: {e}"))?;
    if actual != expected {
        return Err(format!(
            "[dotrs] bool 不一致: actual={actual}, expected={expected}"
        ));
    }
    Ok(())
}

pub fn check_dotrs_ok_u8(resp: &FourEnvResponses, expected: u8) -> Result<(), String> {
    let payload = check_dotrs_3env_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let actual = r
        .read_u8()
        .map_err(|e| format!("[dotrs] u8 デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[dotrs] 余剰バイト: {e}"))?;
    if actual != expected {
        return Err(format!(
            "[dotrs] u8 不一致: actual={actual}, expected={expected}"
        ));
    }
    Ok(())
}

pub fn check_changed_csharp_err_dotrs_i128(
    resp: &FourEnvResponses,
    expected: i128,
) -> Result<(), String> {
    expect_err("csharp", orig_resp(resp)?)?;
    check_dotrs_ok_i128(resp, expected)
}

pub fn check_changed_csharp_err_dotrs_bool(
    resp: &FourEnvResponses,
    expected: bool,
) -> Result<(), String> {
    expect_err("csharp", orig_resp(resp)?)?;
    check_dotrs_ok_bool(resp, expected)
}

pub fn check_changed_csharp_err_dotrs_u8(
    resp: &FourEnvResponses,
    expected: u8,
) -> Result<(), String> {
    expect_err("csharp", orig_resp(resp)?)?;
    check_dotrs_ok_u8(resp, expected)
}

pub fn check_changed_csharp_ok_dotrs_err(resp: &FourEnvResponses) -> Result<(), String> {
    let _ = expect_ok("csharp", orig_resp(resp)?)?;
    check_dotrs_3env_err(resp)
}

pub fn check_changed_str_pair(
    resp: &FourEnvResponses,
    csharp_expected: &str,
    dotrs_expected: &str,
) -> Result<(), String> {
    check_csharp_ok_str(resp, csharp_expected)?;
    check_dotrs_ok_str(resp, dotrs_expected)
}
