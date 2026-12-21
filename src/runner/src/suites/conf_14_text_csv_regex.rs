use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

mod csv_suite;
mod regex_diff_suite;
mod regex_suite;

/// フェーズ 2 ユニット `conf-14`（`System.Text.Csv` / `System.Text.RegularExpressions`）適合テストスイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    csv_suite::register(reg);
    regex_suite::register(reg);
    regex_diff_suite::register(reg);
}

pub(crate) fn check_dotrs_three_eq_ok<'a>(
    resp: &'a FourEnvResponses,
) -> Result<&'a RpcOutcome, String> {
    let w = check_single_ok("dotrs-win", &resp.win)?;
    let g = check_single_ok("dotrs-glibc", &resp.glibc)?;
    let m = check_single_ok("dotrs-musl", &resp.musl)?;
    if g.payload != w.payload {
        return Err(String::from(
            "dotrs-glibc と dotrs-win の出力ペイロードが不一致です",
        ));
    }
    if m.payload != w.payload {
        return Err(String::from(
            "dotrs-musl と dotrs-win の出力ペイロードが不一致です",
        ));
    }
    Ok(w)
}

pub(crate) fn check_dotrs_three_eq_err(
    resp: &FourEnvResponses,
    expected_prefix: &str,
) -> Result<(), String> {
    let w = check_single_err("dotrs-win", &resp.win)?;
    let g = check_single_err("dotrs-glibc", &resp.glibc)?;
    let m = check_single_err("dotrs-musl", &resp.musl)?;
    if g.payload != w.payload || m.payload != w.payload {
        return Err(String::from("dotrs 3 環境間でエラー詳細が不一致です"));
    }
    let detail = String::from_utf8_lossy(&w.payload);
    if !detail.starts_with(expected_prefix) {
        return Err(format!(
            "期待エラー接頭辞不一致: actual={detail}, expected_prefix={expected_prefix}"
        ));
    }
    Ok(())
}

fn check_single_ok<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok => Ok(o),
        Ok(o) => Err(format!(
            "[{env}] Ok を期待しましたが {:?}: {}",
            o.status,
            String::from_utf8_lossy(&o.payload)
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn check_single_err<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::ExpectedError => Ok(o),
        Ok(o) => Err(format!(
            "[{env}] ExpectedError を期待しましたが {:?} でした",
            o.status
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}
