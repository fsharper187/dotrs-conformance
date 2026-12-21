use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

mod part1;
mod part2;
mod part3;

const NS_SEC: &str = "System.Net.Security";
const NS_SSE: &str = "System.Net.ServerSentEvents";
const NS_WS: &str = "System.Net.WebSockets";

/// フェーズ 2 ユニット `conf-09` の適合テストスイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register(reg);
    part2::register(reg);
    part3::register(reg);
}

pub(super) fn expect_ok_outcome<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(out) if out.status == RpcStatus::Ok => Ok(out),
        Ok(out) => {
            let detail = String::from_utf8_lossy(&out.payload);
            Err(format!(
                "[{env}] Ok を期待しましたが {:?}: {detail}",
                out.status
            ))
        }
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn expect_err_outcome(
    env: &str,
    res: &Result<RpcOutcome, String>,
) -> Result<(), String> {
    match res {
        Ok(out) if out.status == RpcStatus::ExpectedError => Ok(()),
        Ok(out) => Err(format!(
            "[{env}] ExpectedError を期待しましたが {:?} でした",
            out.status
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn ensure_dotrs_outcomes_match(resp: &FourEnvResponses) -> Result<&RpcOutcome, String> {
    let w = expect_ok_outcome("dotrs-win", &resp.win)?;
    let g = expect_ok_outcome("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_outcome("dotrs-musl", &resp.musl)?;
    if g.payload != w.payload {
        return Err(String::from(
            "[dotrs-glibc] dotrs-win と応答ペイロードが不一致です",
        ));
    }
    if m.payload != w.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-win と応答ペイロードが不一致です",
        ));
    }
    Ok(w)
}

pub(super) fn verify_single_bool_true(resp: &FourEnvResponses) -> Result<(), String> {
    let w = ensure_dotrs_outcomes_match(resp)?;
    let mut r = PayloadReader::new(&w.payload);
    let val = r
        .read_bool()
        .map_err(|e| format!("bool デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("余剰バイト: {e}"))?;
    if !val {
        return Err(String::from("期待値 true に対して false が返却されました"));
    }
    Ok(())
}

pub(super) fn verify_four_bools_true(resp: &FourEnvResponses) -> Result<(), String> {
    let w = ensure_dotrs_outcomes_match(resp)?;
    let mut r = PayloadReader::new(&w.payload);
    for idx in 0..4u8 {
        let val = r
            .read_bool()
            .map_err(|e| format!("bool[{idx}] デコード失敗: {e}"))?;
        if !val {
            return Err(format!("bool[{idx}] が false でした"));
        }
    }
    r.ensure_exhausted()
        .map_err(|e| format!("余剰バイト: {e}"))?;
    Ok(())
}

pub(super) fn verify_dotrs_expected_error(resp: &FourEnvResponses) -> Result<(), String> {
    expect_err_outcome("dotrs-win", &resp.win)?;
    expect_err_outcome("dotrs-glibc", &resp.glibc)?;
    expect_err_outcome("dotrs-musl", &resp.musl)?;
    Ok(())
}
