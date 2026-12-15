use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

mod part1;
mod part2;

/// フェーズ 2 ユニット `conf-07`（System.IO 後半：ファイルシステム・監視）のテストスイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register(reg);
    part2::register(reg);
}

pub(super) fn expect_ok_env<'a>(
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

pub(super) fn expect_expected_error_env(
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

pub(super) fn expect_orig<'a>(
    resp: &'a FourEnvResponses,
) -> Result<&'a Result<RpcOutcome, String>, String> {
    resp.original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))
}

pub(super) fn verify_dotrs_ok_bool_true(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_env(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let flag = r
            .read_bool()
            .map_err(|e| format!("[{env}] bool デコード失敗: {e}"))?;
        r.ensure_exhausted()
            .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
        if !flag {
            return Err(format!("[{env}] 検証結果フラグが false でした"));
        }
    }
    Ok(())
}
