use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

mod part1;
mod part2;

/// フェーズ 2 ユニット `conf-17`（`System.Threading` 非同期タスク ＆ `System.Threading.Channels`）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1::register(reg);
    part2::register(reg);
}

pub(super) fn verify_dotrs_only_true(resp: &FourEnvResponses) -> Result<(), String> {
    let w = expect_ok_outcome("dotrs-win", &resp.win)?;
    let g = expect_ok_outcome("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_outcome("dotrs-musl", &resp.musl)?;
    ensure_outcomes_equal("dotrs-glibc", g, w)?;
    ensure_outcomes_equal("dotrs-musl", m, w)?;

    let mut reader = PayloadReader::new(&w.payload);
    let ok = reader
        .read_bool()
        .map_err(|e| format!("dotrs 応答のデコードに失敗しました: {e}"))?;
    reader
        .ensure_exhausted()
        .map_err(|e| format!("dotrs 応答末尾に余剰バイトがあります: {e}"))?;
    if !ok {
        return Err(String::from(
            "dotrs 期待値 true に対して false が返却されました",
        ));
    }
    Ok(())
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
                "[{env}] Status=0 (Ok) を期待しましたが {:?} でした: {detail}",
                out.status
            ))
        }
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn expect_expected_error_outcome(
    env: &str,
    res: &Result<RpcOutcome, String>,
) -> Result<String, String> {
    match res {
        Ok(out) if out.status == RpcStatus::ExpectedError => {
            Ok(String::from(String::from_utf8_lossy(&out.payload)))
        }
        Ok(out) => Err(format!(
            "[{env}] Status=1 (ExpectedError) を期待しましたが {:?} でした",
            out.status
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn ensure_outcomes_equal(
    env: &str,
    actual: &RpcOutcome,
    expected: &RpcOutcome,
) -> Result<(), String> {
    if actual.status != expected.status {
        return Err(format!(
            "[{env}] ステータス不一致 (actual={:?}, expected={:?})",
            actual.status, expected.status
        ));
    }
    if actual.payload != expected.payload {
        return Err(format!(
            "[{env}] ペイロード不一致 (actual={} bytes, expected={} bytes)",
            actual.payload.len(),
            expected.payload.len()
        ));
    }
    Ok(())
}
