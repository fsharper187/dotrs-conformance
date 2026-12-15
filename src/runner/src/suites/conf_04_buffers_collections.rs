mod ascii_suite;
mod byteset_dict_suite;
mod ordered_set_pq_suite;

use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

pub const NS_BUFFERS: &str = "System.Buffers";
pub const NS_COLLECTIONS: &str = "System.Collections";

/// ユニット `conf-04`（`System.Buffers` ＆ `System.Collections`）の全適合テストを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    byteset_dict_suite::register(reg);
    ascii_suite::register(reg);
    ordered_set_pq_suite::register(reg);
}

pub fn expect_orig(resp: &FourEnvResponses) -> Result<&Result<RpcOutcome, String>, String> {
    resp.original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))
}

pub fn expect_ok_env<'a>(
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

pub fn expect_err_env(env: &str, res: &Result<RpcOutcome, String>) -> Result<String, String> {
    match res {
        Ok(out) if out.status == RpcStatus::ExpectedError => {
            Ok(String::from_utf8_lossy(&out.payload).into_owned())
        }
        Ok(out) => Err(format!(
            "[{env}] Status=1 (ExpectedError) を期待しましたが {:?} (payload {} bytes) でした",
            out.status,
            out.payload.len()
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub fn ensure_dotrs_three_ok(resp: &FourEnvResponses) -> Result<&[u8], String> {
    let w = expect_ok_env("dotrs-win", &resp.win)?;
    let g = expect_ok_env("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_env("dotrs-musl", &resp.musl)?;
    if g.payload != w.payload {
        return Err(format!(
            "[dotrs-glibc] dotrs-win とペイロードが一致しません (glibc={} bytes, win={} bytes)",
            g.payload.len(),
            w.payload.len()
        ));
    }
    if m.payload != w.payload {
        return Err(format!(
            "[dotrs-musl] dotrs-win とペイロードが一致しません (musl={} bytes, win={} bytes)",
            m.payload.len(),
            w.payload.len()
        ));
    }
    Ok(&w.payload)
}

pub fn verify_dotrs_single_bool_true(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let ok = r.read_bool()?;
    r.ensure_exhausted()?;
    if !ok {
        return Err(String::from("dotrs 自己検査フラグが false を返しました"));
    }
    Ok(())
}
