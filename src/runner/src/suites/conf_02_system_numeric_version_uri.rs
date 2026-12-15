mod decimal_suite;
mod decimal_verifiers;
mod math_suite;
mod uri_builder_suite;
mod uri_suite;
mod version_semver_suite;

use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

pub const NS: &str = "System";

/// ユニット `conf-02`（`System` 数値・バージョン・URI）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    decimal_suite::register(reg);
    math_suite::register(reg);
    version_semver_suite::register(reg);
    uri_suite::register(reg);
    uri_builder_suite::register(reg);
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

pub fn ensure_dotrs_three_error(
    resp: &FourEnvResponses,
    expected_tag: Option<&str>,
) -> Result<(), String> {
    let w = expect_err_env("dotrs-win", &resp.win)?;
    let g = expect_err_env("dotrs-glibc", &resp.glibc)?;
    let m = expect_err_env("dotrs-musl", &resp.musl)?;
    if g != w || m != w {
        return Err(format!(
            "dotrs 3 環境間でエラー詳細が一致しません: win={w}, glibc={g}, musl={m}"
        ));
    }
    if let Some(tag) = expected_tag {
        if w != tag {
            return Err(format!(
                "dotrs エラー種別が期待値と異なります: actual={w}, expected={tag}"
            ));
        }
    }
    Ok(())
}
