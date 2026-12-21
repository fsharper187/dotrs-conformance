pub(crate) mod data_gen;
mod suite_00_meta;
mod suite_01_deflate_zlib;
mod suite_02_gzip;
mod suite_06_http;

use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

/// ユニット `conf_22`（Compression Streams & HTTP: Suite 00/01/02/06）の全適合テストを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    suite_00_meta::register(reg);
    suite_01_deflate_zlib::register(reg);
    suite_02_gzip::register(reg);
    suite_06_http::register(reg);
}

/// `.NET 11 (csharp)` が寛容挙動で `Status=0 (Ok)`（期待デコード結果）を返し、
/// `dotrs` 3 環境（win / glibc / musl）すべてが RFC 厳格拒否で `Status=1 (ExpectedError)`
/// （期待エラー種別プレフィックスかつ 3 環境完全一致）を返すことを厳密検証します。
pub(crate) fn verify_lenient_orig_strict_dotrs(
    resp: &FourEnvResponses,
    expected_orig_decoded: &[u8],
    expected_error_prefix: &str,
) -> Result<(), String> {
    let orig_res = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] Original 応答が欠落しています"))?;
    let orig_out = orig_res.as_ref().map_err(|e| format!("[csharp] {e}"))?;
    if orig_out.status != RpcStatus::Ok {
        let detail = String::from_utf8_lossy(&orig_out.payload);
        return Err(format!(
            "[csharp] 寛容挙動の Status=0 (Ok) を期待しましたが {:?} でした: {detail}",
            orig_out.status
        ));
    }
    let mut orig_reader = PayloadReader::new(&orig_out.payload);
    let orig_decoded = orig_reader
        .read_bytes()
        .map_err(|e| format!("[csharp] Ok ペイロード解析失敗: {e}"))?;
    orig_reader
        .ensure_exhausted()
        .map_err(|e| format!("[csharp] Ok ペイロード余剰バイト検出: {e}"))?;
    if orig_decoded != expected_orig_decoded {
        return Err(format!(
            "[csharp] 寛容デコード結果不一致 (actual={} bytes, expected={} bytes)",
            orig_decoded.len(),
            expected_orig_decoded.len()
        ));
    }

    let mut baseline_payload: Option<&[u8]> = None;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] RFC 厳格拒否の Status=1 (ExpectedError) を期待しましたが {:?} (payload {} bytes) でした",
                out.status,
                out.payload.len()
            ));
        }
        let msg = core::str::from_utf8(&out.payload)
            .map_err(|_| format!("[{env}] エラーペイロードが妥当な UTF-8 ではありません"))?;
        if !msg.starts_with(expected_error_prefix) {
            return Err(format!(
                "[{env}] 期待するエラー種別 ({expected_error_prefix}) ではありません: {msg}"
            ));
        }
        if let Some(base) = baseline_payload {
            if out.payload.as_slice() != base {
                let base_msg = String::from_utf8_lossy(base);
                return Err(format!(
                    "[{env}] dotrs 3 環境間でエラー応答が不一致です (actual=\"{msg}\", win=\"{base_msg}\")"
                ));
            }
        } else {
            baseline_payload = Some(out.payload.as_slice());
        }
    }
    Ok(())
}
