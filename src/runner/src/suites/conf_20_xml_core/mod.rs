mod suite_00_harness;
mod suite_01_reader;
mod suite_02_namespaces;
mod suite_03_writer;

use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadWriter, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

/// RPC 経由で両側へ渡す `XmlReaderSettings` パラメータ群です。
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReaderOptsArg {
    pub conformance_level: u8,
    pub dtd_policy: u8,
    pub check_characters: bool,
    pub ignore_whitespace: bool,
    pub ignore_comments: bool,
    pub ignore_pis: bool,
    pub max_chars_from_entities: u64,
    pub max_chars_in_document: u64,
}

impl ReaderOptsArg {
    pub const fn document() -> Self {
        Self {
            conformance_level: 0,
            dtd_policy: 0,
            check_characters: true,
            ignore_whitespace: false,
            ignore_comments: false,
            ignore_pis: false,
            max_chars_from_entities: 1_048_576,
            max_chars_in_document: 67_108_864,
        }
    }

    pub const fn fragment() -> Self {
        Self {
            conformance_level: 1,
            dtd_policy: 0,
            check_characters: true,
            ignore_whitespace: false,
            ignore_comments: false,
            ignore_pis: false,
            max_chars_from_entities: 1_048_576,
            max_chars_in_document: 67_108_864,
        }
    }

    pub const fn with_ignore_ws(mut self, ignore: bool) -> Self {
        self.ignore_whitespace = ignore;
        self
    }

    pub const fn with_ignore_comments(mut self, ignore: bool) -> Self {
        self.ignore_comments = ignore;
        self
    }

    pub const fn with_ignore_pis(mut self, ignore: bool) -> Self {
        self.ignore_pis = ignore;
        self
    }

    pub const fn with_dtd(mut self, dtd_policy: u8, max_chars_from_entities: u64) -> Self {
        self.dtd_policy = dtd_policy;
        self.max_chars_from_entities = max_chars_from_entities;
        self
    }
}

pub(crate) fn write_reader_opts(w: &mut PayloadWriter, opts: ReaderOptsArg) {
    w.write_u8(opts.conformance_level);
    w.write_u8(opts.dtd_policy);
    w.write_bool(opts.check_characters);
    w.write_bool(opts.ignore_whitespace);
    w.write_bool(opts.ignore_comments);
    w.write_bool(opts.ignore_pis);
    w.write_u64(opts.max_chars_from_entities);
    w.write_u64(opts.max_chars_in_document);
}

/// `.NET 11` が `Status=0 (Ok)` を返す一方、`dotrs-xml` 3 環境すべてが
/// `Status=1 (ExpectedError)` かつ指定接頭辞で始まる 1 バイト完全一致のエラーメッセージを返すことを厳密検証します。
pub(crate) fn verify_changed_strict_rejection(
    resp: &FourEnvResponses,
    expected_prefix: &str,
) -> Result<(), String> {
    let orig_res = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] Original 応答が欠落しています"))?;
    let orig_out = orig_res.as_ref().map_err(|e| format!("[csharp] {e}"))?;
    if orig_out.status != RpcStatus::Ok {
        let detail = String::from_utf8_lossy(&orig_out.payload);
        return Err(format!(
            "[csharp] Status=0 (Ok) を期待しましたが {:?} でした: {detail}",
            orig_out.status
        ));
    }

    let mut base_payload: Option<&[u8]> = None;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] ExpectedError (1) を期待しましたが {:?} ({}B) でした",
                out.status,
                out.payload.len()
            ));
        }
        let msg = core::str::from_utf8(&out.payload)
            .map_err(|_| format!("[{env}] エラーペイロードが有効な UTF-8 ではありません"))?;
        if !msg.starts_with(expected_prefix) {
            return Err(format!(
                "[{env}] 期待接頭辞 '{expected_prefix}' ではありません: {msg}"
            ));
        }
        if let Some(base) = base_payload {
            if out.payload.as_slice() != base {
                return Err(format!(
                    "[{env}] dotrs 3 環境間でエラーメッセージが不一致です"
                ));
            }
        } else {
            base_payload = Some(out.payload.as_slice());
        }
    }
    Ok(())
}
/// ユニット `conf_20`（XML Core: Suite 00〜03）の全適合テストを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    suite_00_harness::register(reg);
    suite_01_reader::register(reg);
    suite_02_namespaces::register(reg);
    suite_03_writer::register(reg);
}
