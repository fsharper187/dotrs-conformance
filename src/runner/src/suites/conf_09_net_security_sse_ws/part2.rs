use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    NS_SSE, ensure_dotrs_outcomes_match, expect_err_outcome, expect_ok_outcome,
    verify_dotrs_expected_error, verify_single_bool_true,
};

pub fn register(reg: &mut SuiteRegistry) {
    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "basic_single_event",
        CompareMode::Exact,
        "基本単一 SSE イベント",
        |w| {
            w.write_bytes(b"data: hello\n\n");
            w.write_u32(0);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "bom_stripped_bulk",
        CompareMode::Exact,
        "先頭 UTF-8 BOM 一括投入時除去",
        |w| {
            w.write_bytes(b"\xEF\xBB\xBFdata: bom-ok\n\n");
            w.write_u32(0);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "bom_stripped_one_byte_chunks",
        CompareMode::Exact,
        "先頭 UTF-8 BOM 1バイト分割投入時除去",
        |w| {
            w.write_bytes(b"\xEF\xBB\xBFdata: bom-1byte\n\n");
            w.write_u32(1);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "mixed_crlf_cr_lf_one_byte_chunks",
        CompareMode::Exact,
        "CRLF/CR/LF 混在＋1バイト分割投入",
        |w| {
            w.write_bytes(b"data: a\r\ndata: b\rdata: c\n\r\n");
            w.write_u32(1);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "multiline_data_spaces_and_utf8_one_byte_chunks",
        CompareMode::Exact,
        "複数行data結合・先頭1空白除去・日本語絵文字1バイト分断復元",
        |w| {
            w.write_bytes("data: line1\ndata:  two-spaces\ndata\ndata: 日本語🚀\n\n".as_bytes());
            w.write_u32(1);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "comments_unknown_fields_and_empty_lines",
        CompareMode::Exact,
        "コメント行・未知フィールド・data無し空行リセット",
        |w| {
            w.write_bytes(
                b": comment line\nunknown: ignored\nevent: orphan\n\nevent: custom\ndata: payload\n\ndata: second\n\n",
            );
            w.write_u32(3);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "empty_data_and_colonless_data",
        CompareMode::Exact,
        "空 data: 行とコロン無し data 行",
        |w| {
            w.write_bytes(b"data:\n\ndata\n\n");
            w.write_u32(0);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "uncommitted_eof_event_discarded",
        CompareMode::Exact,
        "空行到達前の未確定イベントは EOF で破棄",
        |w| {
            w.write_bytes(b"data: committed\n\ndata: uncommitted");
            w.write_u32(0);
            w.write_bool(false);
        },
    );

    reg.add_with_verifier(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "id_and_retry_snapshot_and_nul_ignore",
        CompareMode::Changed,
        "id:/retry: フィールド、NUL 含み id 無視、空 id リセット検証",
        |w| {
            w.write_bytes(
                b"id: 100\nretry: 2500\nevent: ping\ndata: one\n\n\
                  id: bad\0id\nretry: abc\ndata: two\n\n\
                  id:\ndata: three\n\n",
            );
            w.write_u32(1);
            w.write_bool(true);
        },
        verify_sse_id_and_retry,
    );

    reg.add_with_verifier(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "invalid_utf8_bytes_rejected",
        CompareMode::Changed,
        "不正 UTF-8 拒否 (dotrs=InvalidUtf8エラー / csharp=U+FFFD置換)",
        |w| {
            w.write_bytes(b"data: \xFF\xFE\n\n");
            w.write_u32(0);
            w.write_bool(false);
        },
        verify_sse_invalid_utf8_replaced,
    );

    reg.add_with_verifier(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        "invalid_utf8_at_eof_rejected",
        CompareMode::Changed,
        "EOF 未確定行の不正 UTF-8 拒否 (dotrs=finishエラー / csharp=破棄0件)",
        |w| {
            w.write_bytes(b"data: \xC3");
            w.write_u32(0);
            w.write_bool(false);
        },
        verify_sse_invalid_utf8_eof,
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseReader.ReadEvents",
        "sync_cursor_multi_events",
        CompareMode::Exact,
        "SseReader 同期複数イベント読み取り＋EOF冪等",
        |w| {
            w.write_bytes(
                "event: alpha\ndata: 日本語1\n\ndata: two\r\ndata: three\r\n\r\n".as_bytes(),
            );
            w.write_bool(false);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseReader.ReadEvents",
        "async_cursor_multi_events",
        CompareMode::Exact,
        "SseReader 非同期複数イベント読み取り＋EOF冪等",
        |w| {
            w.write_bytes("event: beta\ndata: 非同期🚀\n\ndata: end\n\n".as_bytes());
            w.write_bool(true);
            w.write_bool(false);
        },
    );

    let mut long_sse = Vec::new();
    for idx in 0u32..120u32 {
        let line =
            format!("data: event-payload-index-{idx:04}-0123456789abcdef0123456789abcdef\n\n");
        long_sse.extend_from_slice(line.as_bytes());
    }
    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseReader.ReadEvents",
        "sync_one_byte_reader_over_8kb",
        CompareMode::Exact,
        "1バイト読み取り・8 KiB超 (4096B バッファ跨ぎ) 同期 SseReader",
        |w| {
            w.write_bytes(&long_sse);
            w.write_bool(false);
            w.write_bool(true);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseReader.ReadEvents",
        "async_one_byte_reader_over_8kb",
        CompareMode::Exact,
        "1バイト読み取り・8 KiB超 非同期 SseReader",
        |w| {
            w.write_bytes(&long_sse);
            w.write_bool(true);
            w.write_bool(true);
        },
    );

    reg.add(
        NS_SSE,
        "System.Net.ServerSentEvents.SseReader.ReadEvents",
        "empty_stream_eof_idempotent",
        CompareMode::Exact,
        "空ストリーム 0件＋EOF後冪等 None",
        |w| {
            w.write_bytes(&[]);
            w.write_bool(false);
            w.write_bool(false);
        },
    );

    reg.add_with_verifier(
        NS_SSE,
        "System.Net.ServerSentEvents.SseReader.ReadEvents",
        "sync_invalid_utf8_rejected",
        CompareMode::Changed,
        "SseReader 不正 UTF-8 拒否 (dotrs=InvalidUtf8 / csharp=U+FFFD置換)",
        |w| {
            w.write_bytes(b"data: \x80\n\n");
            w.write_bool(false);
            w.write_bool(false);
        },
        verify_sse_reader_invalid_utf8,
    );

    reg.add_with_verifier(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.DotrsLimits",
        "max_line_bytes_exceeded_rejected",
        CompareMode::DotrsOnly,
        "SseOptions max_line_bytes 超過拒否",
        |w| w.write_u8(0),
        verify_dotrs_expected_error,
    );

    reg.add_with_verifier(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.DotrsLimits",
        "max_event_data_bytes_exceeded_rejected",
        CompareMode::DotrsOnly,
        "SseOptions max_event_data_bytes 超過拒否",
        |w| w.write_u8(1),
        verify_dotrs_expected_error,
    );

    reg.add_with_verifier(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.DotrsLimits",
        "exact_line_and_event_data_boundaries",
        CompareMode::DotrsOnly,
        "SseOptions 上限境界ちょうどで受理",
        |w| w.write_u8(2),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_SSE,
        "System.Net.ServerSentEvents.SseParser.DotrsLimits",
        "sse_reader_with_options_parser_into_inner",
        CompareMode::DotrsOnly,
        "SseReader::with_options / parser() / into_inner() 検証",
        |w| w.write_u8(3),
        verify_single_bool_true,
    );
}

struct ParsedSseMetaOutput {
    events: Vec<(String, String, Option<String>, Option<i64>)>,
    last_id: Option<String>,
    reconn_ms: Option<i64>,
}

fn decode_sse_meta_output(env: &str, payload: &[u8]) -> Result<ParsedSseMetaOutput, String> {
    let mut r = PayloadReader::new(payload);
    let count = r
        .read_u32()
        .map_err(|e| format!("[{env}] count デコード失敗: {e}"))?;
    let mut events = Vec::new();
    for _ in 0..count {
        let ev_type = r
            .read_string()
            .map_err(|e| format!("[{env}] event_type: {e}"))?;
        let data = r.read_string().map_err(|e| format!("[{env}] data: {e}"))?;
        let eid = r
            .read_option(|pr| pr.read_string())
            .map_err(|e| format!("[{env}] eid: {e}"))?;
        let retry = r
            .read_option(|pr| pr.read_i64())
            .map_err(|e| format!("[{env}] retry: {e}"))?;
        events.push((ev_type, data, eid, retry));
    }
    let last_id = r
        .read_option(|pr| pr.read_string())
        .map_err(|e| format!("[{env}] last_id: {e}"))?;
    let reconn_ms = r
        .read_option(|pr| pr.read_i64())
        .map_err(|e| format!("[{env}] reconn_ms: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
    Ok(ParsedSseMetaOutput {
        events,
        last_id,
        reconn_ms,
    })
}

fn verify_sse_id_and_retry(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok_outcome("csharp", orig)?;
    let co = decode_sse_meta_output("csharp", &o.payload)?;
    if co.events.len() != 3 {
        return Err(format!("[csharp] イベント件数不一致: {}", co.events.len()));
    }
    let (Some(e0), Some(e1), Some(e2)) = (co.events.get(0), co.events.get(1), co.events.get(2))
    else {
        return Err(String::from("[csharp] イベント取得失敗"));
    };
    if (e0.0.as_str(), e0.1.as_str(), e0.2.as_deref()) != ("ping", "one", Some("100"))
        || (e1.0.as_str(), e1.1.as_str()) != ("message", "two")
        || (e2.0.as_str(), e2.1.as_str()) != ("message", "three")
        || co.reconn_ms != Some(2500)
    {
        return Err(String::from("[csharp] SSE id/retry 期待値不一致"));
    }

    let w = ensure_dotrs_outcomes_match(resp)?;
    let dw = decode_sse_meta_output("dotrs-win", &w.payload)?;
    if dw.events.len() != 3 {
        return Err(format!("[dotrs] イベント件数不一致: {}", dw.events.len()));
    }
    let (Some(d0), Some(d1), Some(d2)) = (dw.events.get(0), dw.events.get(1), dw.events.get(2))
    else {
        return Err(String::from("[dotrs] イベント取得失敗"));
    };
    if (d0.0.as_str(), d0.1.as_str(), d0.2.as_deref(), d0.3)
        != ("ping", "one", Some("100"), Some(2500))
        || (d1.0.as_str(), d1.1.as_str(), d1.2.as_deref(), d1.3)
            != ("message", "two", Some("100"), Some(2500))
        || (d2.0.as_str(), d2.1.as_str(), d2.2.as_deref(), d2.3)
            != ("message", "three", Some(""), Some(2500))
        || dw.last_id.as_deref() != Some("")
        || dw.reconn_ms != Some(2500)
    {
        return Err(String::from(
            "[dotrs] SSE id/retry スナップショット期待値不一致",
        ));
    }
    Ok(())
}

fn verify_sse_invalid_utf8_replaced(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok_outcome("csharp", orig)?;
    let mut r = PayloadReader::new(&o.payload);
    let count = r.read_u32().map_err(|e| format!("[csharp] count: {e}"))?;
    let ev_type = r.read_string().map_err(|e| format!("[csharp] type: {e}"))?;
    let data = r.read_string().map_err(|e| format!("[csharp] data: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[csharp] 余剰: {e}"))?;
    if count != 1 || ev_type != "message" || data != "\u{FFFD}\u{FFFD}" {
        return Err(format!(
            "[csharp] U+FFFD 置換期待値不一致: count={count}, data={data:?}"
        ));
    }

    expect_err_outcome("dotrs-win", &resp.win)?;
    expect_err_outcome("dotrs-glibc", &resp.glibc)?;
    expect_err_outcome("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_sse_invalid_utf8_eof(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok_outcome("csharp", orig)?;
    let mut r = PayloadReader::new(&o.payload);
    let count = r.read_u32().map_err(|e| format!("[csharp] count: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[csharp] 余剰: {e}"))?;
    if count != 0 {
        return Err(format!(
            "[csharp] 未確定EOFイベント破棄期待 (0) に対し {count}"
        ));
    }

    expect_err_outcome("dotrs-win", &resp.win)?;
    expect_err_outcome("dotrs-glibc", &resp.glibc)?;
    expect_err_outcome("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_sse_reader_invalid_utf8(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok_outcome("csharp", orig)?;
    let mut r = PayloadReader::new(&o.payload);
    let count = r.read_u32().map_err(|e| format!("[csharp] count: {e}"))?;
    let ev_type = r.read_string().map_err(|e| format!("[csharp] type: {e}"))?;
    let data = r.read_string().map_err(|e| format!("[csharp] data: {e}"))?;
    let eof_idem = r
        .read_bool()
        .map_err(|e| format!("[csharp] eof_idem: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[csharp] 余剰: {e}"))?;
    if count != 1 || ev_type != "message" || data != "\u{FFFD}" || !eof_idem {
        return Err(format!(
            "[csharp] SseReader U+FFFD 期待値不一致: count={count}, data={data:?}"
        ));
    }

    expect_err_outcome("dotrs-win", &resp.win)?;
    expect_err_outcome("dotrs-glibc", &resp.glibc)?;
    expect_err_outcome("dotrs-musl", &resp.musl)?;
    Ok(())
}
