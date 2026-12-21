use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use dotrs::System::IO::{Cursor, IoError, IoErrorKind, IoResult, Read};
use dotrs::System::Text::Json::{
    JsonErrorKind, JsonLinesReader, JsonOptions, JsonResult, JsonSerializer, JsonValue,
};
use dotrs::System::Threading::block_on;
use dotrs::{impl_json_enum, impl_json_struct, json};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Text.Json.JsonLinesReader.Suite",
        handle_json_lines_reader_suite,
    );
    reg.register(
        "System.Text.Json.JsonMacros.Suite",
        handle_json_macros_suite,
    );
}

fn check(cond: bool, msg: &str) -> Result<(), String> {
    if cond { Ok(()) } else { Err(String::from(msg)) }
}

struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_step: usize,
}

impl<'a> ChunkedReader<'a> {
    const fn new(data: &'a [u8], chunk_step: usize) -> Self {
        Self {
            data,
            pos: 0,
            chunk_step: if chunk_step == 0 { 1 } else { chunk_step },
        }
    }
}

impl<'a> Read for ChunkedReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let rem = self.data.len().saturating_sub(self.pos);
        let take = rem.min(buf.len()).min(self.chunk_step);
        let end = self.pos.saturating_add(take);
        let Some(src) = self.data.get(self.pos..end) else {
            return Err(IoError::new(IoErrorKind::InvalidData, "チャンク範囲不正"));
        };
        let Some(dst) = buf.get_mut(..take) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "出力バッファ範囲不正",
            ));
        };
        dst.copy_from_slice(src);
        self.pos = end;
        Ok(take)
    }
}

struct FailOnSecondRead<'a> {
    first: &'a [u8],
    sent_first: bool,
}

impl<'a> Read for FailOnSecondRead<'a> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if !self.sent_first {
            self.sent_first = true;
            let n = self.first.len().min(buf.len());
            let Some(src) = self.first.get(..n) else {
                return Err(IoError::new(IoErrorKind::InvalidData, "初回スライス不正"));
            };
            let Some(dst) = buf.get_mut(..n) else {
                return Err(IoError::new(IoErrorKind::InvalidData, "出力バッファ不正"));
            };
            dst.copy_from_slice(src);
            return Ok(n);
        }
        Err(IoError::new(IoErrorKind::BrokenPipe, "2行目 I/O エラー"))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct NdjsonItem {
    id: u32,
    tag: String,
}

impl_json_struct!(NdjsonItem {
    id: u32,
    tag: String,
});

fn handle_json_lines_reader_suite(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = match scenario {
        0 => {
            // BOM 除去、空行・空白行スキップ、CRLF/LF 混在、line_number、EOF 冪等、into_inner
            let payload = "\u{FEFF}\r\n  \t \n{\"id\":1}\r\n\n{\"id\":2}".as_bytes();
            let mut lr = JsonLinesReader::new(Cursor::new(payload));
            (|| {
                check(lr.line_number() == 0, "初期 line_number が 0 でない")?;
                let first = lr.next_value().map_err(|e| format!("{e}"))?;
                check(lr.line_number() == 3, "1件目後の line_number 不一致")?;
                check(
                    first
                        .as_ref()
                        .and_then(|v| v.pointer("/id"))
                        .and_then(JsonValue::as_i64)
                        == Some(1),
                    "1件目値不一致",
                )?;

                let second = lr.next_value().map_err(|e| format!("{e}"))?;
                check(lr.line_number() == 5, "2件目後の line_number 不一致")?;
                check(
                    second
                        .as_ref()
                        .and_then(|v| v.pointer("/id"))
                        .and_then(JsonValue::as_i64)
                        == Some(2),
                    "2件目値不一致",
                )?;

                let eof1 = lr.next_value().map_err(|e| format!("{e}"))?;
                let eof2 = lr.next_value().map_err(|e| format!("{e}"))?;
                check(eof1.is_none() && eof2.is_none(), "EOF 後冪等性失敗")?;

                let inner = lr.into_inner();
                check(
                    inner.position() as usize == payload.len(),
                    "into_inner 位置不一致",
                )?;
                Ok(())
            })()
        }
        1 => {
            // 分割読み取り（2 バイトずつ、日本語・CRLF 跨ぎ）＋ 4096 バイト超過長大行
            (|| {
                let mut long_text = String::with_capacity(5000);
                for _ in 0..500 {
                    long_text.push_str("あいうえお12345");
                }
                let mut buf = Vec::new();
                JsonSerializer::write_line(
                    &mut buf,
                    &NdjsonItem {
                        id: 1,
                        tag: long_text.clone(),
                    },
                )
                .map_err(|e| format!("{e}"))?;
                JsonSerializer::write_line(
                    &mut buf,
                    &NdjsonItem {
                        id: 2,
                        tag: String::from("末尾🚀"),
                    },
                )
                .map_err(|e| format!("{e}"))?;

                let mut lr = JsonLinesReader::new(ChunkedReader::new(&buf, 2));
                let item1 = lr
                    .next_item::<NdjsonItem>()
                    .map_err(|e| format!("{e}"))?
                    .ok_or_else(|| String::from("長大行1件目欠落"))?;
                let item2 = lr
                    .next_item::<NdjsonItem>()
                    .map_err(|e| format!("{e}"))?
                    .ok_or_else(|| String::from("2件目欠落"))?;
                let eof = lr.next_item::<NdjsonItem>().map_err(|e| format!("{e}"))?;
                check(
                    item1.id == 1
                        && item1.tag == long_text
                        && item2.id == 2
                        && item2.tag == "末尾🚀"
                        && eof.is_none(),
                    "分割読み取り・4096B超長大行復元不一致",
                )?;
                Ok(())
            })()
        }
        2 => {
            // with_options（JSONC コメント・末尾カンマ・大文字小文字無視）＆ write_line* 往復
            (|| {
                let jsonc_ndjson = b"{\"ID\":10,\"TAG\":\"alpha\",} // inline comment\r\n{\"id\":20,\"tag\":\"beta\"} /* block */\n";
                let opts = JsonOptions::new()
                    .with_allow_comments(true)
                    .with_allow_trailing_commas(true)
                    .with_property_name_case_insensitive(true);
                let mut lr =
                    JsonLinesReader::with_options(Cursor::new(jsonc_ndjson.as_slice()), opts);
                let mut items = Vec::new();
                while let Some(it) = lr.next_item::<NdjsonItem>().map_err(|e| format!("{e}"))? {
                    items.push(it);
                }
                check(
                    items
                        == vec![
                            NdjsonItem {
                                id: 10,
                                tag: String::from("alpha"),
                            },
                            NdjsonItem {
                                id: 20,
                                tag: String::from("beta"),
                            },
                        ],
                    "with_options + next_item 復元不一致",
                )?;

                // write_line_with_options で pretty 無視して 1 行書き出し→再読込
                let mut out = Vec::new();
                let pretty_opts = JsonOptions::pretty();
                for it in &items {
                    JsonSerializer::write_line_with_options(&mut out, it, &pretty_opts)
                        .map_err(|e| format!("{e}"))?;
                }
                let mut lr2 = JsonLinesReader::new(Cursor::new(out));
                let mut roundtrip = Vec::new();
                while let Some(it) = lr2.next_item::<NdjsonItem>().map_err(|e| format!("{e}"))? {
                    roundtrip.push(it);
                }
                check(roundtrip == items, "write_line_with_options 往復不一致")?;
                Ok(())
            })()
        }
        3 => {
            // 非同期 next_value_async / next_item_async ＆ write_line_async / write_line_with_options_async
            let async_res: JsonResult<bool> = block_on(async {
                let mut out = Vec::new();
                let a = NdjsonItem {
                    id: 100,
                    tag: String::from("async-1"),
                };
                let b = NdjsonItem {
                    id: 200,
                    tag: String::from("async-2"),
                };
                JsonSerializer::write_line_async(&mut out, &a).await?;
                JsonSerializer::write_line_with_options_async(&mut out, &b, &JsonOptions::pretty())
                    .await?;

                let mut lr_val = JsonLinesReader::new(Cursor::new(out.as_slice()));
                let v1 = lr_val.next_value_async().await?;
                let v2 = lr_val.next_value_async().await?;
                let v3 = lr_val.next_value_async().await?;

                let mut lr_item = JsonLinesReader::new(Cursor::new(out.as_slice()));
                let i1 = lr_item.next_item_async::<NdjsonItem>().await?;
                let i2 = lr_item.next_item_async::<NdjsonItem>().await?;
                let i3 = lr_item.next_item_async::<NdjsonItem>().await?;

                Ok(v1
                    .as_ref()
                    .and_then(|v| v.pointer("/id"))
                    .and_then(JsonValue::as_u64)
                    == Some(100)
                    && v2
                        .as_ref()
                        .and_then(|v| v.pointer("/tag"))
                        .and_then(JsonValue::as_str)
                        == Some("async-2")
                    && v3.is_none()
                    && i1 == Some(a)
                    && i2 == Some(b)
                    && i3.is_none())
            });
            match async_res {
                Ok(true) => Ok(()),
                Ok(false) => Err(String::from("非同期 NDJSON 往復値が不一致")),
                Err(e) => Err(format!("{e}")),
            }
        }
        4 => {
            // 行番号付き JsonError 報告（構文・型変換・不正 UTF-8・I/O エラー）
            (|| {
                let bad_syntax = b"{\"id\":1,\"tag\":\"ok\"}\n\n{bad}\n";
                let mut lr_syn = JsonLinesReader::new(Cursor::new(bad_syntax.as_slice()));
                let _ = lr_syn.next_value().map_err(|e| format!("{e}"))?;
                let syn_err = lr_syn
                    .next_value()
                    .err()
                    .ok_or_else(|| String::from("3行目構文エラー期待"))?;
                check(
                    syn_err.line() == 3 && syn_err.column() >= 1,
                    "構文エラー行番号不一致",
                )?;

                let bad_type = b"{\"id\":1,\"tag\":\"a\"}\n\n{\"id\":2,\"tag\":\"b\"}\n{\"id\":\"NaN\",\"tag\":\"c\"}\n";
                let mut lr_typ = JsonLinesReader::new(Cursor::new(bad_type.as_slice()));
                let _ = lr_typ
                    .next_item::<NdjsonItem>()
                    .map_err(|e| format!("{e}"))?;
                let _ = lr_typ
                    .next_item::<NdjsonItem>()
                    .map_err(|e| format!("{e}"))?;
                let typ_err = lr_typ
                    .next_item::<NdjsonItem>()
                    .err()
                    .ok_or_else(|| String::from("4行目型エラー期待"))?;
                check(
                    typ_err.line() == 4
                        && typ_err.column() >= 1
                        && matches!(typ_err.kind(), JsonErrorKind::TypeMismatch { .. }),
                    "型エラー行番号・種別不一致",
                )?;

                let bad_utf8: &[u8] = b"{\"id\":1,\"tag\":\"ok\"}\n\xFF\xFE\n";
                let mut lr_utf8 = JsonLinesReader::new(Cursor::new(bad_utf8));
                let _ = lr_utf8.next_value().map_err(|e| format!("{e}"))?;
                let utf8_err = lr_utf8
                    .next_value()
                    .err()
                    .ok_or_else(|| String::from("2行目 UTF-8 エラー期待"))?;
                check(
                    utf8_err.line() == 2 && *utf8_err.kind() == JsonErrorKind::InvalidUtf8,
                    "UTF-8 エラー行番号・種別不一致",
                )?;

                let mut lr_io = JsonLinesReader::new(FailOnSecondRead {
                    first: b"{\"id\":1,\"tag\":\"ok\"}\n",
                    sent_first: false,
                });
                let _ = lr_io.next_value().map_err(|e| format!("{e}"))?;
                let io_err = lr_io
                    .next_value()
                    .err()
                    .ok_or_else(|| String::from("2行目 I/O エラー期待"))?;
                check(
                    io_err.line() == 2 && matches!(io_err.kind(), JsonErrorKind::Io(_)),
                    "I/O エラー行番号・種別不一致",
                )?;
                Ok(())
            })()
        }
        _ => Err(String::from("未知の JsonLinesReader シナリオです")),
    };

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaskState {
    Queued,
    InProgress,
    Done,
}

impl_json_enum!(TaskState {
    Queued => "queued",
    InProgress => "in_progress",
    Done,
});

static DEFAULT_EVAL_COUNT: AtomicU32 = AtomicU32::new(0);

fn eval_default_host() -> String {
    let _ = DEFAULT_EVAL_COUNT.fetch_add(1, Ordering::Relaxed);
    String::from("127.0.0.1")
}

#[derive(Debug, PartialEq, Eq)]
struct MacroAppConfig {
    host: String,
    listen_port: u16,
    tls_enabled: bool,
    remark: Option<String>,
    state: TaskState,
}

impl_json_struct!(MacroAppConfig {
    host: String = eval_default_host(),
    listen_port => "listenPort": u16 = 8080,
    tls_enabled => "tlsEnabled": bool,
    remark: Option<String>,
    state: TaskState = TaskState::Queued,
});

fn handle_json_macros_suite(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = match scenario {
        0 => {
            // json! マクロ
            (|| {
                let svc = "dotrs-api";
                let port: u16 = 8443;
                let v_null = dotrs::json!(null);
                let v_arr_empty = json!([]);
                let v_obj_empty = json!({});
                let doc = json!({
                    "service": svc,
                    "port": port,
                    "state": TaskState::InProgress,
                    "tags": ["tls", "json", null,],
                    "nested": { "ok": true, },
                });
                check(v_null.is_null(), "json!(null) 失敗")?;
                check(
                    v_arr_empty.as_array().is_some_and(<[JsonValue]>::is_empty),
                    "json!([]) 失敗",
                )?;
                check(
                    v_obj_empty.as_object().is_some_and(|o| o.is_empty()),
                    "json!({}) 失敗",
                )?;
                check(
                    doc.pointer("/service").and_then(JsonValue::as_str) == Some("dotrs-api")
                        && doc.pointer("/port").and_then(JsonValue::as_u64) == Some(8443)
                        && doc.pointer("/state").and_then(JsonValue::as_str) == Some("in_progress")
                        && doc.pointer("/tags/2").is_some_and(JsonValue::is_null)
                        && doc.pointer("/nested/ok").and_then(JsonValue::as_bool) == Some(true),
                    "json! ネスト/式埋め込み不一致",
                )?;
                Ok(())
            })()
        }
        1 => {
            // impl_json_struct! リネーム・デフォルト遅延評価・任意フィールド・必須欠落・型エラー・大文字小文字無視・null除外
            (|| {
                let before = DEFAULT_EVAL_COUNT.load(Ordering::Relaxed);
                let explicit_input =
                    r#"{"host":"api.local","listenPort":9000,"tlsEnabled":true,"state":"Done"}"#;
                let cfg1: MacroAppConfig =
                    JsonSerializer::deserialize(explicit_input).map_err(|e| format!("{e}"))?;
                let after_explicit = DEFAULT_EVAL_COUNT.load(Ordering::Relaxed);
                check(
                    after_explicit == before,
                    "キー存在時にデフォルト式が評価された",
                )?;
                check(
                    cfg1 == MacroAppConfig {
                        host: String::from("api.local"),
                        listen_port: 9000,
                        tls_enabled: true,
                        remark: None,
                        state: TaskState::Done,
                    },
                    "明示指定 MacroAppConfig デシリアライズ不一致",
                )?;

                let omitted_input = r#"{"tlsEnabled":false,"remark":null}"#;
                let cfg2: MacroAppConfig =
                    JsonSerializer::deserialize(omitted_input).map_err(|e| format!("{e}"))?;
                let after_omitted = DEFAULT_EVAL_COUNT.load(Ordering::Relaxed);
                check(
                    after_omitted == before.saturating_add(1),
                    "キー不在時にデフォルト式が呼ばれない",
                )?;
                check(
                    cfg2 == MacroAppConfig {
                        host: String::from("127.0.0.1"),
                        listen_port: 8080,
                        tls_enabled: false,
                        remark: None,
                        state: TaskState::Queued,
                    },
                    "既定値 MacroAppConfig デシリアライズ不一致",
                )?;

                // ignore_null_fields = true で remark = None が除外されること
                let no_null_opts = JsonOptions::new().with_ignore_null_fields(true);
                let enc = JsonSerializer::serialize_with_options(&cfg2, &no_null_opts)
                    .map_err(|e| format!("{e}"))?;
                check(
                    enc == r#"{"host":"127.0.0.1","listenPort":8080,"tlsEnabled":false,"state":"queued"}"#,
                    "impl_json_struct! ignore_null_fields 不一致",
                )?;

                // property_name_case_insensitive = true
                let ci_opts = JsonOptions::new().with_property_name_case_insensitive(true);
                let cfg_ci: MacroAppConfig = JsonSerializer::deserialize_with_options(
                    r#"{"TLSENABLED":true,"STATE":"IN_PROGRESS"}"#,
                    &ci_opts,
                )
                .map_err(|e| format!("{e}"))?;
                check(
                    cfg_ci.tls_enabled && cfg_ci.state == TaskState::InProgress,
                    "impl_json_struct! case-insensitive 不一致",
                )?;

                // 必須フィールド欠落 (MissingField)
                let missing = JsonSerializer::deserialize::<MacroAppConfig>(r#"{"host":"x"}"#);
                check(
                    matches!(missing, Err(ref e) if *e.kind() == JsonErrorKind::MissingField("tlsEnabled")),
                    "必須欠落 MissingField 不一致",
                )?;

                // 非オブジェクト (TypeMismatch)
                let not_obj = JsonSerializer::deserialize::<MacroAppConfig>("[1,2]");
                check(
                    matches!(not_obj, Err(ref e) if *e.kind() == JsonErrorKind::TypeMismatch { expected: "object" }),
                    "非オブジェクト TypeMismatch 不一致",
                )?;

                // デフォルト値付き非 Option フィールドに明示 null が来た場合は型不一致エラー
                let null_on_default = JsonSerializer::deserialize::<MacroAppConfig>(
                    r#"{"tlsEnabled":true,"listenPort":null}"#,
                );
                check(
                    null_on_default.is_err(),
                    "デフォルト付き非Optionへの null 拒否失敗",
                )?;
                Ok(())
            })()
        }
        2 => {
            // impl_json_enum! 往復・大文字小文字無視・不正バリアント・非文字列・From<Enum>
            (|| {
                let s1 =
                    JsonSerializer::serialize(&TaskState::Queued).map_err(|e| format!("{e}"))?;
                let s2 = JsonSerializer::serialize(&TaskState::InProgress)
                    .map_err(|e| format!("{e}"))?;
                let s3 = JsonSerializer::serialize(&TaskState::Done).map_err(|e| format!("{e}"))?;
                check(
                    s1 == r#""queued""# && s2 == r#""in_progress""# && s3 == r#""Done""#,
                    "impl_json_enum! シリアライズ不一致",
                )?;

                let d1: TaskState = JsonSerializer::deserialize(&s1).map_err(|e| format!("{e}"))?;
                let d2: TaskState = JsonSerializer::deserialize(&s2).map_err(|e| format!("{e}"))?;
                let d3: TaskState = JsonSerializer::deserialize(&s3).map_err(|e| format!("{e}"))?;
                check(
                    d1 == TaskState::Queued && d2 == TaskState::InProgress && d3 == TaskState::Done,
                    "impl_json_enum! 往復不一致",
                )?;

                let ci_opts = JsonOptions::new().with_property_name_case_insensitive(true);
                let d_ci: TaskState =
                    JsonSerializer::deserialize_with_options(r#""DONE""#, &ci_opts)
                        .map_err(|e| format!("{e}"))?;
                check(
                    d_ci == TaskState::Done,
                    "impl_json_enum! case-insensitive 失敗",
                )?;

                let bad_var = JsonSerializer::deserialize::<TaskState>(r#""unknown""#);
                check(
                    matches!(bad_var, Err(ref e) if matches!(e.kind(), JsonErrorKind::InvalidValue(_))),
                    "未知バリアント InvalidValue 失敗",
                )?;

                let bad_ty = JsonSerializer::deserialize::<TaskState>("123");
                check(
                    matches!(bad_ty, Err(ref e) if *e.kind() == JsonErrorKind::TypeMismatch { expected: "enum string" }),
                    "非文字列 TypeMismatch 失敗",
                )?;

                let jv = JsonValue::from(TaskState::InProgress);
                check(
                    jv.as_str() == Some("in_progress"),
                    "From<Enum> for JsonValue 失敗",
                )?;
                Ok(())
            })()
        }
        _ => Err(String::from("未知の JsonMacros シナリオです")),
    };

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}
