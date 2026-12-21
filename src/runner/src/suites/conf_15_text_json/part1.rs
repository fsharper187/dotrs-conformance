use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.Text.Json";

pub fn register(reg: &mut SuiteRegistry) {
    register_serializer_parse(reg);
    register_serializer_format_and_struct(reg);
}

fn register_serializer_parse(reg: &mut SuiteRegistry) {
    // 1. ParseValue (RFC 8259 正常系)
    let parse_ok_cases: [(&str, &str, &str); 8] = [
        ("empty_object", "{}", "空オブジェクト"),
        ("empty_array", "[]", "空配列"),
        (
            "nested_mixed",
            r#"{"n":null,"t":true,"f":false,"i":-42,"u":99,"d":12.5,"s":"ok","a":[1,"x"]}"#,
            "全6型ネスト混在",
        ),
        (
            "utf8_and_surrogate_pair",
            r#"{"jp":"日本語テスト","rocket":"\uD83D\uDE80","bmp":"\u3042"}"#,
            "日本語UTF-8とサロゲートペア\\uD83D\\uDE80",
        ),
        (
            "string_escapes",
            r#"{"esc":"\"\\\/\b\f\n\r\t\u001F"}"#,
            "RFC8259制御・記号エスケープ",
        ),
        ("exponent_numbers", r#"[1e5,-2.5E-3,0.0]"#, "指数表記と小数"),
        (
            "whitespace_padding",
            " \t\r\n { \"k\" : [ 1 , 2 ] } \n ",
            "前後空白と改行",
        ),
        (
            "escaped_unicode_surrogate_high_low",
            r#""\uD83C\uDF89""#,
            "クラッカー絵文字サロゲートペア",
        ),
    ];
    for (name, input, summary) in parse_ok_cases {
        let json = String::from(input);
        reg.add(
            NS,
            "System.Text.Json.JsonSerializer.ParseValue",
            format!("parse_ok_{name}"),
            CompareMode::Exact,
            summary,
            move |w| w.write_str(&json),
        );
    }
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonSerializer.ParseValue",
        "parse_ok_negative_zero_int",
        CompareMode::Changed,
        "整数表記の-0 (.NET=i64(0) vs dotrs=u64(0))",
        |w| w.write_str("-0"),
        verify_negative_zero_changed,
    );

    // 2. ParseValue (RFC 8259 異常系)
    let parse_err_cases: [(&str, &str, &str); 16] = [
        ("empty_string", "", "空文字列"),
        ("whitespace_only", " \t\r\n ", "空白のみ"),
        ("trailing_comma_array", "[1,2,]", "末尾カンマ配列"),
        (
            "trailing_comma_object",
            r#"{"a":1,}"#,
            "末尾カンマオブジェクト",
        ),
        ("line_comment", "// c\n{\"a\":1}", "単一行コメント拒否"),
        ("block_comment", "/* c */{\"a\":1}", "ブロックコメント拒否"),
        ("leading_zero", "01", "先頭ゼロ数値01"),
        ("negative_leading_zero", "-01", "負の先頭ゼロ数値-01"),
        (
            "unescaped_control_char",
            "\"a\x01b\"",
            "未エスケープ制御文字0x01",
        ),
        ("invalid_escape", r#""\x41""#, "不正エスケープ\\x"),
        ("lone_surrogate", r#""\uD800""#, "孤立サロゲート\\uD800"),
        (
            "trailing_characters",
            r#"{"a":1} extra"#,
            "ルート後余剰文字",
        ),
        ("non_finite_nan", "NaN", "非有限リテラルNaN"),
        ("non_finite_inf", "Infinity", "非有限リテラルInfinity"),
        ("missing_colon", r#"{"a" 1}"#, "コロン欠落"),
        ("non_string_key", "{1:2}", "非文字列キー"),
    ];
    for (name, input, summary) in parse_err_cases {
        let json = String::from(input);
        reg.add(
            NS,
            "System.Text.Json.JsonSerializer.ParseValue",
            format!("parse_err_{name}"),
            CompareMode::Error,
            summary,
            move |w| w.write_str(&json),
        );
    }

    // 3. ParseWithOptions
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.ParseWithOptions",
        "jsonc_comments_and_trailing_comma",
        CompareMode::Exact,
        "allow_comments=true, allow_trailing_commas=true",
        |w| {
            w.write_str("{\n  // 行コメント\n  \"a\": 1, /* ブロック */\n  \"b\": [1, 2,],\n}");
            w.write_bool(true);
            w.write_bool(true);
            w.write_u32(64);
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.ParseWithOptions",
        "max_depth_2_within_limit",
        CompareMode::Exact,
        "max_depth=2 で [[1]] 許容",
        |w| {
            w.write_str("[[1]]");
            w.write_bool(false);
            w.write_bool(false);
            w.write_u32(2);
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.ParseWithOptions",
        "max_depth_2_exceeded",
        CompareMode::Error,
        "max_depth=2 で [[[1]]] 拒否",
        |w| {
            w.write_str("[[[1]]]");
            w.write_bool(false);
            w.write_bool(false);
            w.write_u32(2);
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.ParseWithOptions",
        "unclosed_block_comment",
        CompareMode::Error,
        "allow_comments=true で未閉鎖 /* 拒否",
        |w| {
            w.write_str("{\"a\":/* unclosed");
            w.write_bool(true);
            w.write_bool(false);
            w.write_u32(64);
        },
    );
    let mut deep_65 = String::with_capacity(132);
    for _ in 0..65 {
        deep_65.push('[');
    }
    deep_65.push('1');
    for _ in 0..65 {
        deep_65.push(']');
    }
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.ParseWithOptions",
        "default_depth_64_exceeded_at_65",
        CompareMode::Error,
        "max_depth=64 で 65 階層拒否",
        move |w| {
            w.write_str(&deep_65);
            w.write_bool(false);
            w.write_bool(false);
            w.write_u32(64);
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonSerializer.ParseWithOptions",
        "max_depth_zero_changed",
        CompareMode::Changed,
        "max_depth=0 扱い差分 (.NET=64既定 vs dotrs=0即拒否)",
        |w| {
            w.write_str(r#"{"a":1}"#);
            w.write_bool(false);
            w.write_bool(false);
            w.write_u32(0);
        },
        verify_max_depth_zero_changed,
    );

    // 4. ParseBytes
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.ParseBytes",
        "valid_utf8_bytes",
        CompareMode::Exact,
        "UTF-8バイト列パース",
        |w| w.write_bytes("{\"msg\":\"こんにちは🚀\"}".as_bytes()),
    );
    let invalid_utf8: &[u8] = &[0x7B, 0x22, 0xFF, 0x22, 0x3A, 0x31, 0x7D];
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.ParseBytes",
        "invalid_utf8_bytes",
        CompareMode::Error,
        "不正UTF-8バイト列拒否",
        move |w| w.write_bytes(invalid_utf8),
    );
}

fn register_serializer_format_and_struct(reg: &mut SuiteRegistry) {
    // 5. SerializePrimitives
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "bool_true",
        CompareMode::Exact,
        "bool=true シリアライズ",
        |w| write_prim_args(w, 0, true, 0, 0, 0.0, ""),
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "i64_min",
        CompareMode::Exact,
        "i64::MIN シリアライズ",
        |w| write_prim_args(w, 1, false, i64::MIN, 0, 0.0, ""),
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "u64_max",
        CompareMode::Exact,
        "u64::MAX シリアライズ",
        |w| write_prim_args(w, 2, false, 0, u64::MAX, 0.0, ""),
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "f64_fraction",
        CompareMode::Exact,
        "f64=12.5 シリアライズ",
        |w| write_prim_args(w, 3, false, 0, 0, 12.5, ""),
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "string_utf8_escapes",
        CompareMode::Exact,
        "UTF-8(BMP)・引用符・改行・スラッシュ文字列シリアライズ",
        |w| write_prim_args(w, 4, false, 0, 0, 0.0, "a\"b\\c\nd/日本語テスト"),
    );
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "string_surrogate_utf8_changed",
        CompareMode::Changed,
        "BMP外絵文字出力 (.NET=\\uD83D\\uDE80 vs dotrs=UTF-8生出力)",
        |w| write_prim_args(w, 4, false, 0, 0, 0.0, "a\"b\\c\nd/日本語🚀"),
        verify_serialize_surrogate_changed,
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "f64_nan_error",
        CompareMode::Error,
        "f64::NAN 拒否",
        |w| write_prim_args(w, 3, false, 0, 0, f64::NAN, ""),
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "f64_pos_inf_error",
        CompareMode::Error,
        "f64::INFINITY 拒否",
        |w| write_prim_args(w, 3, false, 0, 0, f64::INFINITY, ""),
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "f64_neg_inf_error",
        CompareMode::Error,
        "f64::NEG_INFINITY 拒否",
        |w| write_prim_args(w, 3, false, 0, 0, f64::NEG_INFINITY, ""),
    );
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        "f64_whole_number_3_0_changed",
        CompareMode::Changed,
        "f64=3.0 出力書式 (.NET=\"3\" vs dotrs=\"3.0\")",
        |w| write_prim_args(w, 3, false, 0, 0, 3.0, ""),
        verify_f64_three_changed,
    );

    // 6. SerializeFormat (コンパクト / インデント / ignore_null_fields)
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializeFormat",
        "compact_with_nulls",
        CompareMode::Exact,
        "コンパクト出力 (null維持)",
        |w| {
            let note = String::from("memo");
            w.write_bool(false);
            w.write_bool(false);
            w.write_str("svc");
            w.write_option(Some(&note), |pw, s| pw.write_str(s.as_str()));
            w.write_str_array(&["a", "b"]);
            w.write_option(Option::<i32>::None.as_ref(), |pw, v| pw.write_i32(*v));
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializeFormat",
        "pretty_with_empty_array",
        CompareMode::Exact,
        "インデント整形 (空配列1行維持・日本語UTF-8)",
        |w| {
            w.write_bool(true);
            w.write_bool(false);
            w.write_str("日本語");
            w.write_option(Option::<String>::None.as_ref(), |pw, s| {
                pw.write_str(s.as_str())
            });
            w.write_str_array(&[]);
            w.write_option(Some(&7i32), |pw, v| pw.write_i32(*v));
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.SerializeFormat",
        "pretty_ignore_null_fields",
        CompareMode::Exact,
        "インデント整形＋ignore_null_fields=true",
        |w| {
            w.write_bool(true);
            w.write_bool(true);
            w.write_str("node");
            w.write_option(Option::<String>::None.as_ref(), |pw, s| {
                pw.write_str(s.as_str())
            });
            w.write_str_array(&["x", "y"]);
            w.write_option(Option::<i32>::None.as_ref(), |pw, v| pw.write_i32(*v));
        },
    );

    // 7. DeserializeStruct
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.DeserializeStruct",
        "valid_all_fields",
        CompareMode::Exact,
        "全フィールド指定デシリアライズ",
        |w| {
            w.write_str(r#"{"host":"127.0.0.1","port":8443,"enabled":true,"note":"tls"}"#);
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(false);
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.DeserializeStruct",
        "case_insensitive_and_jsonc",
        CompareMode::Exact,
        "大文字小文字無視＋JSONC＋任意フィールド省略",
        |w| {
            w.write_str("// cfg\n{\"HOST\":\"localhost\",\"Port\":8080,\"ENABLED\":false,}");
            w.write_bool(true);
            w.write_bool(true);
            w.write_bool(true);
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.DeserializeStruct",
        "case_sensitive_mismatch_err",
        CompareMode::Error,
        "case_insensitive=false での大文字キー拒否",
        |w| {
            w.write_str(r#"{"HOST":"localhost","port":8080,"enabled":true}"#);
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(false);
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.DeserializeStruct",
        "port_out_of_range_err",
        CompareMode::Error,
        "u16 範囲外 (70000) 拒否",
        |w| {
            w.write_str(r#"{"host":"localhost","port":70000,"enabled":true}"#);
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(false);
        },
    );

    // 8. DuplicateKeys
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.DuplicateKeys",
        "last_write_wins",
        CompareMode::Exact,
        "重複キー後勝ち解決 {\"a\":1,\"a\":2,\"b\":3}",
        |w| w.write_str(r#"{"a":1,"a":2,"b":3}"#),
    );

    // 9. ReaderBom
    let bom_json = "\u{FEFF}{\"ok\":true}";
    reg.add(
        NS,
        "System.Text.Json.JsonSerializer.ReaderBom",
        "with_options_strips_bom",
        CompareMode::Exact,
        "deserialize_from_reader_with_options BOM自動除去",
        move |w| {
            w.write_bytes(bom_json.as_bytes());
            w.write_bool(true);
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonSerializer.ReaderBom",
        "plain_reader_bom_changed",
        CompareMode::Changed,
        "deserialize_from_reader BOM非除去 (.NET=Ok vs dotrs=Error)",
        move |w| {
            w.write_bytes(bom_json.as_bytes());
            w.write_bool(false);
        },
        verify_plain_reader_bom_changed,
    );
}

fn write_prim_args(w: &mut PayloadWriter, kind: u8, b: bool, i: i64, u: u64, f: f64, s: &str) {
    w.write_u8(kind);
    w.write_bool(b);
    w.write_i64(i);
    w.write_u64(u);
    w.write_f64(f);
    w.write_str(s);
}

pub(super) fn expect_ok<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok => Ok(o),
        Ok(o) => Err(format!(
            "[{env}] Ok 期待に対し {:?}: {}",
            o.status,
            String::from_utf8_lossy(&o.payload)
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn expect_err(env: &str, res: &Result<RpcOutcome, String>) -> Result<(), String> {
    match res {
        Ok(o) if o.status == RpcStatus::ExpectedError => Ok(()),
        Ok(o) => Err(format!("[{env}] ExpectedError 期待に対し {:?}", o.status)),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn assert_dotrs_3env_equal(resp: &FourEnvResponses) -> Result<&RpcOutcome, String> {
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    if w.payload != g.payload || w.payload != m.payload {
        return Err(String::from("dotrs 3 環境間でペイロードが不一致です"));
    }
    Ok(w)
}

fn verify_max_depth_zero_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    if o.payload.is_empty() {
        return Err(String::from("[csharp] max_depth=0 でのパース結果が空です"));
    }
    expect_err("dotrs-win", &resp.win)?;
    expect_err("dotrs-glibc", &resp.glibc)?;
    expect_err("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_f64_three_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    let mut r_orig = PayloadReader::new(&o.payload);
    let orig_str = r_orig.read_str()?;
    r_orig.ensure_exhausted()?;
    if orig_str != "3" {
        return Err(format!("[csharp] 期待 \"3\" に対し \"{orig_str}\""));
    }

    let w = assert_dotrs_3env_equal(resp)?;
    let mut r_dotrs = PayloadReader::new(&w.payload);
    let dotrs_str = r_dotrs.read_str()?;
    r_dotrs.ensure_exhausted()?;
    if dotrs_str != "3.0" {
        return Err(format!("[dotrs] 期待 \"3.0\" に対し \"{dotrs_str}\""));
    }
    Ok(())
}

fn verify_plain_reader_bom_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let _ = expect_ok("csharp", orig)?;
    expect_err("dotrs-win", &resp.win)?;
    expect_err("dotrs-glibc", &resp.glibc)?;
    expect_err("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_negative_zero_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    let mut r_o = PayloadReader::new(&o.payload);
    let o_tag = r_o.read_u8()?;
    let o_val = r_o.read_i64()?;
    r_o.ensure_exhausted()?;
    if o_tag != 3 || o_val != 0 {
        return Err(format!(
            "[csharp] 期待 tag=3, val=0 に対し tag={o_tag}, val={o_val}"
        ));
    }

    let w = assert_dotrs_3env_equal(resp)?;
    let mut r_w = PayloadReader::new(&w.payload);
    let w_tag = r_w.read_u8()?;
    let w_val = r_w.read_u64()?;
    r_w.ensure_exhausted()?;
    if w_tag != 2 || w_val != 0 {
        return Err(format!(
            "[dotrs] 期待 tag=2, val=0 に対し tag={w_tag}, val={w_val}"
        ));
    }
    Ok(())
}

fn verify_serialize_surrogate_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    let mut r_o = PayloadReader::new(&o.payload);
    let o_str = r_o.read_str()?;
    r_o.ensure_exhausted()?;
    let expected_orig = r#""a\"b\\c\nd/日本語\uD83D\uDE80""#;
    if o_str != expected_orig {
        return Err(format!("[csharp] 期待 {expected_orig} に対し {o_str}"));
    }

    let w = assert_dotrs_3env_equal(resp)?;
    let mut r_w = PayloadReader::new(&w.payload);
    let w_str = r_w.read_str()?;
    r_w.ensure_exhausted()?;
    let expected_dotrs = r#""a\"b\\c\nd/日本語🚀""#;
    if w_str != expected_dotrs {
        return Err(format!("[dotrs] 期待 {expected_dotrs} に対し {w_str}"));
    }
    Ok(())
}
