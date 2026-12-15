use dotrs_conformance_shared::PayloadWriter;

use super::verifiers;
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.Net.Http";

fn write_header_ops(w: &mut PayloadWriter, ops: &[(u8, &str, &str)], query: &str) {
    w.write_array(ops, |pw, (op, k, v)| {
        pw.write_u8(*op);
        pw.write_str(k);
        pw.write_str(v);
    });
    w.write_str(query);
}

fn write_pairs(w: &mut PayloadWriter, pairs: &[(&str, &str)]) {
    w.write_array(pairs, |pw, (k, v)| {
        pw.write_str(k);
        pw.write_str(v);
    });
}

fn write_multipart_args(
    w: &mut PayloadWriter,
    boundary: &str,
    texts: &[(&str, &str)],
    bins: &[(&str, Option<&str>, Option<&str>, &[u8])],
) {
    w.write_str(boundary);
    w.write_array(texts, |pw, (n, v)| {
        pw.write_str(n);
        pw.write_str(v);
    });
    w.write_array(bins, |pw, (n, fn_opt, ct_opt, data)| {
        pw.write_str(n);
        pw.write_option(fn_opt.as_ref(), |x, s| x.write_str(s));
        pw.write_option(ct_opt.as_ref(), |x, s| x.write_str(s));
        pw.write_bytes(data);
    });
}

fn write_req_args(
    w: &mut PayloadWriter,
    kind: u8,
    uri: &str,
    ver_minor: u8,
    headers: &[(&str, &str)],
    basic: Option<(&str, &str)>,
    bearer: Option<&str>,
    over_method: Option<&str>,
    over_uri: Option<&str>,
) {
    w.write_u8(kind);
    w.write_str(uri);
    w.write_u8(ver_minor);
    write_pairs(w, headers);
    let bu = basic.map(|(u, _)| u);
    let bp = basic.map(|(_, p)| p);
    w.write_option(bu.as_ref(), |pw, s| pw.write_str(s));
    w.write_option(bp.as_ref(), |pw, s| pw.write_str(s));
    w.write_option(bearer.as_ref(), |pw, s| pw.write_str(s));
    w.write_option(over_method.as_ref(), |pw, s| pw.write_str(s));
    w.write_option(over_uri.as_ref(), |pw, s| pw.write_str(s));
}

/// `conf-10` 前半（HttpHeaders, HttpContent, MultipartFormDataContent, HttpRequestMessage, HttpResponseMessage）を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    // --- 1. HttpHeaders ---
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "複数値追加・大小文字非区別検索",
        CompareMode::Exact,
        "Set-Cookie/set-cookie 複数値追加後 SET-COOKIE 検索",
        |w| {
            write_header_ops(
                w,
                &[
                    (0, "Set-Cookie", "sid=1"),
                    (0, "X-Other", "ignore"),
                    (0, "set-cookie", "theme=dark"),
                ],
                "SET-COOKIE",
            );
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "上書きsetと削除remove・clear",
        CompareMode::Exact,
        "set上書き・remove削除・clear後検索",
        |w| {
            write_header_ops(
                w,
                &[
                    (0, "X-Custom", "a"),
                    (0, "x-custom", "b"),
                    (1, "X-CUSTOM", "final"),
                    (0, "X-Temp", "temp"),
                    (2, "x-temp", ""),
                ],
                "x-custom",
            );
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "不在ヘッダー検索とタブ文字許容",
        CompareMode::Exact,
        "水平タブを含む値追加後・不在キー検索",
        |w| {
            write_header_ops(w, &[(0, "X-Tab", "v1\tv2")], "X-Missing");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "CRLFインジェクション値拒否",
        CompareMode::Error,
        "値に \\r\\n を含むヘッダー追加",
        |w| {
            write_header_ops(w, &[(0, "X-Bad", "ok\r\nEvil: 1")], "X-Bad");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "NUL制御文字と不正ヘッダー名拒否",
        CompareMode::Error,
        "空白入りヘッダー名とNUL文字拒否",
        |w| {
            write_header_ops(w, &[(0, "Bad Name", "val")], "Bad Name");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "空ヘッダー名拒否",
        CompareMode::Error,
        "空文字列ヘッダー名",
        |w| {
            write_header_ops(w, &[(0, "", "val")], "");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.BasicAndBearerAuth",
        "Basic認証ヘッダー生成",
        CompareMode::Exact,
        "alice:s3cr3t -> Basic YWxpY2U6czNjcjN0",
        |w| {
            w.write_u8(0);
            w.write_str("alice");
            w.write_str("s3cr3t");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.BasicAndBearerAuth",
        "Bearer認証ヘッダー生成",
        CompareMode::Exact,
        "Bearer jwt-token-01",
        |w| {
            w.write_u8(1);
            w.write_str("jwt-token-01");
            w.write_str("");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.BasicAndBearerAuth",
        "BearerトークンCRLF空白拒否",
        CompareMode::Error,
        "空白入り Bearer トークン",
        |w| {
            w.write_u8(1);
            w.write_str("bad token\r\n");
            w.write_str("");
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "挿入順維持・set位置保持・UTF8値・HeaderValues",
        CompareMode::DotrsOnly,
        "with_capacity/is_empty/iter/UTF-8値",
        |w| w.write_u8(0),
        verifiers::verify_headers_dotrs_order_and_utf8,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "ContentLength重複・chunked・KeepAlive・ProxyAuth",
        CompareMode::DotrsOnly,
        "プロトコル解析ヘルパー一式",
        |w| w.write_u8(1),
        verifiers::verify_headers_dotrs_protocol_helpers,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "矛盾ContentLength拒否",
        CompareMode::DotrsOnly,
        "Content-Length: 10, 20",
        |w| w.write_u8(2),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "非数値ContentLength拒否",
        CompareMode::DotrsOnly,
        "Content-Length: abc",
        |w| w.write_u8(3),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "Basic認証ユーザー名コロン拒否",
        CompareMode::DotrsOnly,
        "username=a:b",
        |w| w.write_u8(4),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "空Bearerトークン拒否",
        CompareMode::DotrsOnly,
        "token=\"\"",
        |w| w.write_u8(5),
        verifiers::verify_dotrs_expected_error,
    );

    // --- 2. HttpContent ---
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FactoryAndRead",
        "空コンテンツ構築",
        CompareMode::Exact,
        "empty() -> len=0, ct=None",
        |w| {
            w.write_u8(0);
            w.write_bytes(&[]);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FactoryAndRead",
        "バイナリコンテンツ構築",
        CompareMode::Exact,
        "bytes([0x00,0xFF,0x80,0x10])",
        |w| {
            w.write_u8(1);
            w.write_bytes(&[0x00, 0xFF, 0x80, 0x10]);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FactoryAndRead",
        "UTF8テキストコンテンツ構築",
        CompareMode::Exact,
        "text(\"こんにちは dotrs🚀\")",
        |w| {
            w.write_u8(2);
            w.write_bytes("こんにちは dotrs🚀".as_bytes());
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FactoryAndRead",
        "JSONテキストコンテンツ構築",
        CompareMode::Exact,
        "json(\"{\\\"ok\\\":true}\")",
        |w| {
            w.write_u8(3);
            w.write_bytes(br#"{"ok":true}"#);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FormUrlEncoded",
        "フォームURLエンコード空と日本語",
        CompareMode::Exact,
        "空配列および日本語エンコード",
        |w| write_pairs(w, &[("q", "Rust"), ("lang", "日本語")]),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FormUrlEncoded",
        "フォームURLエンコード空ペア",
        CompareMode::Exact,
        "空スライス &[]",
        |w| write_pairs(w, &[]),
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.FormUrlEncoded",
        "フォーム空白エンコード差分(+と%20)",
        CompareMode::Changed,
        "msg=hello world & plus=a+b",
        |w| write_pairs(w, &[("msg", "hello world"), ("plus", "a+b")]),
        verifiers::verify_content_form_space_changed,
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.WithContentType",
        "Content-Type上書き正常",
        CompareMode::Exact,
        "application/xml; charset=utf-8",
        |w| {
            w.write_bytes(b"<root/>");
            w.write_str("application/xml; charset=utf-8");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.WithContentType",
        "Content-TypeのCRLF拒否",
        CompareMode::Error,
        "text/plain\\r\\nX-Bad: 1",
        |w| {
            w.write_bytes(b"data");
            w.write_str("text/plain\r\nX-Bad: 1");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.JsonRoundTrip",
        "JsonValue動的構築と解析往復",
        CompareMode::Exact,
        "json_value/parse_json 日本語項目",
        |w| {
            w.write_u8(0);
            w.write_str(r#"{"name":"テスト","count":42,"active":true}"#);
            w.write_i32(0);
            w.write_bool(false);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.JsonRoundTrip",
        "構造体JSONシリアライズ・デシリアライズ",
        CompareMode::Exact,
        "from_json/deserialize_json 境界値",
        |w| {
            w.write_u8(1);
            w.write_str("構造体🚀");
            w.write_i32(-99);
            w.write_bool(true);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.JsonRoundTrip",
        "不正JSON構文拒否",
        CompareMode::Error,
        "{bad json",
        |w| {
            w.write_u8(2);
            w.write_str("{bad json");
            w.write_i32(0);
            w.write_bool(false);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.JsonRoundTrip",
        "NaN浮動小数点シリアライズ拒否",
        CompareMode::Error,
        "f64::NAN -> JsonError",
        |w| {
            w.write_u8(3);
            w.write_str("");
            w.write_i32(0);
            w.write_bool(false);
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.DotrsFeatures",
        "as_strとinto_string正常UTF8",
        CompareMode::DotrsOnly,
        "こんにちは dotrs🚀",
        |w| w.write_u8(0),
        verifiers::verify_content_dotrs_utf8_ok,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.DotrsFeatures",
        "as_str不正UTF8拒否",
        CompareMode::DotrsOnly,
        "[0xFF, 0xFE, 0x80]",
        |w| w.write_u8(1),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.DotrsFeatures",
        "parse_form_urlencoded解析",
        CompareMode::DotrsOnly,
        "msg=hello+world%21&lang=日本語",
        |w| w.write_u8(2),
        verifiers::verify_content_dotrs_form_parse_ok,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.DotrsFeatures",
        "parse_form_urlencoded不正%ZZ拒否",
        CompareMode::DotrsOnly,
        "bad=%ZZ",
        |w| w.write_u8(3),
        verifiers::verify_dotrs_expected_error,
    );

    // --- 3. MultipartFormDataContent & StreamContent ---
    reg.add_with_verifier(
        NS,
        "System.Net.Http.MultipartFormDataContent.Serialize",
        "テキストとバイナリ混在シリアライズ",
        CompareMode::Changed,
        "boundary=conf-b1, text+binary",
        |w| {
            write_multipart_args(
                w,
                "conf-b1",
                &[("title", "hello-マルチ")],
                &[("file", Some("a.bin"), Some("application/octet-stream"), &[0xDE, 0xAD, 0xBE, 0xEF])],
            );
        },
        verifiers::verify_multipart_serialize_changed,
    );
    reg.add(
        NS,
        "System.Net.Http.MultipartFormDataContent.Serialize",
        "空バウンダリ拒否",
        CompareMode::Error,
        "boundary=\"\"",
        |w| write_multipart_args(w, "", &[], &[]),
    );
    reg.add(
        NS,
        "System.Net.Http.MultipartFormDataContent.Serialize",
        "71バイト超過バウンダリ拒否",
        CompareMode::Error,
        "71文字のバウンダリ",
        |w| {
            let long_b = "a".repeat(71);
            write_multipart_args(w, &long_b, &[], &[]);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.MultipartFormDataContent.Serialize",
        "セミコロン・CRLF入りバウンダリ拒否",
        CompareMode::Error,
        "boundary=\"bad;b\\r\\n\"",
        |w| write_multipart_args(w, "bad;b\r\n", &[], &[]),
    );
    reg.add(
        NS,
        "System.Net.Http.MultipartFormDataContent.Serialize",
        "フィールド名CRLF拒否",
        CompareMode::Error,
        "name=\"bad\\r\\nname\"",
        |w| write_multipart_args(w, "b1", &[("bad\r\nname", "v")], &[]),
    );
    reg.add(
        NS,
        "System.Net.Http.MultipartFormDataContent.Serialize",
        "空フィールド名拒否",
        CompareMode::Error,
        "name=\"\"",
        |w| write_multipart_args(w, "b1", &[("", "v")], &[]),
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.MultipartFormDataContent.DotrsFeatures",
        "CSPRNG生成とクォート付きバウンダリ",
        CompareMode::DotrsOnly,
        "create() + with_boundary(\"a b(c)\")",
        |w| w.write_u8(0),
        verifiers::verify_multipart_dotrs_create_and_quoted,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.MultipartFormDataContent.DotrsFeatures",
        "テキスト・バイナリ・固定長StreamContent混在",
        CompareMode::DotrsOnly,
        "into_stream_content 確定長送信",
        |w| w.write_u8(1),
        verifiers::verify_multipart_dotrs_stream_sized,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.MultipartFormDataContent.DotrsFeatures",
        "長さ不明StreamContent含有時はチャンク化",
        CompareMode::DotrsOnly,
        "content_length() == None",
        |w| w.write_u8(2),
        verifiers::verify_multipart_dotrs_stream_unknown,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.MultipartFormDataContent.DotrsFeatures",
        "from_factory混在時は再送可能",
        CompareMode::DotrsOnly,
        "is_replayable() == true",
        |w| w.write_u8(3),
        verifiers::verify_multipart_dotrs_stream_factory,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.MultipartFormDataContent.DotrsFeatures",
        "ストリーム入りto_http_content拒否",
        CompareMode::DotrsOnly,
        "StreamContent 含有時 InvalidInput",
        |w| w.write_u8(4),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.MultipartFormDataContent.DotrsFeatures",
        "StreamContent不正Content-Type拒否",
        CompareMode::DotrsOnly,
        "CRLF 入り Content-Type",
        |w| w.write_u8(5),
        verifiers::verify_dotrs_expected_error,
    );

    // --- 4. HttpRequestMessage (+ HttpMethod, HttpVersion) ---
    for m in ["GET", "post", "Put", "DELETE", "head", "OPTIONS", "pAtCh", "TRACE", "CONNECT"] {
        reg.add(
            NS,
            "System.Net.Http.HttpRequestMessage.MethodParse",
            alloc::format!("メソッド解析_{m}"),
            CompareMode::Exact,
            alloc::format!("HttpMethod::parse(\"{m}\")"),
            |w| w.write_str(m),
        );
    }
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.MethodParse",
        "空メソッド拒否",
        CompareMode::Error,
        "\"\"",
        |w| w.write_str(""),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.MethodParse",
        "CRLF入りメソッド拒否",
        CompareMode::Error,
        "\"GET\\r\\n\"",
        |w| w.write_str("GET\r\n"),
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpRequestMessage.MethodParse",
        "未知メソッドBREW拒否差分",
        CompareMode::Changed,
        "\"BREW\" -> C#許可 vs dotrs拒否",
        |w| w.write_str("BREW"),
        verifiers::verify_method_unknown_changed,
    );
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.VersionFormat",
        "HTTP_10フォーマット",
        CompareMode::Exact,
        "1.0 -> HTTP/1.0",
        |w| {
            w.write_u8(1);
            w.write_u8(0);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.VersionFormat",
        "HTTP_11フォーマット",
        CompareMode::Exact,
        "1.1 -> HTTP/1.1",
        |w| {
            w.write_u8(1);
            w.write_u8(1);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.VersionFormat",
        "カスタムHTTP_20フォーマット",
        CompareMode::Exact,
        "2.0 -> HTTP/2.0",
        |w| {
            w.write_u8(2);
            w.write_u8(0);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.BuildAndMutate",
        "GET構築とヘッダ・Basic認証設定",
        CompareMode::Exact,
        "GET + HTTP/1.0 + BasicAuth + X-Trace",
        |w| {
            write_req_args(
                w,
                0,
                "http://example.com:8080/items?q=1",
                0,
                &[("X-Trace", "tr-1")],
                Some(("u1", "p1")),
                None,
                None,
                None,
            );
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.BuildAndMutate",
        "POSTテキストとBearer認証・メソッドURI変更",
        CompareMode::Exact,
        "POST text -> PUT + URI上書き + Bearer",
        |w| {
            write_req_args(
                w,
                1,
                "http://example.com/v1",
                1,
                &[("Accept", "application/json")],
                None,
                Some("tok-99"),
                Some("PUT"),
                Some("http://example.com/v2"),
            );
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.BuildAndMutate",
        "PATCH_JSON構築",
        CompareMode::Exact,
        "PATCH + JSON",
        |w| {
            write_req_args(w, 4, "http://example.com/patch", 1, &[], None, None, None, None);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.BuildAndMutate",
        "不正URI拒否",
        CompareMode::Error,
        "\"not a valid uri\"",
        |w| {
            write_req_args(w, 0, "not a valid uri", 1, &[], None, None, None, None);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpRequestMessage.BuildAndMutate",
        "ヘッダーCRLFインジェクション拒否",
        CompareMode::Error,
        "X-Evil: v\\r\\nInjected: 1",
        |w| {
            write_req_args(
                w,
                0,
                "http://example.com/",
                1,
                &[("X-Evil", "v\r\nInjected: 1")],
                None,
                None,
                None,
                None,
            );
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpRequestMessage.DotrsFeatures",
        "インメモリとStreamContent排他・Multipart切替",
        CompareMode::DotrsOnly,
        "with_content/with_stream_content/with_multipart",
        |w| w.write_u8(0),
        verifiers::verify_request_dotrs_mutual_exclusion,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpRequestMessage.DotrsFeatures",
        "post_jsonでInfinity拒否",
        CompareMode::DotrsOnly,
        "f64::INFINITY -> JsonError",
        |w| w.write_u8(1),
        verifiers::verify_dotrs_expected_error,
    );

    // --- 5. HttpResponseMessage (+ HttpStatusCode, HttpError) ---
    reg.add(
        NS,
        "System.Net.Http.HttpResponseMessage.InspectAndEnsure",
        "200OKとensure成功",
        CompareMode::Exact,
        "200 OK + text + ensure=true",
        |w| {
            w.write_u16(200);
            w.write_str("X-Resp");
            w.write_str("ok");
            w.write_u8(1);
            w.write_str("hello-resp");
            w.write_bool(true);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpResponseMessage.InspectAndEnsure",
        "204NoContent成功境界",
        CompareMode::Exact,
        "204 No Content + empty + ensure=true",
        |w| {
            w.write_u16(204);
            w.write_str("X-Empty");
            w.write_str("1");
            w.write_u8(0);
            w.write_str("");
            w.write_bool(true);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpResponseMessage.InspectAndEnsure",
        "404非成功判定(ensureなし)",
        CompareMode::Exact,
        "404 + ensure=false -> is_success=false",
        |w| {
            w.write_u16(404);
            w.write_str("X-Err");
            w.write_str("missing");
            w.write_u8(2);
            w.write_str(r#"{"err":404}"#);
            w.write_bool(false);
        },
    );
    for code in [100u16, 302, 400, 404, 500, 503] {
        reg.add(
            NS,
            "System.Net.Http.HttpResponseMessage.InspectAndEnsure",
            alloc::format!("ensure非2xx拒否_{code}"),
            CompareMode::Error,
            alloc::format!("status={code}, ensure=true"),
            |w| {
                w.write_u16(code);
                w.write_str("X-Err");
                w.write_str("fail");
                w.write_u8(0);
                w.write_str("");
                w.write_bool(true);
            },
        );
    }
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpResponseMessage.DotrsFeatures",
        "HttpStatusCode分類とHttpErrorヘルパー",
        CompareMode::DotrsOnly,
        "418/Display/canceled/status_code/IoError変換",
        |w| w.write_u8(0),
        verifiers::verify_response_dotrs_status_and_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpResponseMessage.DotrsFeatures",
        "範囲外ステータス99拒否",
        CompareMode::DotrsOnly,
        "from_u16(99)",
        |w| w.write_u8(1),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpResponseMessage.DotrsFeatures",
        "範囲外ステータス1000拒否",
        CompareMode::DotrsOnly,
        "from_u16(1000)",
        |w| w.write_u8(2),
        verifiers::verify_dotrs_expected_error,
    );
}
