use dotrs_conformance_shared::PayloadWriter;

use super::part1::{NS, write_pairs};
use super::verifiers;
use crate::engine::{CompareMode, SuiteRegistry};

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

/// `conf-10` 前半2（MultipartFormDataContent, HttpRequestMessage, HttpResponseMessage）を登録します。
pub fn register(reg: &mut SuiteRegistry) {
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
                &[(
                    "file",
                    Some("a.bin"),
                    Some("application/octet-stream"),
                    &[0xDE, 0xAD, 0xBE, 0xEF],
                )],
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
    for m in [
        "GET", "post", "Put", "DELETE", "head", "OPTIONS", "pAtCh", "TRACE", "CONNECT",
    ] {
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
            write_req_args(
                w,
                4,
                "http://example.com/patch",
                1,
                &[],
                None,
                None,
                None,
                None,
            );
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
