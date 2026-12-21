use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

fn check_ok_env<'a>(env: &str, res: &'a Result<RpcOutcome, String>) -> Result<&'a [u8], String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok => Ok(&o.payload),
        Ok(o) => Err(format!(
            "[{env}] Status=0 (Ok) を期待しましたが {:?} でした: {}",
            o.status,
            String::from_utf8_lossy(&o.payload)
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn check_err_env(env: &str, res: &Result<RpcOutcome, String>) -> Result<(), String> {
    match res {
        Ok(o) if o.status == RpcStatus::ExpectedError => Ok(()),
        Ok(o) => Err(format!(
            "[{env}] Status=1 (ExpectedError) を期待しましたが {:?} でした",
            o.status
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn check_dotrs_ok_equal(resp: &FourEnvResponses) -> Result<&[u8], String> {
    let w = check_ok_env("dotrs-win", &resp.win)?;
    let g = check_ok_env("dotrs-glibc", &resp.glibc)?;
    let m = check_ok_env("dotrs-musl", &resp.musl)?;
    if g != w {
        return Err(String::from(
            "[dotrs-glibc] dotrs-win とペイロードが不一致です",
        ));
    }
    if m != w {
        return Err(String::from(
            "[dotrs-musl] dotrs-win とペイロードが不一致です",
        ));
    }
    Ok(w)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn verify_dotrs_expected_error(resp: &FourEnvResponses) -> Result<(), String> {
    check_err_env("dotrs-win", &resp.win)?;
    check_err_env("dotrs-glibc", &resp.glibc)?;
    check_err_env("dotrs-musl", &resp.musl)?;
    Ok(())
}

pub fn verify_headers_dotrs_order_and_utf8(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let empty_init = r.read_bool()?;
    let len_after_set = r.read_u32()?;
    let clone_count = r.read_u32()?;
    let first_val = r.read_string()?;
    let pairs = r.read_string_array()?;
    let empty_after_clear = r.read_bool()?;
    r.ensure_exhausted()?;

    if !empty_init || !empty_after_clear {
        return Err(String::from("is_empty 判定が期待と一致しません"));
    }
    if len_after_set != 3 || clone_count != 1 || first_val != "replaced" {
        return Err(format!(
            "len/HeaderValues 不一致: len={len_after_set}, count={clone_count}, first={first_val}"
        ));
    }
    let expected = ["X-A=replaced", "X-B=2", "X-Utf8=日本語\tOK"];
    if pairs.len() != expected.len() {
        return Err(format!("ヘッダーペア数が不一致です: {}", pairs.len()));
    }
    for (i, exp) in expected.iter().enumerate() {
        if pairs.get(i).map(String::as_str) != Some(*exp) {
            return Err(format!("ヘッダー挿入順序不一致 at {i}: {:?}", pairs.get(i)));
        }
    }
    Ok(())
}

pub fn verify_headers_dotrs_protocol_helpers(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let ct = r.read_string()?;
    let cl = r.read_u64()?;
    let chunked = r.read_bool()?;
    let ka11 = r.read_bool()?;
    let ka10 = r.read_bool()?;
    let ka11_close = r.read_bool()?;
    let ka10_explicit = r.read_bool()?;
    let proxy_auth = r.read_string()?;
    r.ensure_exhausted()?;

    if ct != "application/json"
        || cl != 128
        || !chunked
        || !ka11
        || ka10
        || ka11_close
        || !ka10_explicit
        || proxy_auth != "Basic cHVzZXI6cHBhc3M="
    {
        return Err(format!(
            "プロトコルヘルパー検証失敗: ct={ct}, cl={cl}, chunked={chunked}, proxy_auth={proxy_auth}"
        ));
    }
    Ok(())
}

pub fn verify_content_form_space_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let orig_bytes = check_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(orig_bytes);
    let oct = ro.read_option(|x| x.read_string())?;
    let oraw = ro.read_bytes()?.to_vec();
    ro.ensure_exhausted()?;
    if oct.as_deref() != Some("application/x-www-form-urlencoded")
        || oraw != b"msg=hello+world&plus=a%2Bb"
    {
        return Err(format!(
            "[csharp] フォームエンコード不一致: {:?}",
            String::from_utf8_lossy(&oraw)
        ));
    }

    let d_bytes = check_dotrs_ok_equal(resp)?;
    let mut rd = PayloadReader::new(d_bytes);
    let dct = rd.read_option(|x| x.read_string())?;
    let draw = rd.read_bytes()?.to_vec();
    rd.ensure_exhausted()?;
    if dct.as_deref() != Some("application/x-www-form-urlencoded")
        || draw != b"msg=hello%20world&plus=a%2Bb"
    {
        return Err(format!(
            "[dotrs] フォームエンコード不一致: {:?}",
            String::from_utf8_lossy(&draw)
        ));
    }
    Ok(())
}

pub fn verify_content_dotrs_utf8_ok(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let b = r.read_string()?;
    let o = r.read_string()?;
    r.ensure_exhausted()?;
    if b != "こんにちは dotrs🚀" || o != "こんにちは dotrs🚀" {
        return Err(format!("UTF-8 文字列不一致: {b} / {o}"));
    }
    Ok(())
}

pub fn verify_content_dotrs_form_parse_ok(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let msg = r.read_string()?;
    let lang = r.read_string()?;
    r.ensure_exhausted()?;
    if msg != "hello world!" || lang != "日本語" {
        return Err(format!("フォームデコード不一致: msg={msg}, lang={lang}"));
    }
    Ok(())
}

pub fn verify_multipart_serialize_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let orig_bytes = check_ok_env("csharp", orig)?;
    check_multipart_payload("csharp", orig_bytes, true)?;

    let d_bytes = check_dotrs_ok_equal(resp)?;
    check_multipart_payload("dotrs", d_bytes, false)?;
    Ok(())
}

fn check_multipart_payload(env: &str, bytes: &[u8], expect_quoted: bool) -> Result<(), String> {
    let mut r = PayloadReader::new(bytes);
    let ct = r.read_string()?;
    let count = r.read_u32()?;
    let body = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;

    let expected_ct = if expect_quoted {
        "multipart/form-data; boundary=\"conf-b1\""
    } else {
        "multipart/form-data; boundary=conf-b1"
    };
    if ct != expected_ct || count != 2 {
        return Err(format!(
            "[{env}] Content-Type/part数不一致: ct={ct}, count={count}"
        ));
    }
    if !contains_bytes(&body, b"--conf-b1\r\n")
        || !body.ends_with(b"--conf-b1--\r\n")
        || (!contains_bytes(&body, b"name=\"title\"") && !contains_bytes(&body, b"name=title"))
    {
        return Err(format!("[{env}] マルチパート境界または title 不一致"));
    }
    if !contains_bytes(&body, "hello-マルチ".as_bytes())
        || (!contains_bytes(&body, b"filename=\"a.bin\"")
            && !contains_bytes(&body, b"filename=a.bin"))
        || !contains_bytes(&body, &[0xDE, 0xAD, 0xBE, 0xEF])
    {
        return Err(format!("[{env}] マルチパートパート内容不一致"));
    }
    Ok(())
}

pub fn verify_multipart_dotrs_create_and_quoted(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let valid_prefix = r.read_bool()?;
    let valid_len = r.read_bool()?;
    let valid_hex = r.read_bool()?;
    let empty_before = r.read_bool()?;
    let quoted_ct = r.read_string()?;
    r.ensure_exhausted()?;

    if !valid_prefix || !valid_len || !valid_hex {
        return Err(format!(
            "CSPRNG バウンダリ形式不正: prefix={valid_prefix}, len={valid_len}, hex={valid_hex}"
        ));
    }
    if !empty_before || quoted_ct != "multipart/form-data; boundary=\"a b(c)\"" {
        return Err(format!("quoted_ct 不一致: {quoted_ct}"));
    }
    Ok(())
}

pub fn verify_multipart_dotrs_stream_sized(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let len_opt = r.read_option(|x| x.read_u64())?;
    let replayable = r.read_bool()?;
    let ct = r.read_string()?;
    let wire = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;

    if len_opt.is_none() || replayable || ct != "multipart/form-data; boundary=stream-mp-1" {
        return Err(format!(
            "ストリームマルチパート属性不正: len={len_opt:?}, replay={replayable}"
        ));
    }
    if !contains_bytes(&wire, b"stream-xyz")
        || !contains_bytes(&wire, b"--stream-mp-1--\r\n")
        || !contains_bytes(&wire, b"Content-Length:")
    {
        return Err(String::from("マルチパートストリーム出力不正"));
    }
    Ok(())
}

pub fn verify_multipart_dotrs_stream_unknown(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let is_none = r.read_bool()?;
    let replayable = r.read_bool()?;
    r.ensure_exhausted()?;
    if !is_none || replayable {
        return Err(String::from("長さ不明 StreamContent 属性不正"));
    }
    Ok(())
}

pub fn verify_multipart_dotrs_stream_factory(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let replayable = r.read_bool()?;
    let len_opt = r.read_option(|x| x.read_u64())?;
    r.ensure_exhausted()?;
    if !replayable || len_opt.unwrap_or(0) <= 3 {
        return Err(format!(
            "from_factory マルチパート属性不正: replay={replayable}, len={len_opt:?}"
        ));
    }
    Ok(())
}

pub fn verify_method_unknown_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let o_bytes = check_ok_env("csharp", orig)?;
    let mut r = PayloadReader::new(o_bytes);
    let m = r.read_string()?;
    r.ensure_exhausted()?;
    if m != "BREW" {
        return Err(format!("[csharp] カスタムメソッド不一致: {m}"));
    }
    verify_dotrs_expected_error(resp)
}

pub fn verify_request_dotrs_mutual_exclusion(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    for idx in 0..6 {
        if !r.read_bool()? {
            return Err(format!(
                "HttpRequestMessage 排他/マルチパート条件 {idx} が偽です"
            ));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}

pub fn verify_response_dotrs_status_and_error(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    for idx in 0..5 {
        if !r.read_bool()? {
            return Err(format!("HttpStatusCode 分類フラグ {idx} が偽です"));
        }
    }
    let disp_ok = r.read_string()?;
    let disp_418 = r.read_string()?;
    let is_c = r.read_bool()?;
    let is_cc = r.read_bool()?;
    let sc = r.read_u16()?;
    let io_c = r.read_bool()?;
    r.ensure_exhausted()?;

    if disp_ok != "200 OK" || disp_418 != "418" || !is_c || !is_cc || sc != 404 || !io_c {
        return Err(format!(
            "HttpResponseMessage/HttpError 属性不一致: {disp_ok} / {disp_418} / {sc}"
        ));
    }
    Ok(())
}

pub fn verify_wire_req_sync_get(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let m = r.read_string()?;
    let t = r.read_string()?;
    let v11 = r.read_bool()?;
    let ftag = r.read_u8()?;
    let flen = r.read_u64()?;
    let ka = r.read_bool()?;
    let host = r.read_string()?;
    let trace = r.read_string()?;
    r.ensure_exhausted()?;
    if m != "GET"
        || t != "/items?a=1"
        || !v11
        || ftag != 0
        || flen != 0
        || !ka
        || host != "example.com:8080"
        || trace != "t1"
    {
        return Err(format!("Wire GET 不一致: {m} {t} host={host}"));
    }
    Ok(())
}

pub fn verify_wire_req_sync_post(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let m = r.read_string()?;
    let t = r.read_string()?;
    let ftag = r.read_u8()?;
    let flen = r.read_u64()?;
    let ct = r.read_string()?;
    let rest = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;
    if m != "POST"
        || t != "/submit"
        || ftag != 1
        || flen != 10
        || ct != "text/plain; charset=utf-8"
        || rest != b"hello-post"
    {
        return Err(format!("Wire POST 不一致: {m} {t} flen={flen}"));
    }
    Ok(())
}

pub fn verify_wire_req_sync_chunked(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let ftag = r.read_u8()?;
    let flen = r.read_u64()?;
    let ka = r.read_bool()?;
    let is_c = r.read_bool()?;
    let has_wire = r.read_bool()?;
    r.ensure_exhausted()?;
    if ftag != 2 || flen != 0 || ka || !is_c || !has_wire {
        return Err(format!(
            "Wire chunked リクエスト検証失敗: ftag={ftag}, flen={flen}, ka={ka}, is_c={is_c}, has_wire={has_wire}"
        ));
    }
    Ok(())
}

pub fn verify_wire_req_sync_v10(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let v10 = r.read_bool()?;
    let ka = r.read_bool()?;
    r.ensure_exhausted()?;
    if !v10 || ka {
        return Err(String::from("Wire HTTP/1.0 検証失敗"));
    }
    Ok(())
}

pub fn verify_wire_req_async(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let m = r.read_string()?;
    let t = r.read_string()?;
    let ftag = r.read_u8()?;
    let flen = r.read_u64()?;
    r.ensure_exhausted()?;
    if m != "POST" || t != "/async-ep" || ftag != 1 || flen != 10 {
        return Err(String::from("Wire 非同期リクエスト検証失敗"));
    }
    Ok(())
}

pub fn verify_wire_res_sync_cl(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let code = r.read_u16()?;
    let ka = r.read_bool()?;
    let bytes = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;
    if code != 200 || !ka || bytes != b"sync-wire-ok" {
        return Err(String::from("Wire 同期レスポンス検証失敗"));
    }
    Ok(())
}

pub fn verify_wire_res_async_cl(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let code = r.read_u16()?;
    let ka = r.read_bool()?;
    let bytes = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;
    if code != 201 || !ka || bytes != b"async-wire-ok" {
        return Err(String::from("Wire 非同期レスポンス検証失敗"));
    }
    Ok(())
}

pub fn verify_wire_res_chunked(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let code = r.read_u16()?;
    let ka = r.read_bool()?;
    let bytes = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;
    if code != 200 || !ka || bytes != b"hello-world" {
        return Err(String::from("Wire chunked レスポンス検証失敗"));
    }
    Ok(())
}

pub fn verify_wire_res_until_eof(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let v10 = r.read_bool()?;
    let ka = r.read_bool()?;
    let bytes = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;
    if !v10 || ka || bytes != b"until-eof-data" {
        return Err(String::from("Wire UntilEof レスポンス検証失敗"));
    }
    Ok(())
}

pub fn verify_wire_res_1xx_skip(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let code = r.read_u16()?;
    let ka = r.read_bool()?;
    let bytes = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;
    if code != 200 || !ka || bytes != b"ok" {
        return Err(String::from("Wire 1xx スキップ検証失敗"));
    }
    Ok(())
}

pub fn verify_wire_res_101_keep(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let code = r.read_u16()?;
    let ftag = r.read_u8()?;
    let ka = r.read_bool()?;
    r.ensure_exhausted()?;
    if code != 101 || ftag != 0 || ka {
        return Err(String::from("Wire 101 応答保持検証失敗"));
    }
    Ok(())
}

pub fn verify_wire_res_empty_bodies(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let f1 = r.read_u8()?;
    let c2 = r.read_u16()?;
    let l2 = r.read_u32()?;
    let c3 = r.read_u16()?;
    let l3 = r.read_u32()?;
    r.ensure_exhausted()?;
    if f1 != 0 || c2 != 204 || l2 != 0 || c3 != 304 || l3 != 0 {
        return Err(String::from("Wire HEAD/204/304 空ボディ検証失敗"));
    }
    Ok(())
}

pub fn verify_wire_res_pipelining(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let ka1 = r.read_bool()?;
    let b1 = r.read_bytes()?.to_vec();
    let ka2 = r.read_bool()?;
    let b2 = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;
    if !ka1 || b1 != b"one" || !ka2 || b2 != b"two" {
        return Err(String::from("Wire パイプライニング再利用検証失敗"));
    }
    Ok(())
}

pub fn verify_client_redirect_limit_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let o_bytes = check_ok_env("csharp", orig)?;
    let mut r = PayloadReader::new(o_bytes);
    let status = r.read_u16()?;
    r.ensure_exhausted()?;
    if status != 302 {
        return Err(format!(
            "[csharp] 上限超過時の応答ステータス不一致: {status}"
        ));
    }
    verify_dotrs_expected_error(resp)
}

pub fn verify_client_dotrs_builder_pool(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let base_matches = r.read_bool()?;
    let tag_count = r.read_u32()?;
    let timeout_ms = r.read_u64()?;
    let resolved_matches = r.read_bool()?;
    let res_text = r.read_string()?;
    let idle_ok = r.read_bool()?;
    let idle_clear = r.read_u32()?;
    r.ensure_exhausted()?;
    if !base_matches
        || tag_count != 2
        || timeout_ms != 5000
        || !resolved_matches
        || res_text != "pool-ok"
        || !idle_ok
        || idle_clear != 0
    {
        return Err(format!(
            "ビルダー・プール検証失敗: base={base_matches}, tags={tag_count}, resolved={resolved_matches}"
        ));
    }
    Ok(())
}

pub fn verify_client_dotrs_proxy_unit(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let https_err = r.read_bool()?;
    let redacted = r.read_bool()?;
    let b_cidr = r.read_bool()?;
    let b_sub = r.read_bool()?;
    let not_direct = r.read_bool()?;
    let env_port = r.read_u16()?;
    let pa = r.read_string()?;
    r.ensure_exhausted()?;
    if !https_err
        || !redacted
        || !b_cidr
        || !b_sub
        || !not_direct
        || env_port != 9000
        || pa != "pa=Basic YWxpY2U6cHc="
    {
        return Err(format!("HttpProxy 検証失敗: env_port={env_port}, pa={pa}"));
    }
    Ok(())
}

pub fn verify_client_dotrs_retry(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let get_res = r.read_string()?;
    let post_no_retry = r.read_u16()?;
    let post_no_att = r.read_u32()?;
    let post_retry = r.read_u16()?;
    let post_att = r.read_u32()?;
    let replay_res = r.read_string()?;
    r.ensure_exhausted()?;
    if get_res != "ok-attempt=3:"
        || post_no_retry != 503
        || post_no_att != 1
        || post_retry != 503
        || post_att != 3
        || replay_res != "ok-attempt=3:replay"
    {
        return Err(format!(
            "リトライ検証失敗: {get_res}, {post_no_att}, {post_att}, {replay_res}"
        ));
    }
    Ok(())
}

pub fn verify_client_dotrs_decoder_ok(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let decoded = r.read_string()?;
    let ce_stripped = r.read_bool()?;
    let cl_stripped = r.read_bool()?;
    let saw_ae = r.read_string()?;
    let stream_out = r.read_string()?;
    let unk_ce = r.read_string()?;
    let unk_body = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;
    if decoded != "AAABBCCCC"
        || !ce_stripped
        || !cl_stripped
        || !saw_ae.contains("x-rle")
        || stream_out != "AAABBCCCC"
        || unk_ce != "x-unknown"
        || unk_body != b"raw-pass"
    {
        return Err(format!(
            "ContentDecoder 検証失敗: decoded={decoded}, ae={saw_ae}"
        ));
    }
    Ok(())
}

pub fn verify_client_dotrs_json_helpers(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = check_dotrs_ok_equal(resp)?;
    let mut r = PayloadReader::new(payload);
    let r1 = r.read_string()?;
    let r2 = r.read_string()?;
    let r3 = r.read_string()?;
    let r4 = r.read_string()?;
    let all_ok = r.read_bool()?;
    r.ensure_exhausted()?;
    if r1 != "POST:a" || r2 != "PUT:b" || r3 != "PATCH:c" || r4 != "GET:none" || !all_ok {
        return Err(format!("JSON ヘルパー検証失敗: {r1} {r2} {r3} {r4}"));
    }
    Ok(())
}
