use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use dotrs::System::IO::{Cursor, IoError, IoErrorKind, IoResult, Read};
use dotrs::System::Net::Http::{
    BodyFraming, ContentDecoder, Http1Options, HttpClient, HttpContent, HttpError, HttpMethod,
    HttpProxy, HttpResult, HttpRetryPolicy, HttpStatusCode, StreamContent,
};
use dotrs::System::Threading::{CancellationTokenSource, block_on};
use dotrs::System::Uri;
use dotrs::impl_json_struct;

use super::part3::{LoopbackMockServer, MockResponse, err_http};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

#[derive(Clone, Debug)]
struct ItemReq {
    name: String,
}

impl_json_struct!(ItemReq { name: String });

#[derive(Clone, Debug)]
struct ItemRes {
    echoed: String,
    ok: bool,
}

impl_json_struct!(ItemRes {
    echoed: String,
    ok: bool,
});

struct RlePairDecoder;

impl ContentDecoder for RlePairDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        let mut idx = 0usize;
        while let (Some(&count), Some(&val)) = (input.get(idx), input.get(idx.saturating_add(1))) {
            for _ in 0..count {
                output.push(val);
            }
            idx = idx.saturating_add(2);
        }
        if eof && idx < input.len() {
            return Err(IoError::new(
                IoErrorKind::UnexpectedEof,
                "RLE ストリーム末尾が不完全です",
            ));
        }
        Ok(idx)
    }
}

/// `conf-10` 後半3（HttpClient 独自拡張 DotrsOnly）を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.Http.HttpClient.DotrsFeatures",
        handle_client_dotrs_features,
    );
}

fn handle_client_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match scenario {
        0 => run_builder_and_pool(),
        1 => run_proxy_unit_and_auth(),
        2 => run_retry_policy(),
        3 => run_content_decoder_ok(),
        4 => run_content_decoder_bomb_buffered(),
        5 => run_content_decoder_bomb_stream(),
        6 => match HttpClient::builder()
            .register_content_decoder("identity", || Ok(Box::new(RlePairDecoder)))
        {
            Ok(_) => RpcOutcome::fatal("identity デコーダ上書きが許容されました"),
            Err(e) => err_http(e),
        },
        7 => run_stream_read_canceled(),
        8 => run_non_replayable_stream_307(),
        9 => run_json_helpers(),
        _ => RpcOutcome::fatal("未知の HttpClient DotrsFeatures シナリオです"),
    }
}

fn run_builder_and_pool() -> RpcOutcome {
    let server = match LoopbackMockServer::start(|_, _| MockResponse::ok_text("pool-ok")) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let base = format!("http://127.0.0.1:{}/v1/", server.port());
    let client = match HttpClient::builder()
        .base_address(&base)
        .and_then(|b| b.try_add_default_header("X-Tag", "a"))
        .and_then(|b| b.try_add_default_header("X-Tag", "b"))
    {
        Ok(b) => b
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(3))
            .max_connections_per_server(4)
            .pooled_connection_lifetime(Some(Duration::from_secs(60)))
            .pooled_connection_idle_timeout(Some(Duration::from_secs(30)))
            .keep_alive(true)
            .build(),
        Err(e) => return err_http(e),
    };

    let base_matches = client
        .base_address()
        .map(|u| u.as_str() == base)
        .unwrap_or(false);
    let tag_count = client.default_request_headers().get_all("X-Tag").count();
    let timeout_ms = client
        .timeout()
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);
    let resolved = match client.resolve_uri("items") {
        Ok(u) => u.as_str().to_string(),
        Err(e) => return err_http(e),
    };
    let resolved_matches = resolved == format!("http://127.0.0.1:{}/v1/items", server.port());
    let res_text = match client.get_string("items") {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };
    let idle_after_req = client.idle_connection_count();
    client.clear_idle_connections();
    let idle_after_clear = client.idle_connection_count();

    RpcOutcome::ok_with(|w| {
        w.write_bool(base_matches);
        w.write_u32(u32::try_from(tag_count).unwrap_or(0));
        w.write_u64(timeout_ms);
        w.write_bool(resolved_matches);
        w.write_str(&res_text);
        w.write_bool(idle_after_req >= 1);
        w.write_u32(u32::try_from(idle_after_clear).unwrap_or(u32::MAX));
    })
}

fn run_proxy_unit_and_auth() -> RpcOutcome {
    let https_err = HttpProxy::parse("https://proxy.local:8443").is_err();
    let mut p = match HttpProxy::parse("http://user:s3cr3t@127.0.0.1:8888") {
        Ok(v) => v,
        Err(e) => return err_http(e),
    };
    p = p.with_no_proxy(&["localhost", "10.0.0.0/8"]);
    p.add_no_proxy_rule(".corp.local");
    let dbg = format!("{p:?}");
    let redacted = dbg.contains("<REDACTED>") && !dbg.contains("s3cr3t");

    let u_bypass_cidr = match Uri::parse("http://10.1.2.3/api") {
        Ok(u) => p.should_bypass(&u),
        Err(e) => return err_http(HttpError::InvalidUri(e)),
    };
    let u_bypass_sub = match Uri::parse("http://api.corp.local:8080/v1") {
        Ok(u) => p.should_bypass(&u),
        Err(e) => return err_http(HttpError::InvalidUri(e)),
    };
    let u_direct = match Uri::parse("http://public.example/v1") {
        Ok(u) => p.should_bypass(&u),
        Err(e) => return err_http(HttpError::InvalidUri(e)),
    };

    let target_https = match Uri::parse("https://service.example/data") {
        Ok(u) => u,
        Err(e) => return err_http(HttpError::InvalidUri(e)),
    };
    let env_proxy = match HttpProxy::resolve_from_env_with(&target_https, |k| match k {
        "HTTPS_PROXY" => Some(String::from("http://127.0.0.1:9000")),
        "NO_PROXY" => Some(String::from("internal.local")),
        _ => None,
    }) {
        Ok(v) => v,
        Err(e) => return err_http(e),
    };
    let env_port = env_proxy
        .as_ref()
        .and_then(|px| px.uri().port())
        .unwrap_or(0);

    let proxy_srv = match LoopbackMockServer::start(|req, _| {
        let pa = req.head.headers.get("Proxy-Authorization").unwrap_or("");
        MockResponse::ok_text(&format!("pa={pa}"))
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let auth_proxy = match HttpProxy::parse(&format!("http://127.0.0.1:{}", proxy_srv.port()))
        .and_then(|px| px.with_basic_auth("alice", "pw"))
    {
        Ok(v) => v,
        Err(e) => return err_http(e),
    };
    let client = HttpClient::builder()
        .timeout(Duration::from_secs(5))
        .proxy(auth_proxy)
        .build();
    let pa_res = match client.get_string("http://remote.example/hello") {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(https_err);
        w.write_bool(redacted);
        w.write_bool(u_bypass_cidr);
        w.write_bool(u_bypass_sub);
        w.write_bool(!u_direct);
        w.write_u16(env_port);
        w.write_str(&pa_res);
    })
}

fn run_retry_policy() -> RpcOutcome {
    let counter = Arc::new(AtomicU32::new(0));
    let cnt_c = Arc::clone(&counter);
    let server = match LoopbackMockServer::start(move |req, _| {
        let n = cnt_c.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if req.head.raw_target == "/flaky" && n < 3 {
            return MockResponse {
                status: HttpStatusCode::SERVICE_UNAVAILABLE,
                headers: alloc::vec![(String::from("Retry-After"), String::from("0"))],
                body: b"busy".to_vec(),
                chunked: false,
                chunk_split: 0,
                close: false,
                delay_ms: 0,
            };
        }
        if req.head.raw_target == "/always503" {
            return MockResponse {
                status: HttpStatusCode::SERVICE_UNAVAILABLE,
                headers: alloc::vec![(String::from("Retry-After"), String::from("0"))],
                body: b"still-busy".to_vec(),
                chunked: false,
                chunk_split: 0,
                close: false,
                delay_ms: 0,
            };
        }
        let body_str = core::str::from_utf8(&req.body).unwrap_or("");
        MockResponse::ok_text(&format!("ok-attempt={n}:{body_str}"))
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let base = format!("http://127.0.0.1:{}", server.port());
    let policy = HttpRetryPolicy::standard()
        .with_max_retries(3)
        .with_initial_backoff(Duration::from_millis(5))
        .with_max_backoff(Duration::from_millis(20))
        .with_respect_retry_after(true);

    let client_idem = match HttpClient::builder().base_address(&base) {
        Ok(b) => b
            .timeout(Duration::from_secs(5))
            .retry_policy(policy)
            .build(),
        Err(e) => return err_http(e),
    };

    let get_res = match client_idem.get_string("/flaky") {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };

    counter.store(0, Ordering::Release);
    let post_no_retry = match client_idem.post("/always503", HttpContent::text("p")) {
        Ok(r) => r.status_code().as_u16(),
        Err(e) => return err_http(e),
    };
    let post_no_retry_attempts = counter.load(Ordering::Acquire);

    counter.store(0, Ordering::Release);
    let client_non_idem = match HttpClient::builder().base_address(&base) {
        Ok(b) => b
            .timeout(Duration::from_secs(5))
            .retry_policy(policy.with_max_retries(2).with_retry_non_idempotent(true))
            .build(),
        Err(e) => return err_http(e),
    };
    let post_retry_status = match client_non_idem.post("/always503", HttpContent::text("p")) {
        Ok(r) => r.status_code().as_u16(),
        Err(e) => return err_http(e),
    };
    let post_retry_attempts = counter.load(Ordering::Acquire);

    counter.store(0, Ordering::Release);
    let replay_req = match client_idem.new_request(HttpMethod::Put, "/flaky") {
        Ok(r) => r.with_stream_content(StreamContent::from_factory(
            || Ok(Box::new(Cursor::new(b"replay".to_vec()))),
            Some(6),
        )),
        Err(e) => return err_http(e),
    };
    let replay_res = match client_idem
        .send(replay_req)
        .and_then(|r| Ok(r.text()?.to_string()))
    {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };

    RpcOutcome::ok_with(|w| {
        w.write_str(&get_res);
        w.write_u16(post_no_retry);
        w.write_u32(post_no_retry_attempts);
        w.write_u16(post_retry_status);
        w.write_u32(post_retry_attempts);
        w.write_str(&replay_res);
    })
}

fn run_content_decoder_ok() -> RpcOutcome {
    let server = match LoopbackMockServer::start(|req, _| {
        let ae = req
            .head
            .headers
            .get("Accept-Encoding")
            .unwrap_or("")
            .to_string();
        if req.head.raw_target == "/unknown" {
            return MockResponse {
                status: HttpStatusCode::OK,
                headers: alloc::vec![(String::from("Content-Encoding"), String::from("x-unknown"))],
                body: b"raw-pass".to_vec(),
                chunked: false,
                chunk_split: 0,
                close: false,
                delay_ms: 0,
            };
        }
        let encoded = [3u8, b'A', 2u8, b'B', 4u8, b'C'];
        MockResponse {
            status: HttpStatusCode::OK,
            headers: alloc::vec![
                (String::from("Content-Encoding"), String::from("x-rle")),
                (String::from("X-Saw-AE"), ae),
            ],
            body: encoded.to_vec(),
            chunked: true,
            chunk_split: 3,
            close: false,
            delay_ms: 0,
        }
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let base = format!("http://127.0.0.1:{}", server.port());
    let client = match HttpClient::builder()
        .base_address(&base)
        .and_then(|b| b.register_content_decoder("X-RLE", || Ok(Box::new(RlePairDecoder))))
    {
        Ok(b) => b
            .auto_decompress(true)
            .timeout(Duration::from_secs(5))
            .build(),
        Err(e) => return err_http(e),
    };

    let res = match client.get("/rle") {
        Ok(r) => r,
        Err(e) => return err_http(e),
    };
    let decoded_str = match res.text() {
        Ok(s) => s.to_string(),
        Err(e) => return err_http(e),
    };
    let ce_stripped = !res.headers().contains("Content-Encoding");
    let cl_stripped = !res.headers().contains("Content-Length");
    let saw_ae = res.headers().get("X-Saw-AE").unwrap_or("").to_string();

    let mut stream = match client.get_stream("/rle") {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };
    let mut stream_out = String::new();
    if let Err(e) = stream.read_to_string(&mut stream_out) {
        return err_http(HttpError::Io(e));
    }

    let unk = match client.get("/unknown") {
        Ok(r) => r,
        Err(e) => return err_http(e),
    };
    let unk_ce = unk
        .headers()
        .get("Content-Encoding")
        .unwrap_or("")
        .to_string();
    let unk_body = unk.bytes().to_vec();

    RpcOutcome::ok_with(|w| {
        w.write_str(&decoded_str);
        w.write_bool(ce_stripped);
        w.write_bool(cl_stripped);
        w.write_str(&saw_ae);
        w.write_str(&stream_out);
        w.write_str(&unk_ce);
        w.write_bytes(&unk_body);
    })
}

fn run_content_decoder_bomb_buffered() -> RpcOutcome {
    let server = match LoopbackMockServer::start(|_, _| MockResponse {
        status: HttpStatusCode::OK,
        headers: alloc::vec![(String::from("Content-Encoding"), String::from("x-rle"))],
        body: alloc::vec![200u8, b'Z'],
        chunked: false,
        chunk_split: 0,
        close: false,
        delay_ms: 0,
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let base = format!("http://127.0.0.1:{}", server.port());
    let client = match HttpClient::builder()
        .base_address(&base)
        .and_then(|b| b.register_content_decoder("x-rle", || Ok(Box::new(RlePairDecoder))))
    {
        Ok(b) => b
            .http1_options(Http1Options::new().with_max_body_bytes(32))
            .timeout(Duration::from_secs(5))
            .build(),
        Err(e) => return err_http(e),
    };

    match client.get("/bomb") {
        Ok(_) => RpcOutcome::fatal("展開爆弾上限超過が許容されました"),
        Err(e) => err_http(e),
    }
}

fn run_content_decoder_bomb_stream() -> RpcOutcome {
    let server = match LoopbackMockServer::start(|_, _| MockResponse {
        status: HttpStatusCode::OK,
        headers: alloc::vec![(String::from("Content-Encoding"), String::from("x-rle"))],
        body: alloc::vec![200u8, b'Z'],
        chunked: false,
        chunk_split: 0,
        close: false,
        delay_ms: 0,
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let base = format!("http://127.0.0.1:{}", server.port());
    let client = match HttpClient::builder()
        .base_address(&base)
        .and_then(|b| b.register_content_decoder("x-rle", || Ok(Box::new(RlePairDecoder))))
    {
        Ok(b) => b
            .http1_options(Http1Options::new().with_max_body_bytes(32))
            .timeout(Duration::from_secs(5))
            .build(),
        Err(e) => return err_http(e),
    };

    let mut stream = match client.get_stream("/bomb-stream") {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(_) => RpcOutcome::fatal("ストリーミング展開爆弾が許容されました"),
        Err(e) => err_http(HttpError::Io(e)),
    }
}

fn run_stream_read_canceled() -> RpcOutcome {
    let server = match LoopbackMockServer::start(|_, _| MockResponse::ok_text("stream-data")) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let base = format!("http://127.0.0.1:{}", server.port());
    let client = match HttpClient::builder().base_address(&base) {
        Ok(b) => b.timeout(Duration::from_secs(5)).build(),
        Err(e) => return err_http(e),
    };
    let cts = CancellationTokenSource::new();
    let tok = cts.token();

    let res: HttpResult<usize> = block_on(async {
        let mut stream = client.get_stream_with_token_async("/s", &tok).await?;
        let _ = stream.framing() == BodyFraming::ContentLength(11);
        let _ = stream.content_length()?;
        cts.cancel();
        let mut buf = [0u8; 8];
        stream
            .read_with_token_async(&mut buf, &tok)
            .await
            .map_err(HttpError::Io)
    });

    match res {
        Ok(_) => RpcOutcome::fatal("キャンセル済みストリーム読み取りが成功しました"),
        Err(e) => err_http(e),
    }
}

fn run_non_replayable_stream_307() -> RpcOutcome {
    let server = match LoopbackMockServer::start(|_, _| MockResponse {
        status: HttpStatusCode::TEMPORARY_REDIRECT,
        headers: alloc::vec![(String::from("Location"), String::from("/dest"))],
        body: Vec::new(),
        chunked: false,
        chunk_split: 0,
        close: false,
        delay_ms: 0,
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let base = format!("http://127.0.0.1:{}", server.port());
    let client = match HttpClient::builder().base_address(&base) {
        Ok(b) => b.timeout(Duration::from_secs(5)).build(),
        Err(e) => return err_http(e),
    };
    let req = match client.new_request(HttpMethod::Post, "/start") {
        Ok(r) => r.with_stream_content(StreamContent::from_reader(Cursor::new(b"once".to_vec()))),
        Err(e) => return err_http(e),
    };
    match client.send(req) {
        Ok(_) => RpcOutcome::fatal("再送不可ストリームの 307 リダイレクトが成功しました"),
        Err(e) => err_http(e),
    }
}

fn run_json_helpers() -> RpcOutcome {
    let server = match LoopbackMockServer::start(|req, _| {
        let text = core::str::from_utf8(&req.body).unwrap_or("{}");
        let parsed_name = dotrs::System::Text::Json::JsonValue::parse(text)
            .ok()
            .and_then(|v| {
                v.get("name")
                    .and_then(|n| n.as_str())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| String::from("none"));
        let dto = ItemRes {
            echoed: format!("{}:{}", req.head.method.as_str(), parsed_name),
            ok: true,
        };
        let content = match HttpContent::from_json(&dto) {
            Ok(c) => c,
            Err(_) => HttpContent::json(r#"{"echoed":"err","ok":false}"#),
        };
        MockResponse {
            status: HttpStatusCode::OK,
            headers: alloc::vec![(
                String::from("Content-Type"),
                String::from("application/json; charset=utf-8")
            )],
            body: content.into_bytes(),
            chunked: false,
            chunk_split: 0,
            close: false,
            delay_ms: 0,
        }
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let base = format!("http://127.0.0.1:{}", server.port());
    let client = match HttpClient::builder().base_address(&base) {
        Ok(b) => b.timeout(Duration::from_secs(5)).build(),
        Err(e) => return err_http(e),
    };

    let r1: ItemRes = match client.post_json(
        "/j",
        &ItemReq {
            name: String::from("a"),
        },
    ) {
        Ok(v) => v,
        Err(e) => return err_http(e),
    };
    let r2: ItemRes = match client.put_json(
        "/j",
        &ItemReq {
            name: String::from("b"),
        },
    ) {
        Ok(v) => v,
        Err(e) => return err_http(e),
    };
    let r3: ItemRes = match client.patch_json(
        "/j",
        &ItemReq {
            name: String::from("c"),
        },
    ) {
        Ok(v) => v,
        Err(e) => return err_http(e),
    };
    let r4: ItemRes = match client.get_json("/j") {
        Ok(v) => v,
        Err(e) => return err_http(e),
    };

    RpcOutcome::ok_with(|w| {
        w.write_str(&r1.echoed);
        w.write_str(&r2.echoed);
        w.write_str(&r3.echoed);
        w.write_str(&r4.echoed);
        w.write_bool(r1.ok && r2.ok && r3.ok && r4.ok);
    })
}
