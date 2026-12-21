use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::time::Duration;
use dotrs::System::IO::{AsyncRead, Read};
use dotrs::System::Net::Http::{
    HttpClient, HttpContent, HttpError, HttpMethod, HttpProxy, HttpRequestMessage, HttpStatusCode,
};
use dotrs::System::Threading::{CancellationTokenSource, block_on};

use super::part3::{LoopbackMockServer, MockResponse, err_http};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `conf-10` 後半2b（リダイレクト・タイムアウト・非同期キャンセル・プロキシ・ストリーミング）を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.Http.HttpClient.Redirects",
        handle_client_redirects,
    );
    reg.register(
        "System.Net.Http.HttpClient.RedirectLimit",
        handle_client_redirect_limit,
    );
    reg.register("System.Net.Http.HttpClient.Timeout", handle_client_timeout);
    reg.register(
        "System.Net.Http.HttpClient.AsyncAndCancel",
        handle_client_async_and_cancel,
    );
    reg.register(
        "System.Net.Http.HttpClient.PlainHttpProxy",
        handle_client_plain_http_proxy,
    );
    reg.register(
        "System.Net.Http.HttpClient.Streaming",
        handle_client_streaming,
    );
}

fn handle_client_redirects(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if mode == 3 {
        let target_server = match LoopbackMockServer::start(|req, _| {
            let has_auth = req.head.headers.contains("Authorization");
            let text = format!(
                "target:{}:{}:auth={}",
                req.head.method.as_str(),
                req.head.raw_target,
                if has_auth { "True" } else { "False" }
            );
            MockResponse::ok_text(&text)
        }) {
            Ok(s) => s,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let target_url = format!("http://127.0.0.1:{}/final", target_server.port());
        let origin_server = match LoopbackMockServer::start(move |_, _| MockResponse {
            status: HttpStatusCode::FOUND,
            headers: alloc::vec![(String::from("Location"), target_url.clone())],
            body: Vec::new(),
            chunked: false,
            chunk_split: 0,
            close: false,
            delay_ms: 0,
        }) {
            Ok(s) => s,
            Err(e) => return RpcOutcome::fatal(&e),
        };

        let client = HttpClient::builder()
            .timeout(Duration::from_secs(5))
            .build();
        let req = match HttpRequestMessage::get(&format!(
            "http://127.0.0.1:{}/start",
            origin_server.port()
        ))
        .and_then(|r| r.with_bearer_auth("secret-123"))
        {
            Ok(r) => r,
            Err(e) => return err_http(e),
        };
        let res = match client.send(req) {
            Ok(r) => r,
            Err(e) => return err_http(e),
        };
        let body = match res.text() {
            Ok(t) => t.to_string(),
            Err(e) => return err_http(e),
        };
        return RpcOutcome::ok_with(|w| {
            w.write_u16(res.status_code().as_u16());
            w.write_str(&body);
        });
    }

    let redirect_status = match mode {
        0 => HttpStatusCode::FOUND,
        1 => HttpStatusCode::TEMPORARY_REDIRECT,
        2 => HttpStatusCode::PERMANENT_REDIRECT,
        _ => return RpcOutcome::expected_error("未知のリダイレクトモードです"),
    };

    let server = match LoopbackMockServer::start(move |req, _| {
        if req.head.raw_target == "/start" {
            return MockResponse {
                status: redirect_status,
                headers: alloc::vec![(String::from("Location"), String::from("/dest"))],
                body: Vec::new(),
                chunked: false,
                chunk_split: 0,
                close: false,
                delay_ms: 0,
            };
        }
        let b = core::str::from_utf8(&req.body).unwrap_or("");
        MockResponse::ok_text(&format!(
            "{}:{}:{}",
            req.head.method.as_str(),
            req.head.raw_target,
            b
        ))
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let base = format!("http://127.0.0.1:{}", server.port());
    let client = match HttpClient::builder().base_address(&base) {
        Ok(b) => b.timeout(Duration::from_secs(5)).build(),
        Err(e) => return err_http(e),
    };
    let res = match client.post("/start", HttpContent::text("payload-data")) {
        Ok(r) => r,
        Err(e) => return err_http(e),
    };
    let out_body = match res.text() {
        Ok(t) => t.to_string(),
        Err(e) => return err_http(e),
    };
    RpcOutcome::ok_with(|w| {
        w.write_u16(res.status_code().as_u16());
        w.write_str(&out_body);
    })
}

fn handle_client_redirect_limit(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let server = match LoopbackMockServer::start(|_, idx| MockResponse {
        status: HttpStatusCode::FOUND,
        headers: alloc::vec![(String::from("Location"), format!("/hop/{idx}"))],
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
        Ok(b) => b
            .timeout(Duration::from_secs(5))
            .allow_auto_redirect(true)
            .max_automatic_redirections(2)
            .build(),
        Err(e) => return err_http(e),
    };

    match client.get("/hop/0") {
        Ok(_) => RpcOutcome::fatal("リダイレクト上限超過が許容されました"),
        Err(e) => err_http(e),
    }
}

fn handle_client_timeout(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let server = match LoopbackMockServer::start(|_, _| MockResponse {
        status: HttpStatusCode::OK,
        headers: Vec::new(),
        body: b"too-late".to_vec(),
        chunked: false,
        chunk_split: 0,
        close: true,
        delay_ms: 800,
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let base = format!("http://127.0.0.1:{}", server.port());
    let client = match HttpClient::builder().base_address(&base) {
        Ok(b) => b.timeout(Duration::from_millis(120)).build(),
        Err(e) => return err_http(e),
    };

    match client.get_string("/slow") {
        Ok(_) => RpcOutcome::fatal("タイムアウトしませんでした"),
        Err(e) => err_http(e),
    }
}

fn handle_client_async_and_cancel(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match mode {
        0 => {
            let server = match LoopbackMockServer::start(|req, _| {
                let b = core::str::from_utf8(&req.body).unwrap_or("");
                MockResponse::ok_text(&format!(
                    "async:{}:{}:{}",
                    req.head.method.as_str(),
                    req.head.raw_target,
                    b
                ))
            }) {
                Ok(s) => s,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let base = format!("http://127.0.0.1:{}", server.port());
            let client = match HttpClient::builder().base_address(&base) {
                Ok(b) => b.timeout(Duration::from_secs(5)).build(),
                Err(e) => return err_http(e),
            };

            let res: Result<(String, String, Vec<u8>, String), HttpError> = block_on(async {
                let r1 = client.get_async("/a1").await?;
                let s1 = r1.text()?.to_string();
                let r2 = client.post_async("/a2", HttpContent::text("body2")).await?;
                let s2 = r2.text()?.to_string();
                let b3 = client.get_bytes_async("/a3").await?;
                let s4 = client.get_string_async("/a4").await?;
                Ok((s1, s2, b3, s4))
            });
            match res {
                Ok((s1, s2, b3, s4)) => RpcOutcome::ok_with(|w| {
                    w.write_str(&s1);
                    w.write_str(&s2);
                    w.write_bytes(&b3);
                    w.write_str(&s4);
                }),
                Err(e) => err_http(e),
            }
        }
        1 => {
            let server = match LoopbackMockServer::start(|_, _| MockResponse::ok_text("ok")) {
                Ok(s) => s,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let base = format!("http://127.0.0.1:{}", server.port());
            let client = match HttpClient::builder().base_address(&base) {
                Ok(b) => b.timeout(Duration::from_secs(5)).build(),
                Err(e) => return err_http(e),
            };
            let cts = CancellationTokenSource::new();
            cts.cancel();
            let tok = cts.token();
            let req = match client.new_request(HttpMethod::Get, "/cancel-pre") {
                Ok(r) => r,
                Err(e) => return err_http(e),
            };
            match block_on(client.send_with_token_async(req, &tok)) {
                Ok(_) => RpcOutcome::fatal("事前キャンセルが効きませんでした"),
                Err(e) => err_http(e),
            }
        }
        2 => {
            let server = match LoopbackMockServer::start(|_, _| MockResponse {
                status: HttpStatusCode::OK,
                headers: Vec::new(),
                body: b"late".to_vec(),
                chunked: false,
                chunk_split: 0,
                close: true,
                delay_ms: 800,
            }) {
                Ok(s) => s,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let base = format!("http://127.0.0.1:{}", server.port());
            let client = match HttpClient::builder().base_address(&base) {
                Ok(b) => b.timeout(Duration::from_secs(5)).build(),
                Err(e) => return err_http(e),
            };
            let cts = CancellationTokenSource::new();
            cts.cancel_after_ms(50);
            let tok = cts.token();
            let req = match client.new_request(HttpMethod::Get, "/cancel-mid") {
                Ok(r) => r,
                Err(e) => return err_http(e),
            };
            match block_on(client.send_with_token_async(req, &tok)) {
                Ok(_) => RpcOutcome::fatal("途中キャンセルが効きませんでした"),
                Err(e) => err_http(e),
            }
        }
        _ => RpcOutcome::expected_error("未知の非同期モードです"),
    }
}

fn handle_client_plain_http_proxy(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let proxy_server = match LoopbackMockServer::start(|req, _| {
        let host = req.head.headers.get("Host").unwrap_or("");
        MockResponse::ok_text(&format!(
            "proxied|{}|{}|{}",
            req.head.method.as_str(),
            req.head.raw_target,
            host
        ))
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let proxy = match HttpProxy::parse(&format!("http://127.0.0.1:{}", proxy_server.port())) {
        Ok(p) => p,
        Err(e) => return err_http(e),
    };
    let client = HttpClient::builder()
        .timeout(Duration::from_secs(5))
        .proxy(proxy)
        .build();
    match client.get_string("http://target.example:8080/proxied?a=1") {
        Ok(s) => RpcOutcome::ok_with(|w| w.write_str(&s)),
        Err(e) => err_http(e),
    }
}

fn handle_client_streaming(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let expected_body = "streaming-chunked-payload-0123456789-日本語"
        .as_bytes()
        .to_vec();
    let server = match LoopbackMockServer::start(move |_, _| MockResponse {
        status: HttpStatusCode::OK,
        headers: alloc::vec![(String::from("X-Stream"), String::from("yes"))],
        body: expected_body.clone(),
        chunked: true,
        chunk_split: 7,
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

    if mode == 0 {
        let mut stream = match client.get_stream("/stream") {
            Ok(s) => s,
            Err(e) => return err_http(e),
        };
        let status = stream.status_code().as_u16();
        let x_stream = stream.headers().get("X-Stream").map(ToString::to_string);
        let mut out = Vec::new();
        let mut buf = [0u8; 5];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(chunk) = buf.get(..n) {
                        out.extend_from_slice(chunk);
                    }
                }
                Err(e) => return err_http(HttpError::Io(e)),
            }
        }
        RpcOutcome::ok_with(|w| {
            w.write_u16(status);
            w.write_option(x_stream.as_ref(), |pw, v| pw.write_str(v));
            w.write_bytes(&out);
        })
    } else if mode == 1 {
        let res: Result<(u16, Option<String>, Vec<u8>), HttpError> = block_on(async {
            let mut stream = client.get_stream_async("/stream").await?;
            let status = stream.status_code().as_u16();
            let x_stream = stream.headers().get("X-Stream").map(ToString::to_string);
            let mut out = Vec::new();
            let mut buf = [0u8; 7];
            loop {
                let n = stream.read_async(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if let Some(chunk) = buf.get(..n) {
                    out.extend_from_slice(chunk);
                }
            }
            Ok((status, x_stream, out))
        });
        match res {
            Ok((status, x_stream, out)) => RpcOutcome::ok_with(|w| {
                w.write_u16(status);
                w.write_option(x_stream.as_ref(), |pw, v| pw.write_str(v));
                w.write_bytes(&out);
            }),
            Err(e) => err_http(e),
        }
    } else {
        RpcOutcome::expected_error("未知のストリーミングモードです")
    }
}
