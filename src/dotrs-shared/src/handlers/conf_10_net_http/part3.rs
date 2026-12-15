use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::time::Duration;
use dotrs::System::IO::{AsyncRead, Read, Write};
use dotrs::System::Net::Http::{
    BodyFraming, Http1Options, HttpClient, HttpContent, HttpError, HttpMethod, HttpProxy,
    HttpRequestHead, HttpRequestMessage, HttpResponseHead, HttpStatusCode, read_request_head,
    write_response_head,
};
use dotrs::System::Net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use dotrs::System::Net::Sockets::{TcpListener, TcpStream};
use dotrs::System::Threading::{
    CancellationTokenSource, Condvar, Mutex, ThreadHandle, block_on, spawn_thread,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `conf-10` 後半2（HttpClient 4環境共通ハンドラ）を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Net.Http.HttpClient.BasicMethods", handle_client_basic_methods);
    reg.register("System.Net.Http.HttpClient.StatusAndErrors", handle_client_status_and_errors);
    reg.register("System.Net.Http.HttpClient.ChunkedAndKeepAlive", handle_client_chunked_and_keep_alive);
    reg.register("System.Net.Http.HttpClient.Redirects", handle_client_redirects);
    reg.register("System.Net.Http.HttpClient.RedirectLimit", handle_client_redirect_limit);
    reg.register("System.Net.Http.HttpClient.Timeout", handle_client_timeout);
    reg.register("System.Net.Http.HttpClient.AsyncAndCancel", handle_client_async_and_cancel);
    reg.register("System.Net.Http.HttpClient.PlainHttpProxy", handle_client_plain_http_proxy);
    reg.register("System.Net.Http.HttpClient.Streaming", handle_client_streaming);
}

pub(crate) fn err_http(e: HttpError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{e}"))
}

pub(crate) struct MockRequest {
    pub head: HttpRequestHead,
    pub body: Vec<u8>,
}

pub(crate) struct MockResponse {
    pub status: HttpStatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub chunked: bool,
    pub chunk_split: usize,
    pub close: bool,
    pub delay_ms: u32,
}

impl MockResponse {
    pub fn ok_text(text: &str) -> Self {
        Self {
            status: HttpStatusCode::OK,
            headers: alloc::vec![(
                String::from("Content-Type"),
                String::from("text/plain; charset=utf-8")
            )],
            body: text.as_bytes().to_vec(),
            chunked: false,
            chunk_split: 0,
            close: false,
            delay_ms: 0,
        }
    }
}

pub(crate) struct LoopbackMockServer {
    port: u16,
    stop: Arc<(Mutex<bool>, Condvar)>,
    stopped_flag: Arc<AtomicBool>,
    accept_count: Arc<AtomicU32>,
    request_count: Arc<AtomicU32>,
    handle: Option<ThreadHandle>,
}

impl LoopbackMockServer {
    pub fn start<F>(handler: F) -> Result<Self, String>
    where
        F: Fn(&MockRequest, u32) -> MockResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("ローカル待受ソケットのバインドに失敗しました: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("ローカルアドレス取得に失敗しました: {e}"))?
            .port();

        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stopped_flag = Arc::new(AtomicBool::new(false));
        let accept_count = Arc::new(AtomicU32::new(0));
        let request_count = Arc::new(AtomicU32::new(0));
        let handler_arc = Arc::new(handler);

        let stop_c = Arc::clone(&stop);
        let flag_c = Arc::clone(&stopped_flag);
        let acc_c = Arc::clone(&accept_count);
        let req_c = Arc::clone(&request_count);

        let handle = spawn_thread(move || {
            for _ in 0..32 {
                if flag_c.load(Ordering::Acquire) {
                    break;
                }
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if flag_c.load(Ordering::Acquire) {
                    break;
                }
                acc_c.fetch_add(1, Ordering::Relaxed);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(4000)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(4000)));

                let mut rbuf = Vec::new();
                while !flag_c.load(Ordering::Acquire) {
                    let Some(req) = read_one_mock_request(&mut stream, &mut rbuf) else {
                        break;
                    };
                    let idx = req_c.fetch_add(1, Ordering::Relaxed).saturating_add(1);
                    let resp = handler_arc(&req, idx);

                    if resp.delay_ms > 0 {
                        let (lock, cvar) = &*stop_c;
                        let mut guard = lock.lock();
                        if !*guard {
                            let (g2, _) =
                                cvar.wait_timeout(guard, Duration::from_millis(u64::from(resp.delay_ms)));
                            guard = g2;
                        }
                        if *guard {
                            break;
                        }
                    }

                    if flag_c.load(Ordering::Acquire) {
                        break;
                    }

                    if !write_one_mock_response(&mut stream, &resp) {
                        break;
                    }

                    let req_wants_close = !req.head.keep_alive;
                    if resp.close || req_wants_close {
                        break;
                    }
                }
            }
        })
        .ok_or_else(|| String::from("モックサーバースレッドの起動に失敗しました"))?;

        Ok(Self {
            port,
            stop,
            stopped_flag,
            accept_count,
            request_count,
            handle: Some(handle),
        })
    }

    pub const fn port(&self) -> u16 {
        self.port
    }

    pub fn accept_count(&self) -> u32 {
        self.accept_count.load(Ordering::Acquire)
    }

    pub fn request_count(&self) -> u32 {
        self.request_count.load(Ordering::Acquire)
    }
}

impl Drop for LoopbackMockServer {
    fn drop(&mut self) {
        self.stopped_flag.store(true, Ordering::Release);
        {
            let (lock, cvar) = &*self.stop;
            let mut g = lock.lock();
            *g = true;
            drop(g);
            cvar.notify_all();
        }
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.port));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_one_mock_request(stream: &mut TcpStream, rbuf: &mut Vec<u8>) -> Option<MockRequest> {
    let opts = Http1Options::new();
    let head = read_request_head(stream, rbuf, &opts).ok()?;
    let body = match head.framing {
        BodyFraming::Empty => Vec::new(),
        BodyFraming::ContentLength(n) => {
            let need = usize::try_from(n).ok()?;
            let mut tmp = [0u8; 2048];
            while rbuf.len() < need {
                let got = stream.read(&mut tmp).ok()?;
                if got == 0 {
                    return None;
                }
                if let Some(slice) = tmp.get(..got) {
                    rbuf.extend_from_slice(slice);
                }
            }
            let out: Vec<u8> = rbuf.iter().take(need).copied().collect();
            let rest: Vec<u8> = rbuf.iter().skip(need).copied().collect();
            *rbuf = rest;
            out
        }
        BodyFraming::Chunked => read_chunked_body_from_buf(stream, rbuf)?,
        BodyFraming::UntilEof => Vec::new(),
    };
    Some(MockRequest { head, body })
}

fn read_chunked_body_from_buf(stream: &mut TcpStream, rbuf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let line = loop {
            if let Some(pos) = find_crlf(rbuf) {
                let line_bytes: Vec<u8> = rbuf.iter().take(pos).copied().collect();
                let rest: Vec<u8> = rbuf.iter().skip(pos.saturating_add(2)).copied().collect();
                *rbuf = rest;
                break line_bytes;
            }
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                return None;
            }
            if let Some(slice) = tmp.get(..n) {
                rbuf.extend_from_slice(slice);
            }
        };
        let line_str = core::str::from_utf8(&line).ok()?;
        let size_hex = line_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        if chunk_len == 0 {
            let need = 2usize;
            while rbuf.len() < need {
                let n = stream.read(&mut tmp).ok()?;
                if n == 0 {
                    break;
                }
                if let Some(slice) = tmp.get(..n) {
                    rbuf.extend_from_slice(slice);
                }
            }
            if rbuf.len() >= 2 {
                let rest: Vec<u8> = rbuf.iter().skip(2).copied().collect();
                *rbuf = rest;
            }
            break;
        }
        let need_with_crlf = chunk_len.saturating_add(2);
        while rbuf.len() < need_with_crlf {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                return None;
            }
            if let Some(slice) = tmp.get(..n) {
                rbuf.extend_from_slice(slice);
            }
        }
        out.extend(rbuf.iter().take(chunk_len).copied());
        let rest: Vec<u8> = rbuf.iter().skip(need_with_crlf).copied().collect();
        *rbuf = rest;
    }
    Some(out)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i.saturating_add(1) < buf.len() {
        if buf.get(i) == Some(&b'\r') && buf.get(i.saturating_add(1)) == Some(&b'\n') {
            return Some(i);
        }
        i = i.saturating_add(1);
    }
    None
}

fn write_one_mock_response(stream: &mut TcpStream, resp: &MockResponse) -> bool {
    let mut head = HttpResponseHead::new(resp.status);
    head.keep_alive = !resp.close;
    for (k, v) in &resp.headers {
        let _ = head.headers.try_add(k, v);
    }
    head.framing = if resp.chunked {
        BodyFraming::Chunked
    } else if head.headers.content_length().ok().flatten().is_some() && resp.body.is_empty() {
        BodyFraming::Empty
    } else {
        BodyFraming::ContentLength(u64::try_from(resp.body.len()).unwrap_or(0))
    };

    if write_response_head(stream, &head).is_err() {
        return false;
    }

    if !resp.chunked {
        if !resp.body.is_empty() && stream.write_all(&resp.body).is_err() {
            return false;
        }
        return stream.flush().is_ok();
    }

    let split = if resp.chunk_split > 0 {
        resp.chunk_split
    } else {
        resp.body.len().max(1)
    };
    let mut offset = 0usize;
    while offset < resp.body.len() {
        let end = offset.saturating_add(split).min(resp.body.len());
        let Some(chunk) = resp.body.get(offset..end) else {
            return false;
        };
        let header_line = format!("{:X}\r\n", chunk.len());
        if stream.write_all(header_line.as_bytes()).is_err() {
            return false;
        }
        if stream.write_all(chunk).is_err() {
            return false;
        }
        if stream.write_all(b"\r\n").is_err() {
            return false;
        }
        offset = end;
    }
    if stream.write_all(b"0\r\n\r\n").is_err() {
        return false;
    }
    stream.flush().is_ok()
}

fn handle_client_basic_methods(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let server = match LoopbackMockServer::start(|req, _| {
        if req.head.method == HttpMethod::Head {
            let mut r = MockResponse::ok_text("");
            r.headers = alloc::vec![
                (String::from("Content-Length"), String::from("42")),
                (String::from("X-Head"), String::from("yes")),
            ];
            return r;
        }
        let x_def = req.head.headers.get("X-Default").unwrap_or("");
        let ua = req.head.headers.get("User-Agent").unwrap_or("");
        let x_over = req.head.headers.get("X-Over").unwrap_or("");
        let body_text = core::str::from_utf8(&req.body).unwrap_or("");
        let payload = format!(
            "{}|{}|{}|{}|{}|{}",
            req.head.method.as_str(),
            req.head.raw_target,
            x_def,
            ua,
            x_over,
            body_text
        );
        MockResponse::ok_text(&payload)
    }) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let base = format!("http://127.0.0.1:{}", server.port());
    let client = match HttpClient::builder()
        .base_address(&base)
        .and_then(|b| b.default_header("X-Default", "def-1"))
        .and_then(|b| b.default_header("X-Over", "from-client"))
        .and_then(|b| b.user_agent("dotrs-conf/1.0"))
    {
        Ok(b) => b.timeout(Duration::from_secs(5)).build(),
        Err(e) => return err_http(e),
    };

    let r_get = match client.get_string("/items?p=1") {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };
    let r_post_msg = match client.post("/items", HttpContent::text("post-日本語")) {
        Ok(r) => r,
        Err(e) => return err_http(e),
    };
    let r_post = match r_post_msg.text() {
        Ok(s) => s.to_string(),
        Err(e) => return err_http(e),
    };

    let put_req = match client
        .new_request(HttpMethod::Put, "/items/2")
        .and_then(|r| r.with_header("X-Over", "from-req"))
    {
        Ok(r) => r.with_content(HttpContent::bytes([0x41u8, 0x42, 0x43])),
        Err(e) => return err_http(e),
    };
    let r_put_msg = match client.send(put_req) {
        Ok(r) => r,
        Err(e) => return err_http(e),
    };
    let r_put = match r_put_msg.text() {
        Ok(s) => s.to_string(),
        Err(e) => return err_http(e),
    };

    let r_patch_msg = match client.patch("/items/2", HttpContent::json("{\"k\":1}")) {
        Ok(r) => r,
        Err(e) => return err_http(e),
    };
    let r_patch = match r_patch_msg.text() {
        Ok(s) => s.to_string(),
        Err(e) => return err_http(e),
    };

    let r_del_msg = match client.delete("/items/2") {
        Ok(r) => r,
        Err(e) => return err_http(e),
    };
    let r_del = match r_del_msg.text() {
        Ok(s) => s.to_string(),
        Err(e) => return err_http(e),
    };

    let r_head_msg = match client.head("/head") {
        Ok(r) => r,
        Err(e) => return err_http(e),
    };
    let head_status = r_head_msg.status_code().as_u16();
    let head_cl = r_head_msg
        .headers()
        .content_length()
        .ok()
        .flatten()
        .and_then(|v| i64::try_from(v).ok())
        .unwrap_or(-1);

    let raw_bytes = match client.get_bytes("/bin") {
        Ok(b) => b,
        Err(e) => return err_http(e),
    };

    RpcOutcome::ok_with(|w| {
        w.write_str(&r_get);
        w.write_str(&r_post);
        w.write_str(&r_put);
        w.write_str(&r_patch);
        w.write_str(&r_del);
        w.write_u16(head_status);
        w.write_i64(head_cl);
        w.write_bytes(&raw_bytes);
    })
}

fn handle_client_status_and_errors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if mode == 2 {
        let client = HttpClient::builder().timeout(Duration::from_secs(3)).build();
        return match client.get("ftp://127.0.0.1/file") {
            Ok(_) => RpcOutcome::fatal("ftp スキームが成功しました"),
            Err(e) => err_http(e),
        };
    }

    let server = match LoopbackMockServer::start(|_, _| MockResponse {
        status: HttpStatusCode::NOT_FOUND,
        headers: alloc::vec![(
            String::from("Content-Type"),
            String::from("text/plain; charset=utf-8")
        )],
        body: b"not found".to_vec(),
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

    match mode {
        0 => {
            let res = match client.get("/missing") {
                Ok(r) => r,
                Err(e) => return err_http(e),
            };
            let code = res.status_code().as_u16();
            let ok = res.is_success_status_code();
            let body = match res.text() {
                Ok(t) => t.to_string(),
                Err(e) => return err_http(e),
            };
            RpcOutcome::ok_with(|w| {
                w.write_u16(code);
                w.write_bool(ok);
                w.write_str(&body);
            })
        }
        1 => match client.get_string("/missing") {
            Ok(_) => RpcOutcome::fatal("404 でエラーになりませんでした"),
            Err(e) => err_http(e),
        },
        _ => RpcOutcome::expected_error("未知のモードです"),
    }
}

fn handle_client_chunked_and_keep_alive(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let server = match LoopbackMockServer::start(|req, req_idx| MockResponse {
        status: HttpStatusCode::OK,
        headers: Vec::new(),
        body: format!("chunked-{req_idx}:{}", req.head.raw_target).into_bytes(),
        chunked: true,
        chunk_split: 4,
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

    let r1 = match client.get_string("/first") {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };
    let r2 = match client.get_string("/second") {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };

    let acc = server.accept_count();
    let reqs = server.request_count();

    RpcOutcome::ok_with(|w| {
        w.write_str(&r1);
        w.write_str(&r2);
        w.write_u32(acc);
        w.write_u32(reqs);
    })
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

        let client = HttpClient::builder().timeout(Duration::from_secs(5)).build();
        let req = match HttpRequestMessage::get(&format!("http://127.0.0.1:{}/start", origin_server.port()))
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
        MockResponse::ok_text(&format!("{}:{}:{}", req.head.method.as_str(), req.head.raw_target, b))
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
                MockResponse::ok_text(&format!("async:{}:{}:{}", req.head.method.as_str(), req.head.raw_target, b))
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
        MockResponse::ok_text(&format!("proxied|{}|{}|{}", req.head.method.as_str(), req.head.raw_target, host))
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

    let expected_body = "streaming-chunked-payload-0123456789-日本語".as_bytes().to_vec();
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
