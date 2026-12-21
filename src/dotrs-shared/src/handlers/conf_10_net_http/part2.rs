use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::{AsyncWrite, Cursor, Write};
use dotrs::System::Net::Http::{
    BodyFraming, Http1Options, HttpContent, HttpError, HttpMethod, HttpRequestMessage,
    HttpResponseHead, HttpStatusCode, HttpVersion, StreamContent, read_request_head,
    read_request_head_async, read_response, read_response_async, read_response_head,
    read_response_head_async, write_request, write_request_async, write_response_head,
    write_response_head_async,
};
use dotrs::System::Threading::block_on;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `conf-10` 後半1（Http1WireIo と Http1Framing: DotrsOnly）を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.Http.Http1WireIo.RequestRoundTrip",
        handle_wire_request_round_trip,
    );
    reg.register(
        "System.Net.Http.Http1WireIo.ResponseAndFraming",
        handle_wire_response_and_framing,
    );
    reg.register("System.Net.Http.Http1WireIo.Errors", handle_wire_errors);
}

fn err_http(e: HttpError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{e}"))
}

fn framing_tag(f: BodyFraming) -> (u8, u64) {
    match f {
        BodyFraming::Empty => (0, 0),
        BodyFraming::ContentLength(n) => (1, n),
        BodyFraming::Chunked => (2, 0),
        BodyFraming::UntilEof => (3, 0),
    }
}

fn handle_wire_request_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let opts = Http1Options::new();

    match mode {
        0 => {
            let req = match HttpRequestMessage::get("http://example.com:8080/items?a=1")
                .and_then(|r| r.with_header("X-Trace", "t1"))
            {
                Ok(r) => r,
                Err(e) => return err_http(e),
            };
            let mut wire = Cursor::new(Vec::new());
            if let Err(e) = write_request(&mut wire, &req, true) {
                return err_http(e);
            }
            let raw = wire.into_inner();
            let mut in_cur = Cursor::new(raw);
            let mut rbuf = Vec::new();
            let head = match read_request_head(&mut in_cur, &mut rbuf, &opts) {
                Ok(h) => h,
                Err(e) => return err_http(e),
            };
            let (ftag, flen) = framing_tag(head.framing);
            let host = head.headers.get("Host").unwrap_or("").to_string();
            let trace = head.headers.get("X-Trace").unwrap_or("").to_string();
            RpcOutcome::ok_with(|w| {
                w.write_str(head.method.as_str());
                w.write_str(&head.raw_target);
                w.write_bool(head.version == HttpVersion::HTTP_11);
                w.write_u8(ftag);
                w.write_u64(flen);
                w.write_bool(head.keep_alive);
                w.write_str(&host);
                w.write_str(&trace);
            })
        }
        1 => {
            let req = match HttpRequestMessage::post(
                "http://example.com/submit",
                HttpContent::text("hello-post"),
            ) {
                Ok(r) => r,
                Err(e) => return err_http(e),
            };
            let mut wire = Cursor::new(Vec::new());
            if let Err(e) = write_request(&mut wire, &req, true) {
                return err_http(e);
            }
            let raw = wire.into_inner();
            let mut in_cur = Cursor::new(raw);
            let mut rbuf = Vec::new();
            let head = match read_request_head(&mut in_cur, &mut rbuf, &opts) {
                Ok(h) => h,
                Err(e) => return err_http(e),
            };
            let (ftag, flen) = framing_tag(head.framing);
            let mut rest = rbuf;
            let _ = dotrs::System::IO::Read::read_to_end(&mut in_cur, &mut rest);
            let ct = head.headers.content_type().unwrap_or("").to_string();
            RpcOutcome::ok_with(|w| {
                w.write_str(head.method.as_str());
                w.write_str(&head.raw_target);
                w.write_u8(ftag);
                w.write_u64(flen);
                w.write_str(&ct);
                w.write_bytes(&rest);
            })
        }
        2 => {
            let sc = StreamContent::from_reader(Cursor::new(b"chunked-stream".to_vec()));
            let req = match HttpRequestMessage::post("http://example.com/up", HttpContent::empty())
            {
                Ok(r) => r.with_stream_content(sc),
                Err(e) => return err_http(e),
            };
            let mut wire = Cursor::new(Vec::new());
            if let Err(e) = write_request(&mut wire, &req, false) {
                return err_http(e);
            }
            let raw = wire.into_inner();
            let mut in_cur = Cursor::new(raw.clone());
            let mut rbuf = Vec::new();
            let head = match read_request_head(&mut in_cur, &mut rbuf, &opts) {
                Ok(h) => h,
                Err(e) => return err_http(e),
            };
            let (ftag, flen) = framing_tag(head.framing);
            let raw_str = String::from_utf8_lossy(&raw).into_owned();
            let has_chunk_wire = raw_str.contains("e\r\nchunked-stream\r\n0\r\n\r\n")
                || raw_str.contains("E\r\nchunked-stream\r\n0\r\n\r\n");
            RpcOutcome::ok_with(|w| {
                w.write_u8(ftag);
                w.write_u64(flen);
                w.write_bool(head.keep_alive);
                w.write_bool(head.headers.is_chunked());
                w.write_bool(has_chunk_wire);
            })
        }
        3 => {
            let req = match HttpRequestMessage::get("http://example.com/v10") {
                Ok(r) => r.with_version(HttpVersion::HTTP_10),
                Err(e) => return err_http(e),
            };
            let mut wire = Cursor::new(Vec::new());
            if let Err(e) = write_request(&mut wire, &req, false) {
                return err_http(e);
            }
            let raw = wire.into_inner();
            let mut in_cur = Cursor::new(raw);
            let mut rbuf = Vec::new();
            let head = match read_request_head(&mut in_cur, &mut rbuf, &opts) {
                Ok(h) => h,
                Err(e) => return err_http(e),
            };
            RpcOutcome::ok_with(|w| {
                w.write_bool(head.version == HttpVersion::HTTP_10);
                w.write_bool(head.keep_alive);
            })
        }
        4 => {
            let res: Result<(String, String, u8, u64), HttpError> = block_on(async {
                let req = HttpRequestMessage::post(
                    "http://example.com/async-ep",
                    HttpContent::text("async-body"),
                )?;
                let mut wire = Cursor::new(Vec::new());
                write_request_async(&mut wire, &req, true).await?;
                let mut in_cur = Cursor::new(wire.into_inner());
                let mut rbuf = Vec::new();
                let head = read_request_head_async(&mut in_cur, &mut rbuf, &opts).await?;
                let (ftag, flen) = framing_tag(head.framing);
                Ok((
                    head.method.as_str().to_string(),
                    head.raw_target,
                    ftag,
                    flen,
                ))
            });
            match res {
                Ok((m, t, ftag, flen)) => RpcOutcome::ok_with(|w| {
                    w.write_str(&m);
                    w.write_str(&t);
                    w.write_u8(ftag);
                    w.write_u64(flen);
                }),
                Err(e) => err_http(e),
            }
        }
        _ => RpcOutcome::fatal("未知の Http1WireIo リクエストシナリオです"),
    }
}

fn handle_wire_response_and_framing(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let opts = Http1Options::new();

    match mode {
        0 => {
            let body = b"sync-wire-ok";
            let mut head = HttpResponseHead::new(HttpStatusCode::OK);
            head.framing = BodyFraming::ContentLength(body.len() as u64);
            if let Err(e) = head.headers.set("Content-Type", "text/plain") {
                return err_http(e);
            }
            let mut out = Cursor::new(Vec::new());
            if let Err(e) = write_response_head(&mut out, &head) {
                return err_http(e);
            }
            if let Err(e) = out.write_all(body) {
                return err_http(HttpError::Io(e));
            }
            let mut in_cur = Cursor::new(out.into_inner());
            let mut rbuf = Vec::new();
            let (msg, ka) = match read_response(&mut in_cur, &mut rbuf, HttpMethod::Get, &opts) {
                Ok(v) => v,
                Err(e) => return err_http(e),
            };
            RpcOutcome::ok_with(|w| {
                w.write_u16(msg.status_code().as_u16());
                w.write_bool(ka);
                w.write_bytes(msg.bytes());
            })
        }
        1 => {
            let res: Result<(u16, bool, Vec<u8>), HttpError> = block_on(async {
                let body = b"async-wire-ok";
                let mut head = HttpResponseHead::new(HttpStatusCode::CREATED);
                head.framing = BodyFraming::ContentLength(body.len() as u64);
                let mut out = Cursor::new(Vec::new());
                write_response_head_async(&mut out, &head).await?;
                out.write_all_async(body).await?;
                let mut in_cur = Cursor::new(out.into_inner());
                let mut rbuf = Vec::new();
                let mut head_cur = Cursor::new(in_cur.get_ref().clone());
                let mut hbuf = Vec::new();
                let parsed_head =
                    read_response_head_async(&mut head_cur, &mut hbuf, HttpMethod::Post, &opts)
                        .await?;
                let _ = parsed_head.status_code;
                let (msg, ka) =
                    read_response_async(&mut in_cur, &mut rbuf, HttpMethod::Post, &opts).await?;
                Ok((msg.status_code().as_u16(), ka, msg.bytes().to_vec()))
            });
            match res {
                Ok((code, ka, bytes)) => RpcOutcome::ok_with(|w| {
                    w.write_u16(code);
                    w.write_bool(ka);
                    w.write_bytes(&bytes);
                }),
                Err(e) => err_http(e),
            }
        }
        2 => {
            let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n-world\r\n0\r\nX-Trailer: done\r\n\r\n";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            let (msg, ka) = match read_response(&mut cur, &mut rbuf, HttpMethod::Get, &opts) {
                Ok(v) => v,
                Err(e) => return err_http(e),
            };
            RpcOutcome::ok_with(|w| {
                w.write_u16(msg.status_code().as_u16());
                w.write_bool(ka);
                w.write_bytes(msg.bytes());
            })
        }
        3 => {
            let raw = b"HTTP/1.0 200 OK\r\n\r\nuntil-eof-data";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            let (msg, ka) = match read_response(&mut cur, &mut rbuf, HttpMethod::Get, &opts) {
                Ok(v) => v,
                Err(e) => return err_http(e),
            };
            RpcOutcome::ok_with(|w| {
                w.write_bool(msg.version() == HttpVersion::HTTP_10);
                w.write_bool(ka);
                w.write_bytes(msg.bytes());
            })
        }
        4 => {
            let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            let (msg, ka) = match read_response(&mut cur, &mut rbuf, HttpMethod::Get, &opts) {
                Ok(v) => v,
                Err(e) => return err_http(e),
            };
            RpcOutcome::ok_with(|w| {
                w.write_u16(msg.status_code().as_u16());
                w.write_bool(ka);
                w.write_bytes(msg.bytes());
            })
        }
        5 => {
            let raw = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            let head = match read_response_head(&mut cur, &mut rbuf, HttpMethod::Get, &opts) {
                Ok(h) => h,
                Err(e) => return err_http(e),
            };
            let (ftag, _) = framing_tag(head.framing);
            RpcOutcome::ok_with(|w| {
                w.write_u16(head.status_code.as_u16());
                w.write_u8(ftag);
                w.write_bool(head.keep_alive);
            })
        }
        6 => {
            let raw_head = b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n";
            let mut c1 = Cursor::new(raw_head.as_slice());
            let mut b1 = Vec::new();
            let h1 = match read_response_head(&mut c1, &mut b1, HttpMethod::Head, &opts) {
                Ok(h) => h,
                Err(e) => return err_http(e),
            };
            let (f1, _) = framing_tag(h1.framing);

            let raw_204 = b"HTTP/1.1 204 No Content\r\n\r\n";
            let mut c2 = Cursor::new(raw_204.as_slice());
            let mut b2 = Vec::new();
            let (m2, _) = match read_response(&mut c2, &mut b2, HttpMethod::Get, &opts) {
                Ok(v) => v,
                Err(e) => return err_http(e),
            };

            let raw_304 = b"HTTP/1.1 304 Not Modified\r\n\r\n";
            let mut c3 = Cursor::new(raw_304.as_slice());
            let mut b3 = Vec::new();
            let (m3, _) = match read_response(&mut c3, &mut b3, HttpMethod::Get, &opts) {
                Ok(v) => v,
                Err(e) => return err_http(e),
            };

            RpcOutcome::ok_with(|w| {
                w.write_u8(f1);
                w.write_u16(m2.status_code().as_u16());
                w.write_u32(u32::try_from(m2.bytes().len()).unwrap_or(u32::MAX));
                w.write_u16(m3.status_code().as_u16());
                w.write_u32(u32::try_from(m3.bytes().len()).unwrap_or(u32::MAX));
            })
        }
        7 => {
            let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\noneHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            let (m1, ka1) = match read_response(&mut cur, &mut rbuf, HttpMethod::Get, &opts) {
                Ok(v) => v,
                Err(e) => return err_http(e),
            };
            let (m2, ka2) = match read_response(&mut cur, &mut rbuf, HttpMethod::Get, &opts) {
                Ok(v) => v,
                Err(e) => return err_http(e),
            };
            RpcOutcome::ok_with(|w| {
                w.write_bool(ka1);
                w.write_bytes(m1.bytes());
                w.write_bool(ka2);
                w.write_bytes(m2.bytes());
            })
        }
        _ => RpcOutcome::fatal("未知の Http1WireIo レスポンスシナリオです"),
    }
}

fn handle_wire_errors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let err_case = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let opts = Http1Options::new();

    match err_case {
        0 => {
            let raw = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            match read_request_head(&mut cur, &mut rbuf, &opts) {
                Ok(_) => RpcOutcome::fatal("TE+CL 併用が許容されました"),
                Err(e) => err_http(e),
            }
        }
        1 => {
            let raw =
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            match read_request_head(&mut cur, &mut rbuf, &opts) {
                Ok(_) => RpcOutcome::fatal("矛盾する Content-Length が許容されました"),
                Err(e) => err_http(e),
            }
        }
        2 => {
            let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: compress\r\n\r\n";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            match read_response_head(&mut cur, &mut rbuf, HttpMethod::Get, &opts) {
                Ok(_) => RpcOutcome::fatal("未知の Transfer-Encoding が許容されました"),
                Err(e) => err_http(e),
            }
        }
        3 => {
            let small_opts = Http1Options::new().with_max_headers_bytes(32);
            let raw = b"HTTP/1.1 200 OK\r\nX-Very-Long-Header: 01234567890123456789\r\n\r\n";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            match read_response_head(&mut cur, &mut rbuf, HttpMethod::Get, &small_opts) {
                Ok(_) => RpcOutcome::fatal("ヘッダー上限超過が許容されました"),
                Err(e) => err_http(e),
            }
        }
        4 => {
            let small_opts = Http1Options::new().with_max_body_bytes(8);
            let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n0123456789ab";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            match read_response(&mut cur, &mut rbuf, HttpMethod::Get, &small_opts) {
                Ok(_) => RpcOutcome::fatal("Content-Length ボディ上限超過が許容されました"),
                Err(e) => err_http(e),
            }
        }
        5 => {
            let small_opts = Http1Options::new().with_max_body_bytes(8);
            let raw =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n123456789\r\n0\r\n\r\n";
            let mut cur = Cursor::new(raw.as_slice());
            let mut rbuf = Vec::new();
            match read_response(&mut cur, &mut rbuf, HttpMethod::Get, &small_opts) {
                Ok(_) => RpcOutcome::fatal("Chunked ボディ上限超過が許容されました"),
                Err(e) => err_http(e),
            }
        }
        6 => {
            let mut cur = Cursor::new(b"".as_slice());
            let mut rbuf = Vec::new();
            match read_response_head(&mut cur, &mut rbuf, HttpMethod::Get, &opts) {
                Ok(_) => RpcOutcome::fatal("空 EOF が許容されました"),
                Err(e) => err_http(e),
            }
        }
        7 => {
            let sc = StreamContent::from_sized_reader(Cursor::new(b"abc".to_vec()), 10);
            let req = match HttpRequestMessage::post("http://example.com/", HttpContent::empty()) {
                Ok(r) => r.with_stream_content(sc),
                Err(e) => return err_http(e),
            };
            let mut out = Cursor::new(Vec::new());
            match write_request(&mut out, &req, false) {
                Ok(()) => RpcOutcome::fatal("StreamContent 不足長が許容されました"),
                Err(e) => err_http(e),
            }
        }
        8 => {
            let sc = StreamContent::from_sized_reader(Cursor::new(b"0123456789".to_vec()), 4);
            let req = match HttpRequestMessage::post("http://example.com/", HttpContent::empty()) {
                Ok(r) => r.with_stream_content(sc),
                Err(e) => return err_http(e),
            };
            let mut out = Cursor::new(Vec::new());
            match write_request(&mut out, &req, false) {
                Ok(()) => RpcOutcome::fatal("StreamContent 超過長が許容されました"),
                Err(e) => err_http(e),
            }
        }
        9 => {
            let sc = StreamContent::from_reader(Cursor::new(b"abc".to_vec()));
            let req = match HttpRequestMessage::post("http://example.com/", HttpContent::empty())
                .and_then(|r| r.with_header("Content-Length", "3"))
            {
                Ok(r) => r.with_stream_content(sc),
                Err(e) => return err_http(e),
            };
            let mut out = Cursor::new(Vec::new());
            match write_request(&mut out, &req, false) {
                Ok(()) => RpcOutcome::fatal(
                    "長さ不明 StreamContent と Content-Length 併用が許容されました",
                ),
                Err(e) => err_http(e),
            }
        }
        _ => RpcOutcome::fatal("未知の Http1WireIo エラーケースです"),
    }
}
