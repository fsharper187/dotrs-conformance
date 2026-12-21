use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::{Cursor, IoError, IoErrorKind};
use dotrs::System::Net::Http::{
    Http1Options, HttpContent, HttpError, HttpMethod, HttpRequestMessage, HttpResponseMessage,
    HttpStatusCode, HttpVersion, MultipartFormDataContent, StreamContent, read_response,
    write_request,
};
use dotrs::System::Uri;
use dotrs::impl_json_struct;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

#[derive(Clone, Debug)]
struct PatchDto {
    name: String,
    count: i32,
    active: bool,
}

impl_json_struct!(PatchDto {
    name: String,
    count: i32,
    active: bool,
});

#[derive(Clone, Debug)]
struct BadFloatDto {
    val: f64,
}

impl_json_struct!(BadFloatDto { val: f64 });

/// `conf-10` 前半2（MultipartFormDataContent, StreamContent, HttpRequestMessage, HttpResponseMessage）を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.Http.MultipartFormDataContent.Serialize",
        handle_multipart_serialize,
    );
    reg.register(
        "System.Net.Http.MultipartFormDataContent.DotrsFeatures",
        handle_multipart_dotrs_features,
    );

    reg.register(
        "System.Net.Http.HttpRequestMessage.MethodParse",
        handle_request_method_parse,
    );
    reg.register(
        "System.Net.Http.HttpRequestMessage.VersionFormat",
        handle_request_version_format,
    );
    reg.register(
        "System.Net.Http.HttpRequestMessage.BuildAndMutate",
        handle_request_build_and_mutate,
    );
    reg.register(
        "System.Net.Http.HttpRequestMessage.DotrsFeatures",
        handle_request_dotrs_features,
    );

    reg.register(
        "System.Net.Http.HttpResponseMessage.InspectAndEnsure",
        handle_response_inspect_and_ensure,
    );
    reg.register(
        "System.Net.Http.HttpResponseMessage.DotrsFeatures",
        handle_response_dotrs_features,
    );
}

fn err_http(e: HttpError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{e}"))
}

fn handle_multipart_serialize(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let boundary = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text_parts = match reader.read_array(|r| {
        let name = r.read_string()?;
        let val = r.read_string()?;
        Ok((name, val))
    }) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let byte_parts = match reader.read_array(|r| {
        let name = r.read_string()?;
        let file_name = r.read_option(|x| x.read_string())?;
        let ct = r.read_option(|x| x.read_string())?;
        let data = r.read_bytes()?.to_vec();
        Ok((name, file_name, ct, data))
    }) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut mp = match MultipartFormDataContent::with_boundary(&boundary) {
        Ok(m) => m,
        Err(e) => return err_http(e),
    };

    for (name, val) in &text_parts {
        if let Err(e) = mp.add_text(name, val) {
            return err_http(e);
        }
    }
    for (name, file_name, ct, data) in byte_parts {
        if let Err(e) = mp.add_bytes(&name, file_name.as_deref(), ct.as_deref(), data) {
            return err_http(e);
        }
    }

    let ct_header = mp.content_type_header();
    let count = u32::try_from(mp.len()).unwrap_or(u32::MAX);
    let content = match mp.into_http_content() {
        Ok(c) => c,
        Err(e) => return err_http(e),
    };
    let body = content.into_bytes();

    RpcOutcome::ok_with(|w| {
        w.write_str(&ct_header);
        w.write_u32(count);
        w.write_bytes(&body);
    })
}

fn handle_multipart_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match scenario {
        0 => {
            let mp = match MultipartFormDataContent::create() {
                Ok(m) => m,
                Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
            };
            let random_b = mp.boundary().to_string();
            let valid_prefix = random_b.starts_with("----dotrsBoundary");
            let valid_len = random_b.len() == 49;
            let valid_hex = random_b
                .get(17..)
                .map(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
                .unwrap_or(false);
            let empty_before = mp.is_empty();
            let quoted_mp = match MultipartFormDataContent::with_boundary("a b(c)") {
                Ok(m) => m,
                Err(e) => return err_http(e),
            };
            let quoted_ct = quoted_mp.content_type_header();
            RpcOutcome::ok_with(|w| {
                w.write_bool(valid_prefix);
                w.write_bool(valid_len);
                w.write_bool(valid_hex);
                w.write_bool(empty_before);
                w.write_str(&quoted_ct);
            })
        }
        1 => {
            let mut mp = match MultipartFormDataContent::with_boundary("stream-mp-1") {
                Ok(m) => m,
                Err(e) => return err_http(e),
            };
            if let Err(e) = mp.add_text("meta", "v1") {
                return err_http(e);
            }
            if let Err(e) = mp.add_bytes(
                "raw",
                Some("a.bin"),
                Some("application/octet-stream"),
                [1u8, 2, 3].to_vec(),
            ) {
                return err_http(e);
            }
            let stream = StreamContent::from_sized_reader(Cursor::new(b"stream-xyz".to_vec()), 10);
            if let Err(e) = mp.add_stream("up", Some("f.dat"), None, stream) {
                return err_http(e);
            }
            let sc = mp.into_stream_content();
            let len_opt = sc.content_length();
            let replayable = sc.is_replayable();
            let ct = sc.content_type().unwrap_or("").to_string();

            let req =
                match HttpRequestMessage::post("http://127.0.0.1:8080/up", HttpContent::empty()) {
                    Ok(r) => r.with_stream_content(sc),
                    Err(e) => return err_http(e),
                };
            let mut out = Cursor::new(Vec::new());
            if let Err(e) = write_request(&mut out, &req, false) {
                return err_http(e);
            }
            let wire = out.into_inner();
            RpcOutcome::ok_with(|w| {
                w.write_option(len_opt.as_ref(), |pw, v| pw.write_u64(*v));
                w.write_bool(replayable);
                w.write_str(&ct);
                w.write_bytes(&wire);
            })
        }
        2 => {
            let mut mp = match MultipartFormDataContent::with_boundary("unk-mp") {
                Ok(m) => m,
                Err(e) => return err_http(e),
            };
            let stream = StreamContent::from_reader(Cursor::new(b"chunk-body".to_vec()));
            if let Err(e) = mp.add_stream("f", None, None, stream) {
                return err_http(e);
            }
            let sc = mp.into_stream_content();
            RpcOutcome::ok_with(|w| {
                w.write_bool(sc.content_length().is_none());
                w.write_bool(sc.is_replayable());
            })
        }
        3 => {
            let mut mp = match MultipartFormDataContent::with_boundary("rep-mp") {
                Ok(m) => m,
                Err(e) => return err_http(e),
            };
            let stream =
                StreamContent::from_factory(|| Ok(Box::new(Cursor::new(b"rep".to_vec()))), Some(3));
            if let Err(e) = mp.add_stream("f", None, None, stream) {
                return err_http(e);
            }
            let sc = mp.into_stream_content();
            RpcOutcome::ok_with(|w| {
                w.write_bool(sc.is_replayable());
                w.write_option(sc.content_length().as_ref(), |pw, v| pw.write_u64(*v));
            })
        }
        4 => {
            let mut mp = match MultipartFormDataContent::with_boundary("err-mp") {
                Ok(m) => m,
                Err(e) => return err_http(e),
            };
            let stream = StreamContent::from_reader(Cursor::new(b"x".to_vec()));
            if let Err(e) = mp.add_stream("f", None, None, stream) {
                return err_http(e);
            }
            match mp.to_http_content() {
                Ok(_) => RpcOutcome::fatal("ストリーム入りで to_http_content が成功しました"),
                Err(e) => err_http(e),
            }
        }
        5 => {
            let sc = StreamContent::from_reader(Cursor::new(b"x".to_vec()));
            match sc.with_content_type("text/plain\r\nBad: 1") {
                Ok(_) => RpcOutcome::fatal("CRLF 入り Content-Type が許容されました"),
                Err(e) => err_http(e),
            }
        }
        _ => RpcOutcome::fatal("未知の Multipart シナリオです"),
    }
}

fn handle_request_method_parse(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match HttpMethod::parse(raw) {
        Ok(m) => RpcOutcome::ok_with(|w| w.write_str(m.as_str())),
        Err(e) => err_http(e),
    }
}

fn handle_request_version_format(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let major = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let minor = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let v = match (major, minor) {
        (1, 0) => HttpVersion::HTTP_10,
        (1, 1) => HttpVersion::HTTP_11,
        _ => HttpVersion::new(major, minor),
    };
    let s = format!("{v}");
    RpcOutcome::ok_with(|w| w.write_str(&s))
}

fn handle_request_build_and_mutate(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let uri = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let version_minor = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let headers = match reader.read_array(|r| {
        let n = r.read_string()?;
        let v = r.read_string()?;
        Ok((n, v))
    }) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let basic_user = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let basic_pass = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let bearer = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let override_method = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let override_uri = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut req = match kind {
        0 => match HttpRequestMessage::get(&uri) {
            Ok(r) => r,
            Err(e) => return err_http(e),
        },
        1 => match HttpRequestMessage::post(&uri, HttpContent::text("hello-body")) {
            Ok(r) => r,
            Err(e) => return err_http(e),
        },
        2 => match HttpRequestMessage::put(&uri, HttpContent::bytes([0x01u8, 0x02, 0x03, 0xFF])) {
            Ok(r) => r,
            Err(e) => return err_http(e),
        },
        3 => match HttpRequestMessage::delete(&uri) {
            Ok(r) => r,
            Err(e) => return err_http(e),
        },
        4 => {
            let parsed = match Uri::parse(&uri) {
                Ok(u) => u,
                Err(e) => return err_http(HttpError::InvalidUri(e)),
            };
            let dto = PatchDto {
                name: String::from("patch"),
                count: 7,
                active: true,
            };
            match HttpRequestMessage::new(HttpMethod::Patch, parsed).with_json(&dto) {
                Ok(r) => r,
                Err(e) => return err_http(e),
            }
        }
        _ => return RpcOutcome::expected_error("未知の HttpRequestMessage 種別です"),
    };

    req = req.with_version(if version_minor == 0 {
        HttpVersion::HTTP_10
    } else {
        HttpVersion::HTTP_11
    });

    for (name, val) in &headers {
        req = match req.with_header(name, val) {
            Ok(r) => r,
            Err(e) => return err_http(e),
        };
    }

    if let (Some(u), Some(p)) = (&basic_user, &basic_pass) {
        req = match req.with_basic_auth(u, p) {
            Ok(r) => r,
            Err(e) => return err_http(e),
        };
    }
    if let Some(tok) = &bearer {
        req = match req.with_bearer_auth(tok) {
            Ok(r) => r,
            Err(e) => return err_http(e),
        };
    }
    if let Some(m_str) = &override_method {
        let m = match HttpMethod::parse(m_str) {
            Ok(v) => v,
            Err(e) => return err_http(e),
        };
        req.set_method(m);
    }
    if let Some(u_str) = &override_uri {
        let u = match Uri::parse(u_str) {
            Ok(v) => v,
            Err(e) => return err_http(HttpError::InvalidUri(e)),
        };
        req.set_uri(u);
    }

    let out_method = req.method().as_str().to_string();
    let out_uri = req.uri().as_str().to_string();
    let out_version = format!("{}", req.version());
    let out_auth = req.headers().get("Authorization").map(ToString::to_string);
    let out_ct = req
        .content()
        .and_then(|c| c.content_type())
        .map(ToString::to_string);
    let out_bytes = req
        .content()
        .map(|c| c.as_bytes().to_vec())
        .unwrap_or_default();

    RpcOutcome::ok_with(|w| {
        w.write_str(&out_method);
        w.write_str(&out_uri);
        w.write_str(&out_version);
        w.write_option(out_auth.as_ref(), |pw, s| pw.write_str(s));
        w.write_option(out_ct.as_ref(), |pw, s| pw.write_str(s));
        w.write_bytes(&out_bytes);
    })
}

fn handle_request_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match scenario {
        0 => {
            let mut req =
                match HttpRequestMessage::post("http://example.com/x", HttpContent::text("mem")) {
                    Ok(r) => r,
                    Err(e) => return err_http(e),
                };
            let has_c1 = req.content().is_some();
            let has_s1 = req.stream_content().is_some();
            req = req.with_stream_content(StreamContent::from_reader(Cursor::new(b"s".to_vec())));
            let has_c2 = req.content().is_some();
            let has_s2 = req.stream_content().is_some();
            req = req.with_content(HttpContent::text("mem2"));
            let has_c3 = req.content().is_some();
            let has_s3 = req.stream_content().is_some();
            *req.content_mut() = None;
            let has_c4 = req.content().is_some();

            let mut mp_mem = match MultipartFormDataContent::with_boundary("m1") {
                Ok(m) => m,
                Err(e) => return err_http(e),
            };
            if let Err(e) = mp_mem.add_text("k", "v") {
                return err_http(e);
            }
            let req_mp_mem =
                match HttpRequestMessage::post("http://example.com/m", HttpContent::empty())
                    .and_then(|r| r.with_multipart(mp_mem))
                {
                    Ok(r) => r,
                    Err(e) => return err_http(e),
                };
            let mp_mem_is_content =
                req_mp_mem.content().is_some() && req_mp_mem.stream_content().is_none();

            let mut mp_stream = match MultipartFormDataContent::with_boundary("m2") {
                Ok(m) => m,
                Err(e) => return err_http(e),
            };
            if let Err(e) = mp_stream.add_stream(
                "f",
                None,
                None,
                StreamContent::from_reader(Cursor::new(b"x".to_vec())),
            ) {
                return err_http(e);
            }
            let req_mp_stream =
                match HttpRequestMessage::post("http://example.com/m", HttpContent::empty())
                    .and_then(|r| r.with_multipart(mp_stream))
                {
                    Ok(r) => r,
                    Err(e) => return err_http(e),
                };
            let mp_stream_is_stream =
                req_mp_stream.stream_content().is_some() && req_mp_stream.content().is_none();

            RpcOutcome::ok_with(|w| {
                w.write_bool(has_c1 && !has_s1);
                w.write_bool(!has_c2 && has_s2);
                w.write_bool(has_c3 && !has_s3);
                w.write_bool(!has_c4);
                w.write_bool(mp_mem_is_content);
                w.write_bool(mp_stream_is_stream);
            })
        }
        1 => {
            let dto = BadFloatDto { val: f64::INFINITY };
            match HttpRequestMessage::post_json("http://example.com/j", &dto) {
                Ok(_) => RpcOutcome::fatal("Infinity JSON が成功しました"),
                Err(e) => err_http(e),
            }
        }
        _ => RpcOutcome::fatal("未知の HttpRequestMessage シナリオです"),
    }
}

fn handle_response_inspect_and_ensure(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let status_u16 = match reader.read_u16() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let header_name = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let header_val = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let body_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let body_str = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let call_ensure = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let status = match HttpStatusCode::from_u16(status_u16) {
        Ok(s) => s,
        Err(e) => return err_http(e),
    };
    let mut res = HttpResponseMessage::new(status);
    if let Err(e) = res.headers_mut().set(&header_name, &header_val) {
        return err_http(e);
    }

    let content = match body_kind {
        0 => HttpContent::empty(),
        1 => HttpContent::text(&body_str),
        2 => HttpContent::json(&body_str),
        _ => return RpcOutcome::expected_error("未知のボディ種別です"),
    };
    let mut wire = Vec::new();
    let head_line = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.reason_phrase()
    );
    wire.extend_from_slice(head_line.as_bytes());
    wire.extend_from_slice(format!("{header_name}: {header_val}\r\n").as_bytes());
    if let Some(ct) = content.content_type() {
        wire.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
    }
    let body_bytes = content.as_bytes();
    if !matches!(status.as_u16(), 100..=199 | 204 | 304) {
        wire.extend_from_slice(format!("Content-Length: {}\r\n", body_bytes.len()).as_bytes());
    }
    wire.extend_from_slice(b"\r\n");
    if !matches!(status.as_u16(), 100..=199 | 204 | 304) {
        wire.extend_from_slice(body_bytes);
    }

    let mut cur = Cursor::new(wire);
    let mut rbuf = Vec::new();
    let opts = Http1Options::new();
    let (res_parsed, _) = if status.as_u16() >= 100 && status.as_u16() < 200 {
        (res, false)
    } else {
        match read_response(&mut cur, &mut rbuf, HttpMethod::Get, &opts) {
            Ok(pair) => pair,
            Err(e) => return err_http(e),
        }
    };

    if call_ensure {
        if let Err(e) = res_parsed.ensure_success_status_code() {
            return err_http(e);
        }
    }

    let out_status = res_parsed.status_code().as_u16();
    let out_version = format!("{}", res_parsed.version());
    let is_success = res_parsed.is_success_status_code();
    let out_header = res_parsed
        .headers()
        .get(&header_name)
        .map(ToString::to_string);
    let out_ct = res_parsed.content().content_type().map(ToString::to_string);
    let out_bytes = res_parsed.bytes().to_vec();

    RpcOutcome::ok_with(|w| {
        w.write_u16(out_status);
        w.write_str(&out_version);
        w.write_bool(is_success);
        w.write_option(out_header.as_ref(), |pw, s| pw.write_str(s));
        w.write_bytes(&out_bytes);
        w.write_option(out_ct.as_ref(), |pw, s| pw.write_str(s));
    })
}

fn handle_response_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match scenario {
        0 => {
            let s418 = match HttpStatusCode::from_u16(418) {
                Ok(s) => s,
                Err(e) => return err_http(e),
            };
            let flags = [
                HttpStatusCode::CONTINUE.is_informational(),
                HttpStatusCode::OK.is_success(),
                HttpStatusCode::FOUND.is_redirection(),
                s418.is_client_error(),
                HttpStatusCode::SERVICE_UNAVAILABLE.is_server_error(),
            ];
            let disp_ok = format!("{}", HttpStatusCode::OK);
            let disp_418 = format!("{s418}");
            let e_cancel = HttpError::canceled();
            let e_conn = HttpError::ConnectionClosed;
            let e_status = HttpError::StatusCode {
                status: HttpStatusCode::NOT_FOUND,
                reason: String::from("Not Found"),
            };
            let io_from_cancel: IoError = HttpError::canceled().into();

            RpcOutcome::ok_with(|w| {
                for f in flags {
                    w.write_bool(f);
                }
                w.write_str(&disp_ok);
                w.write_str(&disp_418);
                w.write_bool(e_cancel.is_canceled());
                w.write_bool(e_conn.is_connection_closed());
                w.write_u16(e_status.status_code().map(|s| s.as_u16()).unwrap_or(0));
                w.write_bool(io_from_cancel.kind() == IoErrorKind::OperationCanceled);
            })
        }
        1 => match HttpStatusCode::from_u16(99) {
            Ok(_) => RpcOutcome::fatal("範囲外ステータスコード 99 が許容されました"),
            Err(e) => err_http(e),
        },
        2 => match HttpStatusCode::from_u16(1000) {
            Ok(_) => RpcOutcome::fatal("範囲外ステータスコード 1000 が許容されました"),
            Err(e) => err_http(e),
        },
        _ => RpcOutcome::fatal("未知の HttpResponseMessage シナリオです"),
    }
}
