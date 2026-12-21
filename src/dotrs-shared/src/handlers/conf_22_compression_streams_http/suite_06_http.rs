use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::Compression::HttpClientBuilderCompressionExt;
use dotrs::System::IO::Compression::{
    CompressionLevel, ZstandardStream, ZstdEncoderOptions, gzip_compress, zstd_compress,
};
use dotrs::System::IO::{Read, Write};
use dotrs::System::Net::Http::{Http1Options, HttpClient, HttpError};
use dotrs::System::Net::Sockets::TcpListener;
use dotrs::System::Threading::{block_on, spawn_thread};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 06 (Http): HttpClient ContentDecoder 自動展開・展開爆弾遮断ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Net.Http.DecompressReference", handle_decompress_reference);
    reg.register("Net.Http.DecompressHttpBody", handle_decompress_http_body);
    reg.register("Net.Http.DecoderEdgeCases", handle_decoder_edge_cases);
}

fn format_http_error(err: &HttpError) -> String {
    match err {
        HttpError::Io(io_err) => {
            format!(
                "{:?}: {}",
                io_err.kind(),
                io_err.message().unwrap_or("I/O エラー")
            )
        }
        other => format!("{other}"),
    }
}

fn run_loopback_http(
    content_encoding: String,
    use_chunked: bool,
    chunk_step: usize,
    delivery_mode: u8,
    body_for_srv: Vec<u8>,
) -> RpcOutcome {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => return RpcOutcome::expected_error(&format!("bind 失敗: {e}")),
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => return RpcOutcome::expected_error(&format!("local_addr 失敗: {e}")),
    };

    let step = chunk_step.max(1);
    let Some(server_thread) = spawn_thread(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut req_buf = [0u8; 4096];
        let mut req_read = 0usize;
        while req_read < req_buf.len() {
            let Some(dst) = req_buf.get_mut(req_read..) else {
                break;
            };
            match stream.read(dst) {
                Ok(0) => break,
                Ok(n) => {
                    req_read = req_read.saturating_add(n);
                    if let Some(filled) = req_buf.get(..req_read) {
                        if filled.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }

        if use_chunked {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: {content_encoding}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(head.as_bytes());
            let mut pos = 0usize;
            while pos < body_for_srv.len() {
                let end = pos.saturating_add(step).min(body_for_srv.len());
                let Some(part) = body_for_srv.get(pos..end) else {
                    break;
                };
                let size_line = format!("{:x}\r\n", part.len());
                let _ = stream.write_all(size_line.as_bytes());
                let _ = stream.write_all(part);
                let _ = stream.write_all(b"\r\n");
                let _ = stream.flush();
                pos = end;
            }
            let _ = stream.write_all(b"0\r\n\r\n");
            let _ = stream.flush();
        } else {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: {content_encoding}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_for_srv.len()
            );
            let _ = stream.write_all(head.as_bytes());
            if !body_for_srv.is_empty() {
                let _ = stream.write_all(&body_for_srv);
            }
            let _ = stream.flush();
        }
    }) else {
        return RpcOutcome::expected_error("ローカル HTTP サーバースレッド起動失敗");
    };

    let builder = match HttpClient::builder().register_compression_decoders() {
        Ok(b) => b,
        Err(e) => {
            let _ = server_thread.join();
            return RpcOutcome::expected_error(&format!(
                "デコーダ登録失敗: {}",
                format_http_error(&e)
            ));
        }
    };
    let client = builder.keep_alive(false).build();
    let url = format!("http://127.0.0.1:{port}/payload");

    let decoded_res: Result<Vec<u8>, String> = match delivery_mode {
        0 => client.get_bytes(&url).map_err(|e| format_http_error(&e)),
        1 => match client.get_stream(&url) {
            Ok(mut rs) => {
                let mut out = Vec::new();
                rs.read_to_end(&mut out)
                    .map(|_| out)
                    .map_err(|e| format!("{:?}: {}", e.kind(), e.message().unwrap_or("I/O エラー")))
            }
            Err(e) => Err(format_http_error(&e)),
        },
        _ => block_on(async {
            client
                .get_bytes_async(&url)
                .await
                .map_err(|e| format_http_error(&e))
        }),
    };

    let _ = server_thread.join();

    match decoded_res {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

fn handle_decompress_reference(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let chunk_size = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let delivery_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let _encoding_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let content_encoding = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let encoded_body = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    run_loopback_http(
        content_encoding,
        chunk_size > 0,
        chunk_size,
        delivery_mode,
        encoded_body,
    )
}

fn handle_decompress_http_body(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let content_encoding = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunked = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let delivery_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let raw_body = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    run_loopback_http(content_encoding, chunked, 1, delivery_mode, raw_body)
}

fn handle_decoder_edge_cases(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match case_kind {
        0 => edge_accept_encoding_and_header_strip(),
        1 => edge_decompression_bomb_blocked(),
        2 => edge_corrupt_body_rejected(),
        3 => edge_truncated_body_rejected(),
        4 => edge_auto_decompress_disabled_raw(),
        5 => edge_empty_multi_stage_and_short_truncation(),
        _ => RpcOutcome::fatal("未知の DecoderEdgeCases case_kind です"),
    }
}

fn serve_once_with_capture(
    ce_header: &str,
    body: Vec<u8>,
) -> Result<
    (
        u16,
        dotrs::System::Threading::ThreadHandle,
        alloc::sync::Arc<dotrs::System::Threading::Mutex<String>>,
    ),
    String,
> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind 失敗: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local_addr 失敗: {e}"))?
        .port();
    let captured = alloc::sync::Arc::new(dotrs::System::Threading::Mutex::new(String::new()));
    let cap_clone = alloc::sync::Arc::clone(&captured);
    let ce = ce_header.to_string();

    let handle = spawn_thread(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut req_buf = [0u8; 4096];
        let mut req_read = 0usize;
        while req_read < req_buf.len() {
            let Some(dst) = req_buf.get_mut(req_read..) else {
                break;
            };
            match stream.read(dst) {
                Ok(0) => break,
                Ok(n) => {
                    req_read = req_read.saturating_add(n);
                    if let Some(filled) = req_buf.get(..req_read) {
                        if filled.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        if let Some(filled) = req_buf.get(..req_read) {
            let req_text = String::from_utf8_lossy(filled).into_owned();
            *cap_clone.lock() = req_text;
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: {ce}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
    })
    .ok_or_else(|| String::from("サーバースレッド起動失敗"))?;

    Ok((port, handle, captured))
}

fn edge_accept_encoding_and_header_strip() -> RpcOutcome {
    let payload = b"HTTP Header Strip Check 0123456789".repeat(64);
    let gz = match gzip_compress(&payload, CompressionLevel::Optimal) {
        Ok(b) => b,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };
    let (port, handle, captured) = match serve_once_with_capture("gzip", gz) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    let client = match HttpClient::builder().register_compression_decoders() {
        Ok(b) => b.keep_alive(false).build(),
        Err(e) => {
            let _ = handle.join();
            return RpcOutcome::expected_error(&format!("{e}"));
        }
    };
    let resp = match client.get(&format!("http://127.0.0.1:{port}/check")) {
        Ok(r) => r,
        Err(e) => {
            let _ = handle.join();
            return RpcOutcome::expected_error(&format!("{e}"));
        }
    };
    let _ = handle.join();
    let req_raw = captured.lock().to_ascii_lowercase();
    let has_accept_gzip = req_raw.contains("accept-encoding:") && req_raw.contains("gzip");
    let has_accept_deflate = req_raw.contains("deflate");
    let has_accept_zstd = req_raw.contains("zstd");
    let ce_removed = resp.headers().get("Content-Encoding").is_none();
    let cl_removed = resp.headers().get("Content-Length").is_none();
    let body_match = resp.bytes() == payload.as_slice();

    RpcOutcome::ok_with(|w| {
        w.write_bool(has_accept_gzip);
        w.write_bool(has_accept_deflate);
        w.write_bool(has_accept_zstd);
        w.write_bool(ce_removed);
        w.write_bool(cl_removed);
        w.write_bool(body_match);
    })
}

fn edge_decompression_bomb_blocked() -> RpcOutcome {
    let bomb_raw = alloc::vec![b'A'; 65_536];
    let opts = ZstdEncoderOptions::new()
        .with_level(CompressionLevel::Level(3))
        .with_checksum(true);
    let mut zs = ZstandardStream::with_encoder_options(Vec::new(), opts);
    if let Err(e) = zs.write_all(&bomb_raw) {
        return RpcOutcome::expected_error(&format!("zstd write 失敗: {e}"));
    }
    let compressed = match zs.finish() {
        Ok(b) => b,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };

    let (port1, h1, _) = match serve_once_with_capture("zstd", compressed.clone()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    let client = match HttpClient::builder()
        .register_compression_decoders()
        .map(|b| {
            b.http1_options(Http1Options::new().with_max_body_bytes(4096))
                .keep_alive(false)
                .build()
        }) {
        Ok(c) => c,
        Err(e) => {
            let _ = h1.join();
            return RpcOutcome::expected_error(&format!("{e}"));
        }
    };
    let bulk_blocked = client
        .get_bytes(&format!("http://127.0.0.1:{port1}/bomb"))
        .is_err();
    let _ = h1.join();

    let (port2, h2, _) = match serve_once_with_capture("zstd", compressed) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    let stream_blocked = match client.get_stream(&format!("http://127.0.0.1:{port2}/bomb")) {
        Ok(mut rs) => {
            let mut tmp = Vec::new();
            rs.read_to_end(&mut tmp).is_err()
        }
        Err(_) => true,
    };
    let _ = h2.join();

    RpcOutcome::ok_with(|w| {
        w.write_bool(bulk_blocked);
        w.write_bool(stream_blocked);
    })
}

fn edge_corrupt_body_rejected() -> RpcOutcome {
    let corrupt = alloc::vec![0x1F, 0x8B, 0x08, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF];
    let (port, handle, _) = match serve_once_with_capture("gzip", corrupt) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    let client = match HttpClient::builder().register_compression_decoders() {
        Ok(b) => b.keep_alive(false).build(),
        Err(e) => {
            let _ = handle.join();
            return RpcOutcome::expected_error(&format!("{e}"));
        }
    };
    let blocked = client
        .get_bytes(&format!("http://127.0.0.1:{port}/bad"))
        .is_err();
    let _ = handle.join();
    RpcOutcome::ok_with(|w| w.write_bool(blocked))
}

fn edge_truncated_body_rejected() -> RpcOutcome {
    let payload = b"Truncated stream test payload ".repeat(100);
    let mut gz = match gzip_compress(&payload, CompressionLevel::Optimal) {
        Ok(b) => b,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };
    let half = gz.len() >> 1;
    gz.truncate(half);
    let (port, handle, _) = match serve_once_with_capture("gzip", gz) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    let client = match HttpClient::builder().register_compression_decoders() {
        Ok(b) => b.keep_alive(false).build(),
        Err(e) => {
            let _ = handle.join();
            return RpcOutcome::expected_error(&format!("{e}"));
        }
    };
    let blocked = client
        .get_bytes(&format!("http://127.0.0.1:{port}/trunc"))
        .is_err();
    let _ = handle.join();
    RpcOutcome::ok_with(|w| w.write_bool(blocked))
}

fn edge_auto_decompress_disabled_raw() -> RpcOutcome {
    let payload = b"Keep raw compressed bytes when auto_decompress is false.".repeat(10);
    let gz = match gzip_compress(&payload, CompressionLevel::Optimal) {
        Ok(b) => b,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };
    let (port, handle, _) = match serve_once_with_capture("gzip", gz.clone()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    let client = match HttpClient::builder().register_compression_decoders() {
        Ok(b) => b.auto_decompress(false).keep_alive(false).build(),
        Err(e) => {
            let _ = handle.join();
            return RpcOutcome::expected_error(&format!("{e}"));
        }
    };
    let resp = match client.get(&format!("http://127.0.0.1:{port}/raw")) {
        Ok(r) => r,
        Err(e) => {
            let _ = handle.join();
            return RpcOutcome::expected_error(&format!("{e}"));
        }
    };
    let _ = handle.join();
    let kept_raw = resp.bytes() == gz.as_slice();
    let kept_ce = resp.headers().get("Content-Encoding").is_some();
    RpcOutcome::ok_with(|w| {
        w.write_bool(kept_raw);
        w.write_bool(kept_ce);
    })
}

fn is_ok_empty(outcome: &RpcOutcome) -> bool {
    outcome.status == crate::protocol::RpcStatus::Ok
        && match PayloadReader::new(&outcome.payload).read_bytes() {
            Ok(b) => b.is_empty(),
            Err(_) => false,
        }
}

fn edge_empty_multi_stage_and_short_truncation() -> RpcOutcome {
    let zstd_empty = match zstd_compress(b"", CompressionLevel::Optimal) {
        Ok(b) => b,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };
    let zstd_1b_gzip = match zstd_compress(&[0x1F], CompressionLevel::Optimal) {
        Ok(b) => b,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };

    let fixed_empty_ok = is_ok_empty(&run_loopback_http(
        String::from("gzip, zstd"),
        false,
        1,
        0,
        Vec::new(),
    ));
    let chunked_empty_ok = is_ok_empty(&run_loopback_http(
        String::from("gzip, zstd"),
        true,
        1,
        2,
        Vec::new(),
    ));
    let stage_empty_ok = is_ok_empty(&run_loopback_http(
        String::from("gzip, zstd"),
        false,
        1,
        0,
        zstd_empty,
    ));
    let stage_1b_rejected =
        run_loopback_http(String::from("gzip, zstd"), false, 1, 0, zstd_1b_gzip).status
            == crate::protocol::RpcStatus::ExpectedError;

    RpcOutcome::ok_with(|w| {
        w.write_bool(fixed_empty_ok);
        w.write_bool(chunked_empty_ok);
        w.write_bool(stage_empty_ok);
        w.write_bool(stage_1b_rejected);
    })
}
