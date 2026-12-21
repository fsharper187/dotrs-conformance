use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;
use dotrs::System::IO::{IoError, IoErrorKind, IoResult, Read, Write};
use dotrs::System::Net::Http::HttpError;
use dotrs::System::Net::Security::{TlsCertificate, TlsClientConfig, TlsServerConfig, TlsStream};
use dotrs::System::Net::Sockets::TcpListener;
use dotrs::System::Net::WebSockets::{
    ClientWebSocket, ClientWebSocketOptions, WebSocketCloseStatus, WebSocketCodec,
    WebSocketMessage, WebSocketRole, WebSocketState, compute_websocket_accept,
};
use dotrs::System::Threading::{Mutex, ThreadHandle, block_on, spawn_thread};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.WebSockets.ClientWebSocket.RoundTrip",
        handle_ws_client_round_trip,
    );
    reg.register(
        "System.Net.WebSockets.ClientWebSocket.CloseHandshake",
        handle_ws_client_close_handshake,
    );
    reg.register(
        "System.Net.WebSockets.ClientWebSocket.WssRoundTrip",
        handle_ws_client_wss_round_trip,
    );
    reg.register(
        "System.Net.WebSockets.ClientWebSocket.Errors",
        handle_ws_client_errors,
    );
}

pub(super) fn expected_io(err: &IoError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{err}"))
}

pub(super) fn expected_http(err: &HttpError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{err}"))
}

pub(super) fn join_result<T>(
    handle: Option<ThreadHandle>,
    slot: &Arc<Mutex<Option<IoResult<T>>>>,
    label: &str,
) -> Result<T, RpcOutcome> {
    if let Some(h) = handle {
        if !h.join() {
            return Err(RpcOutcome::expected_error(label));
        }
    }
    let mut guard = slot.lock();
    match guard.take() {
        Some(Ok(v)) => Ok(v),
        Some(Err(e)) => Err(expected_io(&e)),
        None => Err(RpcOutcome::expected_error(label)),
    }
}

pub(super) fn read_http_header_block<S: Read>(stream: &mut S) -> IoResult<String> {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut one = [0u8; 1];
    while buf.len() < 16_384 {
        let n = stream.read(&mut one)?;
        if n == 0 {
            break;
        }
        if let Some(&b) = one.get(0) {
            buf.push(b);
        }
        if buf.len() >= 4 {
            let start = buf.len().saturating_sub(4);
            if buf.get(start..) == Some(b"\r\n\r\n") {
                break;
            }
        }
    }
    String::from_utf8(buf)
        .map_err(|_| IoError::new(IoErrorKind::InvalidUtf8, "HTTP ヘッダが不正 UTF-8 です"))
}

pub(super) fn parse_http_headers(block: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in block.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            out.push((String::from(name.trim()), String::from(val.trim())));
        }
    }
    out
}

pub(super) fn find_header<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

pub(super) fn ws_recv_msg<S: Read>(
    stream: &mut S,
    codec: &mut WebSocketCodec,
) -> IoResult<WebSocketMessage> {
    loop {
        if let Some(msg) = codec.try_decode_message()? {
            return Ok(msg);
        }
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(IoError::new(IoErrorKind::UnexpectedEof, "WS EOF 到達"));
        }
        let Some(slice) = buf.get(..n) else {
            return Err(IoError::new(IoErrorKind::InvalidData, "読み取り長不正"));
        };
        codec.push_bytes(slice)?;
    }
}

pub(super) fn ws_send_wire<S: Write>(stream: &mut S, wire: &[u8]) -> IoResult<()> {
    stream.write_all(wire)?;
    stream.flush()
}

fn handle_ws_client_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let is_async = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let subprotocol = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let custom_header_name = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let custom_header_val = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let send_text = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let send_binary = match reader.read_option(|r| r.read_bytes().map(|s| s.to_vec())) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let server_send_ping = match reader.read_option(|r| r.read_bytes().map(|s| s.to_vec())) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => return expected_io(&e),
    };

    let srv_subproto = subprotocol.clone();
    let srv_hdr_name = custom_header_name.clone();
    let srv_ping = server_send_ping.clone();
    let has_text = send_text.is_some();
    let has_bin = send_binary.is_some();

    let srv_slot: Arc<Mutex<Option<IoResult<(Option<String>, bool)>>>> = Arc::new(Mutex::new(None));
    let srv_slot_c = Arc::clone(&srv_slot);
    let server_thread = spawn_thread(move || {
        let res = (|| -> IoResult<(Option<String>, bool)> {
            let (mut tcp, _) = listener.accept()?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

            let raw_hdr = read_http_header_block(&mut tcp)?;
            let hdrs = parse_http_headers(&raw_hdr);
            let ws_key = find_header(&hdrs, "Sec-WebSocket-Key").unwrap_or("");
            let recv_hdr = srv_hdr_name
                .as_deref()
                .and_then(|name| find_header(&hdrs, name).map(ToString::to_string));

            let mut resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\n",
                compute_websocket_accept(ws_key)
            );
            if let Some(ref proto) = srv_subproto {
                resp.push_str(&format!("Sec-WebSocket-Protocol: {proto}\r\n"));
            }
            resp.push_str("\r\n");
            ws_send_wire(&mut tcp, resp.as_bytes())?;

            let srv_codec = WebSocketCodec::new(WebSocketRole::Server);
            let mut dec_codec = WebSocketCodec::new(WebSocketRole::Server);

            let mut auto_pong_ok = srv_ping.is_none();
            if let Some(ref ping_pl) = srv_ping {
                let mut wire = Vec::new();
                srv_codec.encode_ping(ping_pl, &mut wire)?;
                srv_codec.encode_text("ping-after", &mut wire)?;
                ws_send_wire(&mut tcp, &wire)?;
                if let WebSocketMessage::Pong(p) = ws_recv_msg(&mut tcp, &mut dec_codec)?
                    && p == *ping_pl
                {
                    auto_pong_ok = true;
                }
            }

            if has_text {
                if let WebSocketMessage::Text(txt) = ws_recv_msg(&mut tcp, &mut dec_codec)? {
                    let mut wire = Vec::new();
                    srv_codec.encode_text(&format!("echo:{txt}"), &mut wire)?;
                    ws_send_wire(&mut tcp, &wire)?;
                }
            }

            if has_bin {
                if let WebSocketMessage::Binary(bin) = ws_recv_msg(&mut tcp, &mut dec_codec)? {
                    let mut wire = Vec::new();
                    srv_codec.encode_binary(&bin, &mut wire)?;
                    ws_send_wire(&mut tcp, &wire)?;
                }
            }

            if let WebSocketMessage::Close(payload) = ws_recv_msg(&mut tcp, &mut dec_codec)? {
                let mut wire = Vec::new();
                let close_arg = payload.as_ref().map(|(st, r)| (*st, r.as_str()));
                srv_codec.encode_close(close_arg, &mut wire)?;
                ws_send_wire(&mut tcp, &wire)?;
            }

            Ok((recv_hdr, auto_pong_ok))
        })();
        *srv_slot_c.lock() = Some(res);
    });

    let mut opts = ClientWebSocketOptions::new();
    if let Some(ref proto) = subprotocol {
        opts = match opts.with_subprotocol(proto) {
            Ok(v) => v,
            Err(e) => {
                if let Some(h) = server_thread {
                    let _ = h.join();
                }
                return expected_http(&e);
            }
        };
    }
    if let (Some(hn), Some(hv)) = (&custom_header_name, &custom_header_val) {
        opts = match opts.with_header(hn, hv) {
            Ok(v) => v,
            Err(e) => {
                if let Some(h) = server_thread {
                    let _ = h.join();
                }
                return expected_http(&e);
            }
        };
    }

    let uri = format!("ws://127.0.0.1:{port}/ws");
    let cli_res: Result<(Option<String>, Option<String>, Option<Vec<u8>>, bool), String> =
        if is_async {
            block_on(async {
                let mut ws = ClientWebSocket::connect_with_options_async(&uri, &opts)
                    .await
                    .map_err(|e| format!("{e}"))?;
                if server_send_ping.is_some() {
                    match ws.receive_async().await.map_err(|e| format!("{e}"))? {
                        WebSocketMessage::Text(ref t) if t == "ping-after" => {}
                        _ => return Err(String::from("Ping 後メッセージ不一致")),
                    }
                }
                let recv_text = if let Some(ref st) = send_text {
                    ws.send_text_async(st).await.map_err(|e| format!("{e}"))?;
                    match ws.receive_async().await.map_err(|e| format!("{e}"))? {
                        WebSocketMessage::Text(t) => Some(t),
                        _ => return Err(String::from("Text 応答期待失敗")),
                    }
                } else {
                    None
                };
                let recv_bin = if let Some(ref sb) = send_binary {
                    ws.send_binary_async(sb).await.map_err(|e| format!("{e}"))?;
                    match ws.receive_async().await.map_err(|e| format!("{e}"))? {
                        WebSocketMessage::Binary(b) => Some(b),
                        _ => return Err(String::from("Binary 応答期待失敗")),
                    }
                } else {
                    None
                };
                let neg_proto = ws.subprotocol().map(ToString::to_string);
                ws.close_async(WebSocketCloseStatus::NormalClosure, "done")
                    .await
                    .map_err(|e| format!("{e}"))?;
                let closed_ok = ws.state() == WebSocketState::Closed;
                Ok((neg_proto, recv_text, recv_bin, closed_ok))
            })
        } else {
            (|| {
                let mut ws = ClientWebSocket::connect_with_options(&uri, &opts)
                    .map_err(|e| format!("{e}"))?;
                if server_send_ping.is_some() {
                    match ws.receive().map_err(|e| format!("{e}"))? {
                        WebSocketMessage::Text(ref t) if t == "ping-after" => {}
                        _ => return Err(String::from("Ping 後メッセージ不一致")),
                    }
                }
                let recv_text = if let Some(ref st) = send_text {
                    ws.send_text(st).map_err(|e| format!("{e}"))?;
                    match ws.receive().map_err(|e| format!("{e}"))? {
                        WebSocketMessage::Text(t) => Some(t),
                        _ => return Err(String::from("Text 応答期待失敗")),
                    }
                } else {
                    None
                };
                let recv_bin = if let Some(ref sb) = send_binary {
                    ws.send_binary(sb).map_err(|e| format!("{e}"))?;
                    match ws.receive().map_err(|e| format!("{e}"))? {
                        WebSocketMessage::Binary(b) => Some(b),
                        _ => return Err(String::from("Binary 応答期待失敗")),
                    }
                } else {
                    None
                };
                let neg_proto = ws.subprotocol().map(ToString::to_string);
                ws.close(WebSocketCloseStatus::NormalClosure, "done")
                    .map_err(|e| format!("{e}"))?;
                let closed_ok = ws.state() == WebSocketState::Closed;
                Ok((neg_proto, recv_text, recv_bin, closed_ok))
            })()
        };

    let (neg_proto, recv_text, recv_bin, closed_ok) = match cli_res {
        Ok(v) => v,
        Err(msg) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return RpcOutcome::expected_error(&msg);
        }
    };

    let (srv_hdr, auto_pong_ok) =
        match join_result(server_thread, &srv_slot, "WS サーバースレッド異常終了") {
            Ok(v) => v,
            Err(out) => return out,
        };

    RpcOutcome::ok_with(|w| {
        w.write_option(neg_proto.as_ref(), |pw, s| pw.write_str(s.as_str()));
        w.write_option(srv_hdr.as_ref(), |pw, s| pw.write_str(s.as_str()));
        w.write_bool(auto_pong_ok);
        w.write_option(recv_text.as_ref(), |pw, s| pw.write_str(s.as_str()));
        w.write_option(recv_bin.as_ref(), |pw, b| pw.write_bytes(b));
        w.write_bool(closed_ok);
    })
}

fn handle_ws_client_close_handshake(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_async = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => return expected_io(&e),
    };

    let srv_slot: Arc<Mutex<Option<IoResult<(u16, String)>>>> = Arc::new(Mutex::new(None));
    let srv_slot_c = Arc::clone(&srv_slot);
    let server_thread = spawn_thread(move || {
        let res = (|| -> IoResult<(u16, String)> {
            let (mut tcp, _) = listener.accept()?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

            let raw_hdr = read_http_header_block(&mut tcp)?;
            let hdrs = parse_http_headers(&raw_hdr);
            let ws_key = find_header(&hdrs, "Sec-WebSocket-Key").unwrap_or("");
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\n\r\n",
                compute_websocket_accept(ws_key)
            );
            ws_send_wire(&mut tcp, resp.as_bytes())?;

            let srv_codec = WebSocketCodec::new(WebSocketRole::Server);
            let mut dec_codec = WebSocketCodec::new(WebSocketRole::Server);

            if mode == 0 {
                if let WebSocketMessage::Close(Some((st, reason))) =
                    ws_recv_msg(&mut tcp, &mut dec_codec)?
                {
                    let mut wire = Vec::new();
                    srv_codec.encode_close(
                        Some((WebSocketCloseStatus::NormalClosure, "srv-ack")),
                        &mut wire,
                    )?;
                    ws_send_wire(&mut tcp, &wire)?;
                    return Ok((st.as_u16(), reason));
                }
                Ok((0, String::new()))
            } else if mode == 1 {
                let mut wire = Vec::new();
                srv_codec.encode_close(
                    Some((WebSocketCloseStatus::GoingAway, "srv-bye")),
                    &mut wire,
                )?;
                ws_send_wire(&mut tcp, &wire)?;
                if let WebSocketMessage::Close(Some((st, reason))) =
                    ws_recv_msg(&mut tcp, &mut dec_codec)?
                {
                    return Ok((st.as_u16(), reason));
                }
                Ok((0, String::new()))
            } else {
                if let WebSocketMessage::Close(Some((st, reason))) =
                    ws_recv_msg(&mut tcp, &mut dec_codec)?
                {
                    let mut wire = Vec::new();
                    srv_codec.encode_text("tail-msg", &mut wire)?;
                    srv_codec.encode_close(
                        Some((WebSocketCloseStatus::NormalClosure, "srv-tail")),
                        &mut wire,
                    )?;
                    ws_send_wire(&mut tcp, &wire)?;
                    return Ok((st.as_u16(), reason));
                }
                Ok((0, String::new()))
            }
        })();
        *srv_slot_c.lock() = Some(res);
    });

    let uri = format!("ws://127.0.0.1:{port}/ws");
    let cli_res: Result<(bool, Option<u16>, Option<String>, Option<String>), String> = if is_async {
        block_on(async {
            let mut ws = ClientWebSocket::connect_async(&uri)
                .await
                .map_err(|e| format!("{e}"))?;
            let mut tail_text: Option<String> = None;
            if mode == 0 {
                ws.close_async(WebSocketCloseStatus::NormalClosure, "cli-bye")
                    .await
                    .map_err(|e| format!("{e}"))?;
            } else if mode == 1 {
                match ws.receive_async().await.map_err(|e| format!("{e}"))? {
                    WebSocketMessage::Close(_) => {}
                    _ => return Err(String::from("Close 期待失敗")),
                }
                ws.close_async(WebSocketCloseStatus::NormalClosure, "ack")
                    .await
                    .map_err(|e| format!("{e}"))?;
            } else {
                ws.close_output_async(WebSocketCloseStatus::NormalClosure, "half-bye")
                    .await
                    .map_err(|e| format!("{e}"))?;
                loop {
                    match ws.receive_async().await.map_err(|e| format!("{e}"))? {
                        WebSocketMessage::Text(t) => tail_text = Some(t),
                        WebSocketMessage::Close(_) => break,
                        _ => {}
                    }
                }
            }
            let closed_ok = ws.state() == WebSocketState::Closed;
            let st = ws.close_status().map(|s| s.as_u16());
            let desc = ws.close_status_description().map(ToString::to_string);
            Ok((closed_ok, st, desc, tail_text))
        })
    } else {
        (|| {
            let mut ws = ClientWebSocket::connect(&uri).map_err(|e| format!("{e}"))?;
            let mut tail_text: Option<String> = None;
            if mode == 0 {
                ws.close(WebSocketCloseStatus::NormalClosure, "cli-bye")
                    .map_err(|e| format!("{e}"))?;
            } else if mode == 1 {
                match ws.receive().map_err(|e| format!("{e}"))? {
                    WebSocketMessage::Close(_) => {}
                    _ => return Err(String::from("Close 期待失敗")),
                }
                ws.close(WebSocketCloseStatus::NormalClosure, "ack")
                    .map_err(|e| format!("{e}"))?;
            } else {
                ws.close_output(WebSocketCloseStatus::NormalClosure, "half-bye")
                    .map_err(|e| format!("{e}"))?;
                loop {
                    match ws.receive().map_err(|e| format!("{e}"))? {
                        WebSocketMessage::Text(t) => tail_text = Some(t),
                        WebSocketMessage::Close(_) => break,
                        _ => {}
                    }
                }
            }
            let closed_ok = ws.state() == WebSocketState::Closed;
            let st = ws.close_status().map(|s| s.as_u16());
            let desc = ws.close_status_description().map(ToString::to_string);
            Ok((closed_ok, st, desc, tail_text))
        })()
    };

    let (closed_ok, cli_st, cli_desc, tail_text) = match cli_res {
        Ok(v) => v,
        Err(msg) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return RpcOutcome::expected_error(&msg);
        }
    };

    let (srv_code, srv_reason) =
        match join_result(server_thread, &srv_slot, "Close サーバースレッド異常終了") {
            Ok(v) => v,
            Err(out) => return out,
        };

    RpcOutcome::ok_with(|w| {
        w.write_bool(closed_ok);
        w.write_option(cli_st.as_ref(), |pw, v| pw.write_u16(*v));
        w.write_option(cli_desc.as_ref(), |pw, s| pw.write_str(s.as_str()));
        w.write_option(tail_text.as_ref(), |pw, s| pw.write_str(s.as_str()));
        w.write_u16(srv_code);
        w.write_str(&srv_reason);
    })
}

fn handle_ws_client_wss_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let trust_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cert = match TlsCertificate::create_self_signed("CN=localhost") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let ca_pem = match cert.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let srv_cfg = TlsServerConfig::from_certificate(cert);

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => return expected_io(&e),
    };

    let srv_slot: Arc<Mutex<Option<IoResult<()>>>> = Arc::new(Mutex::new(None));
    let srv_slot_c = Arc::clone(&srv_slot);
    let server_thread = spawn_thread(move || {
        let res = (|| -> IoResult<()> {
            let (tcp, _) = listener.accept()?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
            let mut tls = TlsStream::accept(tcp, &srv_cfg)?;

            let raw_hdr = read_http_header_block(&mut tls)?;
            let hdrs = parse_http_headers(&raw_hdr);
            let ws_key = find_header(&hdrs, "Sec-WebSocket-Key").unwrap_or("");
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\n\r\n",
                compute_websocket_accept(ws_key)
            );
            ws_send_wire(&mut tls, resp.as_bytes())?;

            let srv_codec = WebSocketCodec::new(WebSocketRole::Server);
            let mut dec_codec = WebSocketCodec::new(WebSocketRole::Server);
            if let WebSocketMessage::Text(txt) = ws_recv_msg(&mut tls, &mut dec_codec)? {
                let mut wire = Vec::new();
                srv_codec.encode_text(&format!("wss:{txt}"), &mut wire)?;
                ws_send_wire(&mut tls, &wire)?;
            }
            if let WebSocketMessage::Close(payload) = ws_recv_msg(&mut tls, &mut dec_codec)? {
                let mut wire = Vec::new();
                let close_arg = payload.as_ref().map(|(st, r)| (*st, r.as_str()));
                srv_codec.encode_close(close_arg, &mut wire)?;
                ws_send_wire(&mut tls, &wire)?;
            }
            let _ = tls.shutdown_tls();
            Ok(())
        })();
        *srv_slot_c.lock() = Some(res);
    });

    let mut opts = ClientWebSocketOptions::new();
    if trust_mode == 0 {
        let tls_cfg = match TlsClientConfig::new().add_root_certificate_pem(&ca_pem) {
            Ok(v) => v,
            Err(e) => {
                if let Some(h) = server_thread {
                    let _ = h.join();
                }
                return expected_io(&e);
            }
        };
        opts = opts.with_tls_config(tls_cfg);
    } else if trust_mode == 2 {
        opts = opts.danger_accept_invalid_certs(true);
    }

    let uri = format!("wss://localhost:{port}/ws");
    let mut ws = match ClientWebSocket::connect_with_options(&uri, &opts) {
        Ok(v) => v,
        Err(e) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return expected_http(&e);
        }
    };
    if let Err(e) = ws.send_text("wss-ok") {
        if let Some(h) = server_thread {
            let _ = h.join();
        }
        return expected_io(&e);
    }
    let echoed = match ws.receive() {
        Ok(WebSocketMessage::Text(t)) => t,
        Ok(_) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return RpcOutcome::expected_error("Text 応答期待失敗");
        }
        Err(e) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return expected_io(&e);
        }
    };
    if let Err(e) = ws.close(WebSocketCloseStatus::NormalClosure, "bye") {
        if let Some(h) = server_thread {
            let _ = h.join();
        }
        return expected_io(&e);
    }
    let closed_ok = ws.state() == WebSocketState::Closed;

    if let Err(out) = join_result(server_thread, &srv_slot, "WSS サーバースレッド異常終了")
    {
        return out;
    }

    RpcOutcome::ok_with(|w| {
        w.write_str(&echoed);
        w.write_bool(closed_ok);
    })
}

fn handle_ws_client_errors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let subcase = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match subcase {
        0 => match ClientWebSocket::connect("http://127.0.0.1:1/ws") {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => expected_http(&e),
        },
        3 => match ClientWebSocketOptions::new().with_subprotocol("bad proto") {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => expected_http(&e),
        },
        4 => match ClientWebSocketOptions::new().with_header("X-Test", "val\r\nInjected: 1") {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => expected_http(&e),
        },
        1 | 2 | 5 => {
            let listener = match TcpListener::bind("127.0.0.1:0") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let port = match listener.local_addr() {
                Ok(a) => a.port(),
                Err(e) => return expected_io(&e),
            };
            let h = spawn_thread(move || {
                if let Ok((mut tcp, _)) = listener.accept() {
                    let raw = read_http_header_block(&mut tcp).unwrap_or_default();
                    let hdrs = parse_http_headers(&raw);
                    let key = find_header(&hdrs, "Sec-WebSocket-Key").unwrap_or("");
                    if subcase == 1 {
                        let _ = ws_send_wire(
                            &mut tcp,
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                        );
                    } else if subcase == 2 {
                        let _ = ws_send_wire(
                            &mut tcp,
                            b"HTTP/1.1 101 Switching Protocols\r\n\
                              Upgrade: websocket\r\n\
                              Connection: Upgrade\r\n\
                              Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
                        );
                    } else {
                        let ok101 = format!(
                            "HTTP/1.1 101 Switching Protocols\r\n\
                             Upgrade: websocket\r\n\
                             Connection: Upgrade\r\n\
                             Sec-WebSocket-Accept: {}\r\n\r\n",
                            compute_websocket_accept(key)
                        );
                        let _ = ws_send_wire(&mut tcp, ok101.as_bytes());
                    }
                }
            });
            let uri = format!("ws://127.0.0.1:{port}/ws");
            let res = ClientWebSocket::connect(&uri);
            let out = match res {
                Err(e) => expected_http(&e),
                Ok(mut ws) => {
                    if subcase == 5 {
                        match ws.receive() {
                            Err(e) => expected_io(&e),
                            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                        }
                    } else {
                        RpcOutcome::ok_with(|w| w.write_bool(true))
                    }
                }
            };
            if let Some(th) = h {
                let _ = th.join();
            }
            out
        }
        _ => RpcOutcome::expected_error("未知のサブケース"),
    }
}
