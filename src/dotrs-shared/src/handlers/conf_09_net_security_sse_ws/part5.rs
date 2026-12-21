use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;
use dotrs::System::IO::{IoError, IoErrorKind, IoResult, Read};
use dotrs::System::Net::Http::HttpError;
use dotrs::System::Net::Sockets::TcpListener;
use dotrs::System::Net::WebSockets::{
    ClientWebSocket, ClientWebSocketOptions, WebSocketCloseStatus, WebSocketCodec,
    WebSocketFrameOptions, WebSocketMessage, WebSocketRole, WebSocketState,
    compute_websocket_accept,
};
use dotrs::System::Threading::{CancellationTokenSource, Mutex, block_on, spawn_thread};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

use super::part4::{
    expected_http, expected_io, find_header, join_result, parse_http_headers,
    read_http_header_block, ws_recv_msg, ws_send_wire,
};

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.WebSockets.ClientWebSocket.DotrsFeatures",
        handle_ws_client_dotrs_features,
    );
}

fn handle_ws_client_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let subcase = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match subcase {
        0 => {
            let listener = match TcpListener::bind("127.0.0.1:0") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let port = match listener.local_addr() {
                Ok(a) => a.port(),
                Err(e) => return expected_io(&e),
            };
            let srv_slot: Arc<Mutex<Option<IoResult<bool>>>> = Arc::new(Mutex::new(None));
            let srv_slot_c = Arc::clone(&srv_slot);
            let h = spawn_thread(move || {
                let res = (|| -> IoResult<bool> {
                    let (mut tcp, _) = listener.accept()?;
                    let raw = read_http_header_block(&mut tcp)?;
                    let hdrs = parse_http_headers(&raw);
                    let key = find_header(&hdrs, "Sec-WebSocket-Key").unwrap_or("");
                    let ok101 = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {}\r\n\r\n",
                        compute_websocket_accept(key)
                    );
                    ws_send_wire(&mut tcp, ok101.as_bytes())?;
                    let srv = WebSocketCodec::new(WebSocketRole::Server);
                    let mut dec = WebSocketCodec::new(WebSocketRole::Server);

                    let mut w1 = Vec::new();
                    srv.encode_ping(b"manual", &mut w1)?;
                    ws_send_wire(&mut tcp, &w1)?;
                    let pong_ok = matches!(
                        ws_recv_msg(&mut tcp, &mut dec)?,
                        WebSocketMessage::Pong(p) if p == b"manual"
                    );

                    let ping1_ok = match ws_recv_msg(&mut tcp, &mut dec)? {
                        WebSocketMessage::Ping(p) if p == b"cli-p" => {
                            let mut wp = Vec::new();
                            srv.encode_pong(&p, &mut wp)?;
                            ws_send_wire(&mut tcp, &wp)?;
                            true
                        }
                        _ => false,
                    };
                    let ping2_ok = match ws_recv_msg(&mut tcp, &mut dec)? {
                        WebSocketMessage::Ping(p) if p == b"cli-a" => {
                            let mut wp = Vec::new();
                            srv.encode_pong(&p, &mut wp)?;
                            ws_send_wire(&mut tcp, &wp)?;
                            true
                        }
                        _ => false,
                    };
                    if let WebSocketMessage::Close(_) = ws_recv_msg(&mut tcp, &mut dec)? {
                        let mut wc = Vec::new();
                        srv.encode_close(
                            Some((WebSocketCloseStatus::NormalClosure, "ok")),
                            &mut wc,
                        )?;
                        ws_send_wire(&mut tcp, &wc)?;
                    }
                    Ok(pong_ok && ping1_ok && ping2_ok)
                })();
                *srv_slot_c.lock() = Some(res);
            });

            let opts = ClientWebSocketOptions::new().with_auto_pong(false);
            let uri = format!("ws://127.0.0.1:{port}/ws");
            let mut ws = match ClientWebSocket::connect_with_options(&uri, &opts) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(th) = h {
                        let _ = th.join();
                    }
                    return expected_http(&e);
                }
            };
            let got_ping =
                matches!(ws.receive(), Ok(WebSocketMessage::Ping(ref p)) if p == b"manual");
            let sent_pong = ws.send_pong(b"manual").is_ok();
            let sent_ping = ws.send_ping(b"cli-p").is_ok();
            let got_pong1 =
                matches!(ws.receive(), Ok(WebSocketMessage::Pong(ref p)) if p == b"cli-p");
            let async_ok = block_on(async {
                ws.send_ping_async(b"cli-a").await?;
                let got_pong2 = matches!(
                    ws.receive_async().await?,
                    WebSocketMessage::Pong(ref p) if p == b"cli-a"
                );
                ws.send_pong_async(b"noop").await?;
                Ok::<bool, IoError>(got_pong2)
            })
            .unwrap_or(false);
            let _ = ws.close(WebSocketCloseStatus::NormalClosure, "bye");
            let srv_ok = join_result(h, &srv_slot, "手動Ping/Pongサーバー終了").unwrap_or(false);
            RpcOutcome::ok_with(|w| {
                w.write_bool(got_ping && sent_pong && sent_ping && got_pong1 && async_ok && srv_ok)
            })
        }
        1 => {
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
                    let ok101 = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {}\r\n\
                         X-Server-Tag: dotrs-ws-srv\r\n\r\n",
                        compute_websocket_accept(key)
                    );
                    let _ = ws_send_wire(&mut tcp, ok101.as_bytes());
                    let srv = WebSocketCodec::new(WebSocketRole::Server);
                    let mut dec = WebSocketCodec::new(WebSocketRole::Server);
                    if let Ok(WebSocketMessage::Close(_)) = ws_recv_msg(&mut tcp, &mut dec) {
                        let mut wc = Vec::new();
                        let _ = srv.encode_close(None, &mut wc);
                        let _ = ws_send_wire(&mut tcp, &wc);
                    }
                }
            });
            let uri = format!("ws://127.0.0.1:{port}/ws");
            let mut ws = match ClientWebSocket::connect(&uri) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(th) = h {
                        let _ = th.join();
                    }
                    return expected_http(&e);
                }
            };
            let hdr_ok = ws.response_headers().get("X-Server-Tag") == Some("dotrs-ws-srv");
            let _ = ws.close(WebSocketCloseStatus::Empty, "");
            if let Some(th) = h {
                let _ = th.join();
            }
            RpcOutcome::ok_with(|w| w.write_bool(hdr_ok))
        }
        2 => {
            let reserved = [
                "Host",
                "Upgrade",
                "Connection",
                "Sec-WebSocket-Key",
                "Sec-WebSocket-Version",
                "Sec-WebSocket-Protocol",
            ];
            let all_rejected = reserved.iter().all(|name| {
                matches!(
                    ClientWebSocketOptions::new().with_header(name, "v"),
                    Err(HttpError::InvalidHeader(_))
                )
            });
            let mut opts = ClientWebSocketOptions::new();
            let dedup_ok = opts.add_subprotocol("p1").is_ok()
                && opts.add_subprotocol("p1").is_ok()
                && opts.set_header("X-Custom", "1").is_ok();
            RpcOutcome::ok_with(|w| w.write_bool(all_rejected && dedup_ok))
        }
        3 => {
            let opts = ClientWebSocketOptions::new().with_connect_timeout(Some(Duration::ZERO));
            let timed_out =
                match ClientWebSocket::connect_with_options("ws://127.0.0.1:1/ws", &opts) {
                    Err(ref e) => e.is_timeout(),
                    Ok(_) => false,
                };
            RpcOutcome::ok_with(|w| w.write_bool(timed_out))
        }
        4 => {
            let cts_pre = CancellationTokenSource::new();
            cts_pre.cancel();
            let pre_tok = cts_pre.token();
            let pre_canceled = block_on(async {
                ClientWebSocket::connect_with_token_async(
                    "ws://127.0.0.1:1/ws",
                    &ClientWebSocketOptions::new(),
                    &pre_tok,
                )
                .await
            })
            .err()
            .map(|e| e.is_canceled())
            .unwrap_or(false);

            let listener = match TcpListener::bind("127.0.0.1:0") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let port = match listener.local_addr() {
                Ok(a) => a.port(),
                Err(e) => return expected_io(&e),
            };
            let h1 = spawn_thread(move || {
                if let Ok((mut tcp, _)) = listener.accept() {
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let raw = read_http_header_block(&mut tcp).unwrap_or_default();
                    let hdrs = parse_http_headers(&raw);
                    let key = find_header(&hdrs, "Sec-WebSocket-Key").unwrap_or("");
                    let ok101 = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {}\r\n\r\n",
                        compute_websocket_accept(key)
                    );
                    let _ = ws_send_wire(&mut tcp, ok101.as_bytes());
                    let mut drain = [0u8; 64];
                    let _ = tcp.read(&mut drain);
                }
            });
            let uri = format!("ws://127.0.0.1:{port}/ws");
            let recv_canceled = block_on(async {
                let mut ws = ClientWebSocket::connect_async(&uri).await.ok()?;
                let cts = CancellationTokenSource::new();
                cts.cancel_after_ms(50);
                let tok = cts.token();
                let err_ok = matches!(
                    ws.receive_with_token_async(&tok).await,
                    Err(ref e) if e.kind() == IoErrorKind::OperationCanceled
                );
                let aborted_ok = ws.state() == WebSocketState::Aborted;
                Some(err_ok && aborted_ok)
            })
            .unwrap_or(false);
            if let Some(th) = h1 {
                let _ = th.join();
            }

            let listener2 = match TcpListener::bind("127.0.0.1:0") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let port2 = match listener2.local_addr() {
                Ok(a) => a.port(),
                Err(e) => return expected_io(&e),
            };
            let h2 = spawn_thread(move || {
                if let Ok((mut tcp, _)) = listener2.accept() {
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let raw = read_http_header_block(&mut tcp).unwrap_or_default();
                    let hdrs = parse_http_headers(&raw);
                    let key = find_header(&hdrs, "Sec-WebSocket-Key").unwrap_or("");
                    let ok101 = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {}\r\n\r\n",
                        compute_websocket_accept(key)
                    );
                    let _ = ws_send_wire(&mut tcp, ok101.as_bytes());
                    let srv = WebSocketCodec::new(WebSocketRole::Server);
                    let mut dec = WebSocketCodec::new(WebSocketRole::Server);
                    let _ = ws_recv_msg(&mut tcp, &mut dec);
                    let _ = ws_recv_msg(&mut tcp, &mut dec);
                    if let Ok(WebSocketMessage::Close(_)) = ws_recv_msg(&mut tcp, &mut dec) {
                        let mut wc = Vec::new();
                        let _ = srv.encode_close(
                            Some((WebSocketCloseStatus::NormalClosure, "ok")),
                            &mut wc,
                        );
                        let _ = ws_send_wire(&mut tcp, &wc);
                    }
                }
            });
            let uri2 = format!("ws://127.0.0.1:{port2}/ws");
            let token_ops_ok = block_on(async {
                let cts = CancellationTokenSource::new();
                let tok = cts.token();
                let mut ws = ClientWebSocket::connect_with_token_async(
                    &uri2,
                    &ClientWebSocketOptions::new(),
                    &tok,
                )
                .await
                .ok()?;
                ws.send_text_with_token_async("tok-txt", &tok).await.ok()?;
                ws.send_binary_with_token_async(b"tok-bin", &tok)
                    .await
                    .ok()?;
                ws.close_with_token_async(WebSocketCloseStatus::NormalClosure, "ok", &tok)
                    .await
                    .ok()?;
                Some(ws.state() == WebSocketState::Closed)
            })
            .unwrap_or(false);
            if let Some(th) = h2 {
                let _ = th.join();
            }

            RpcOutcome::ok_with(|w| w.write_bool(pre_canceled && recv_canceled && token_ops_ok))
        }
        5 => {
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
                    let ok101 = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {}\r\n\r\n",
                        compute_websocket_accept(key)
                    );
                    let _ = ws_send_wire(&mut tcp, ok101.as_bytes());
                    let srv = WebSocketCodec::new(WebSocketRole::Server);
                    let mut wire = Vec::new();
                    let _ = srv.encode_text("0123456789ABCDEF", &mut wire);
                    let _ = ws_send_wire(&mut tcp, &wire);
                }
            });
            let fopts = WebSocketFrameOptions::new()
                .with_max_frame_payload_bytes(8)
                .with_max_message_bytes(8);
            let opts = ClientWebSocketOptions::new().with_frame_options(fopts);
            let uri = format!("ws://127.0.0.1:{port}/ws");
            let mut ws = match ClientWebSocket::connect_with_options(&uri, &opts) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(th) = h {
                        let _ = th.join();
                    }
                    return expected_http(&e);
                }
            };
            let recv_err =
                matches!(ws.receive(), Err(ref e) if e.kind() == IoErrorKind::InvalidData);
            let aborted = ws.state() == WebSocketState::Aborted;
            let send_after =
                matches!(ws.send_text("x"), Err(ref e) if e.kind() == IoErrorKind::NotConnected);
            if let Some(th) = h {
                let _ = th.join();
            }
            RpcOutcome::ok_with(|w| w.write_bool(recv_err && aborted && send_after))
        }
        _ => RpcOutcome::expected_error("未知のサブケース"),
    }
}
