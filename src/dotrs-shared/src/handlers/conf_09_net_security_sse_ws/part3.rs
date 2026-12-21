use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Convert;
use dotrs::System::IO::{IoError, IoErrorKind};
use dotrs::System::Net::WebSockets::{
    WebSocketCloseStatus, WebSocketCodec, WebSocketFrameOptions, WebSocketMessage, WebSocketOpcode,
    WebSocketRole, WebSocketState, apply_mask, compute_websocket_accept, generate_websocket_key,
    verify_websocket_accept,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.WebSockets.WebSocketCodec.ComputeAccept",
        handle_ws_compute_accept,
    );
    reg.register(
        "System.Net.WebSockets.WebSocketCodec.ApplyMask",
        handle_ws_apply_mask,
    );
    reg.register(
        "System.Net.WebSockets.WebSocketCodec.DotrsCodecSuite",
        handle_ws_dotrs_codec_suite,
    );
}

fn expected_io(err: &IoError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{err}"))
}

fn handle_ws_compute_accept(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let key = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let accept = compute_websocket_accept(key);
    RpcOutcome::ok_with(|w| w.write_str(&accept))
}

fn handle_ws_apply_mask(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mask_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let Ok(mask_key) = <[u8; 4]>::try_from(mask_bytes) else {
        return RpcOutcome::expected_error("mask_key は 4 バイトである必要があります");
    };

    let mut masked = data.to_vec();
    apply_mask(&mut masked, mask_key);
    let mut unmasked = masked.clone();
    apply_mask(&mut unmasked, mask_key);

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&masked);
        w.write_bytes(&unmasked);
    })
}

fn decode_expect_err(
    role: WebSocketRole,
    opts: WebSocketFrameOptions,
    raw: &[u8],
    expected_kind: IoErrorKind,
) -> bool {
    let mut codec = WebSocketCodec::with_options(role, opts);
    if codec.push_bytes(raw).is_err() {
        return false;
    }
    loop {
        match codec.try_decode_message() {
            Ok(Some(_)) => continue,
            Ok(None) => return false,
            Err(e) => return e.kind() == expected_kind,
        }
    }
}

fn handle_ws_dotrs_codec_suite(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let subcase = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match subcase {
        0 => {
            let key = match generate_websocket_key() {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let decoded_len = Convert::from_base64(&key).map(|b| b.len()).unwrap_or(0);
            let accept = compute_websocket_accept(&key);
            let verified = verify_websocket_accept(&key, &accept)
                && verify_websocket_accept(&format!(" {key} "), &format!(" {accept} "))
                && !verify_websocket_accept(&key, "invalid-accept==");
            let len_ok = key.len() == 24 && key.ends_with("==") && decoded_len == 16;
            RpcOutcome::ok_with(|w| w.write_bool(len_ok && verified))
        }
        1 => {
            let client = WebSocketCodec::new(WebSocketRole::Client);
            let mut wire = Vec::new();
            if let Err(e) = client.encode_text("こんにちは", &mut wire) {
                return expected_io(&e);
            }
            if let Err(e) = client.encode_binary(&[0, 1, 2, 255], &mut wire) {
                return expected_io(&e);
            }
            if let Err(e) = client.encode_ping(b"hb", &mut wire) {
                return expected_io(&e);
            }
            if let Err(e) = client.encode_pong(b"hb", &mut wire) {
                return expected_io(&e);
            }
            if let Err(e) = client.encode_close(None, &mut wire) {
                return expected_io(&e);
            }
            if let Err(e) = client.encode_close(
                Some((WebSocketCloseStatus::NormalClosure, "bye")),
                &mut wire,
            ) {
                return expected_io(&e);
            }

            let mut server = WebSocketCodec::new(WebSocketRole::Server);
            let role_ok =
                client.role() == WebSocketRole::Client && server.role() == WebSocketRole::Server;
            let mut msgs = Vec::new();
            for b in &wire {
                if let Err(e) = server.push_bytes(core::slice::from_ref(b)) {
                    return expected_io(&e);
                }
                while let Ok(Some(m)) = server.try_decode_message() {
                    msgs.push(m);
                }
            }
            let buf_empty = server.buffered_len() == 0;
            let expected = alloc::vec![
                WebSocketMessage::Text(alloc::string::String::from("こんにちは")),
                WebSocketMessage::Binary(alloc::vec![0, 1, 2, 255]),
                WebSocketMessage::Ping(alloc::vec![b'h', b'b']),
                WebSocketMessage::Pong(alloc::vec![b'h', b'b']),
                WebSocketMessage::Close(None),
                WebSocketMessage::Close(Some((
                    WebSocketCloseStatus::NormalClosure,
                    alloc::string::String::from("bye"),
                ))),
            ];
            RpcOutcome::ok_with(|w| w.write_bool(role_ok && buf_empty && msgs == expected))
        }
        2 => {
            let server = WebSocketCodec::new(WebSocketRole::Server);
            let full = "分割テスト🚀OK".as_bytes();
            let mid = full.len() / 2;
            let (Some(first), Some(second)) = (full.get(..mid), full.get(mid..)) else {
                return RpcOutcome::fatal("分割位置計算に失敗しました");
            };

            let mut wire = Vec::new();
            if let Err(e) = server.encode_frame(false, WebSocketOpcode::Text, first, &mut wire) {
                return expected_io(&e);
            }
            if let Err(e) = server.encode_ping(b"mid", &mut wire) {
                return expected_io(&e);
            }
            if let Err(e) =
                server.encode_frame(true, WebSocketOpcode::Continuation, second, &mut wire)
            {
                return expected_io(&e);
            }

            let opts = WebSocketFrameOptions::new();
            let mut client = WebSocketCodec::with_initial_buffer(WebSocketRole::Client, opts, wire);
            let m1 = client.try_decode_message();
            let m2 = client.try_decode_message();
            let m3 = client.try_decode_message();
            let ok = matches!(m1, Ok(Some(WebSocketMessage::Ping(ref p))) if p == b"mid")
                && matches!(m2, Ok(Some(WebSocketMessage::Text(ref t))) if t == "分割テスト🚀OK")
                && matches!(m3, Ok(None))
                && client.buffered_len() == 0;
            RpcOutcome::ok_with(|w| w.write_bool(ok))
        }
        3 => {
            let opts = WebSocketFrameOptions::new()
                .with_max_frame_payload_bytes(8)
                .with_max_message_bytes(10);
            let srv = WebSocketCodec::new(WebSocketRole::Server);
            let mut wire_frame = Vec::new();
            let _ = srv.encode_binary(&[1u8; 9], &mut wire_frame);
            let frame_limit_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &wire_frame,
                IoErrorKind::InvalidData,
            );

            let mut wire_msg = Vec::new();
            let _ = srv.encode_frame(false, WebSocketOpcode::Binary, &[1u8; 6], &mut wire_msg);
            let _ = srv.encode_frame(
                true,
                WebSocketOpcode::Continuation,
                &[2u8; 5],
                &mut wire_msg,
            );
            let msg_limit_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &wire_msg,
                IoErrorKind::InvalidData,
            );

            if !(frame_limit_err && msg_limit_err) {
                return RpcOutcome::fatal("サイズ上限超過が拒否されませんでした");
            }
            RpcOutcome::expected_error("Frame/Message size limit exceeded as expected")
        }
        4 => {
            let opts = WebSocketFrameOptions::new();
            // 1. RSV1=1 (0xC1)
            let rsv_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0xC1, 0x00],
                IoErrorKind::InvalidData,
            );
            // 2. 未定義 opcode 0x3 (0x83)
            let op_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x83, 0x00],
                IoErrorKind::InvalidData,
            );
            // 3. Client ロールでマスク付き受信
            let cli_mask_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x81, 0x80, 0, 0, 0, 0],
                IoErrorKind::InvalidData,
            );
            // 4. Server ロールで未マスク受信
            let srv_nomask_err = decode_expect_err(
                WebSocketRole::Server,
                opts,
                &[0x81, 0x00],
                IoErrorKind::InvalidData,
            );
            // 5. Ping 分割 (fin=false, opcode=0x9)
            let ctrl_frag_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x09, 0x00],
                IoErrorKind::InvalidData,
            );
            // 6. コントロールフレーム 126 バイト長宣言
            let ctrl_big_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x89, 126, 0x00, 126],
                IoErrorKind::InvalidData,
            );
            // 7. 非最小長エンコード (126 で len=5)
            let nonmin_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x82, 126, 0x00, 0x05, 1, 2, 3, 4, 5],
                IoErrorKind::InvalidData,
            );
            // 8. 64bit 長 MSB=1
            let msb_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0],
                IoErrorKind::InvalidData,
            );
            // 9. 孤立 Continuation
            let orphan_cont_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x80, 0x01, b'a'],
                IoErrorKind::InvalidData,
            );
            // 10. フラグメント途中での新規 Text 割り込み
            let interleave_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x01, 0x01, b'a', 0x81, 0x01, b'b'],
                IoErrorKind::InvalidData,
            );
            // 11. 1 バイト長 Close
            let one_byte_close_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x88, 0x01, 0x03],
                IoErrorKind::InvalidData,
            );
            // 12. 無効 Close コード 1005 (0x03, 0xED)
            let bad_close_code_err = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x88, 0x02, 0x03, 0xED],
                IoErrorKind::InvalidData,
            );
            // 13. Text 不正 UTF-8
            let bad_text_utf8 = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x81, 0x02, 0xFF, 0xFE],
                IoErrorKind::InvalidUtf8,
            );
            // 14. Close 理由不正 UTF-8 (code=1000 -> 0x03, 0xE8)
            let bad_close_utf8 = decode_expect_err(
                WebSocketRole::Client,
                opts,
                &[0x88, 0x04, 0x03, 0xE8, 0xFF, 0x80],
                IoErrorKind::InvalidUtf8,
            );

            let all_ok = rsv_err
                && op_err
                && cli_mask_err
                && srv_nomask_err
                && ctrl_frag_err
                && ctrl_big_err
                && nonmin_err
                && msb_err
                && orphan_cont_err
                && interleave_err
                && one_byte_close_err
                && bad_close_code_err
                && bad_text_utf8
                && bad_close_utf8;
            RpcOutcome::ok_with(|w| w.write_bool(all_ok))
        }
        5 => {
            let codec = WebSocketCodec::new(WebSocketRole::Client);
            let mut out = Vec::new();
            let e1 = codec
                .encode_close(Some((WebSocketCloseStatus::Empty, "")), &mut out)
                .map_err(|e| e.kind())
                == Err(IoErrorKind::InvalidInput);
            let e2 = codec
                .encode_close(Some((WebSocketCloseStatus::Custom(1006), "")), &mut out)
                .map_err(|e| e.kind())
                == Err(IoErrorKind::InvalidInput);
            let long_reason = "x".repeat(124);
            let e3 = codec
                .encode_close(
                    Some((WebSocketCloseStatus::NormalClosure, &long_reason)),
                    &mut out,
                )
                .map_err(|e| e.kind())
                == Err(IoErrorKind::InvalidInput);
            let big_ping = [0u8; 126];
            let e4 = codec.encode_ping(&big_ping, &mut out).map_err(|e| e.kind())
                == Err(IoErrorKind::InvalidInput);
            let e5 = codec
                .encode_frame(false, WebSocketOpcode::Ping, b"x", &mut out)
                .map_err(|e| e.kind())
                == Err(IoErrorKind::InvalidInput);
            RpcOutcome::ok_with(|w| w.write_bool(e1 && e2 && e3 && e4 && e5))
        }
        6 => {
            let status_ok = WebSocketCloseStatus::from_u16(1000)
                == WebSocketCloseStatus::NormalClosure
                && WebSocketCloseStatus::from_u16(1001) == WebSocketCloseStatus::GoingAway
                && WebSocketCloseStatus::from_u16(1005) == WebSocketCloseStatus::Empty
                && WebSocketCloseStatus::from_u16(4001) == WebSocketCloseStatus::Custom(4001)
                && WebSocketCloseStatus::NormalClosure.as_u16() == 1000
                && WebSocketCloseStatus::Custom(4001).as_u16() == 4001
                && WebSocketCloseStatus::is_valid_wire_code(1000)
                && WebSocketCloseStatus::is_valid_wire_code(3000)
                && WebSocketCloseStatus::is_valid_wire_code(4999)
                && !WebSocketCloseStatus::is_valid_wire_code(999)
                && !WebSocketCloseStatus::is_valid_wire_code(1005)
                && !WebSocketCloseStatus::is_valid_wire_code(1006)
                && !WebSocketCloseStatus::is_valid_wire_code(5000)
                && WebSocketCloseStatus::NormalClosure.is_valid_on_wire()
                && !WebSocketCloseStatus::Empty.is_valid_on_wire();

            let opcode_ok = WebSocketOpcode::from_u8(0x0) == Some(WebSocketOpcode::Continuation)
                && WebSocketOpcode::from_u8(0x1) == Some(WebSocketOpcode::Text)
                && WebSocketOpcode::from_u8(0x2) == Some(WebSocketOpcode::Binary)
                && WebSocketOpcode::from_u8(0x8) == Some(WebSocketOpcode::Close)
                && WebSocketOpcode::from_u8(0x9) == Some(WebSocketOpcode::Ping)
                && WebSocketOpcode::from_u8(0xA) == Some(WebSocketOpcode::Pong)
                && WebSocketOpcode::from_u8(0x3).is_none()
                && WebSocketOpcode::Text.as_u8() == 0x1
                && WebSocketOpcode::Ping.is_control()
                && !WebSocketOpcode::Binary.is_control();

            let codec = WebSocketCodec::new(WebSocketRole::Client);
            let opts_ok = codec.options() == WebSocketFrameOptions::default();
            let state_ok = WebSocketState::Connecting != WebSocketState::Open
                && WebSocketState::CloseSent != WebSocketState::CloseReceived
                && WebSocketState::Closed != WebSocketState::Aborted;

            RpcOutcome::ok_with(|w| w.write_bool(status_ok && opcode_ok && opts_ok && state_ok))
        }
        _ => RpcOutcome::expected_error("未知のサブケース"),
    }
}
