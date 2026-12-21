use alloc::vec::Vec;

use crate::engine::{CompareMode, SuiteRegistry};

use super::{NS_WS, verify_dotrs_expected_error, verify_single_bool_true};

pub fn register(reg: &mut SuiteRegistry) {
    // WebSocketCodec
    reg.add(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.ComputeAccept",
        "rfc6455_vector",
        CompareMode::Exact,
        "RFC 6455 公式 Sec-WebSocket-Accept テストベクタ",
        |w| w.write_str("dGhlIHNhbXBsZSBub25jZQ=="),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.ComputeAccept",
        "rfc6455_vector_with_whitespace",
        CompareMode::Exact,
        "前後空白トリム付き Sec-WebSocket-Accept 計算",
        |w| w.write_str("  dGhlIHNhbXBsZSBub25jZQ==  "),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.ComputeAccept",
        "second_key_vector",
        CompareMode::Exact,
        "別テストベクタ x3JJHMbDL1EzLkh9GBhXDw==",
        |w| w.write_str("x3JJHMbDL1EzLkh9GBhXDw=="),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.ApplyMask",
        "empty_payload",
        CompareMode::Exact,
        "空バイト列への apply_mask 往復",
        |w| {
            w.write_bytes(&[]);
            w.write_bytes(&[0x12, 0x34, 0x56, 0x78]);
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.ApplyMask",
        "unaligned_17_bytes",
        CompareMode::Exact,
        "非4バイト境界 (17 bytes) apply_mask 往復",
        |w| {
            w.write_bytes(b"hello-websocket-!");
            w.write_bytes(&[0xAA, 0x55, 0x0F, 0xF0]);
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.ApplyMask",
        "aligned_4_bytes",
        CompareMode::Exact,
        "4バイト境界 apply_mask 往復",
        |w| {
            w.write_bytes(b"ABCD");
            w.write_bytes(&[0x11, 0x22, 0x33, 0x44]);
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.ApplyMask",
        "zero_mask_key_unchanged",
        CompareMode::Exact,
        "ゼロマスク鍵 [0,0,0,0] で不変",
        |w| {
            w.write_bytes(b"unchanged");
            w.write_bytes(&[0, 0, 0, 0]);
        },
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.DotrsCodecSuite",
        "key_gen_and_verify_accept",
        CompareMode::DotrsOnly,
        "generate_websocket_key / verify_websocket_accept 検証",
        |w| w.write_u8(0),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.DotrsCodecSuite",
        "encode_decode_all_frame_types_one_byte",
        CompareMode::DotrsOnly,
        "全フレーム種別エンコード＆1バイトずつ供給デコード往復",
        |w| w.write_u8(1),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.DotrsCodecSuite",
        "fragmented_utf8_with_ping_interleave_and_initial_buf",
        CompareMode::DotrsOnly,
        "UTF-8途中分割フラグメント＋Ping割り込み＋with_initial_buffer",
        |w| w.write_u8(2),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.DotrsCodecSuite",
        "frame_and_message_size_limits_exceeded",
        CompareMode::DotrsOnly,
        "WebSocketFrameOptions 最大フレーム/メッセージサイズ超過拒否",
        |w| w.write_u8(3),
        verify_dotrs_expected_error,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.DotrsCodecSuite",
        "malformed_frames_and_invalid_utf8_rejected",
        CompareMode::DotrsOnly,
        "RSV/不正opcode/ロールマスク違反/非最小長/MSB1/不正UTF-8全14種拒否",
        |w| w.write_u8(4),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.DotrsCodecSuite",
        "invalid_encode_inputs_rejected",
        CompareMode::DotrsOnly,
        "無効Closeコード/124B超理由/126B超Pingエンコード拒否",
        |w| w.write_u8(5),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.WebSocketCodec.DotrsCodecSuite",
        "close_status_opcode_options_state_types",
        CompareMode::DotrsOnly,
        "WebSocketCloseStatus / WebSocketOpcode / WebSocketState 補助型検証",
        |w| w.write_u8(6),
        verify_single_bool_true,
    );

    // ClientWebSocket
    let mut bin_20k = Vec::with_capacity(20_000);
    for idx in 0usize..20_000usize {
        bin_20k.push(((idx.wrapping_mul(73)) & 0xFF) as u8);
    }

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.RoundTrip",
        "sync_text_binary_utf8_and_20kb",
        CompareMode::Exact,
        "同期 Text(日本語UTF-8)＋Binary(20 KiB) 送受信往復",
        |w| {
            w.write_bool(false);
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Some(&"同期WebSocket🚀日本語"), |pw, s| {
                pw.write_str(s)
            });
            w.write_option(Some(&bin_20k), |pw, b| pw.write_bytes(b));
            w.write_option(Option::<&Vec<u8>>::None.as_ref().copied(), |pw, b| {
                pw.write_bytes(b)
            });
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.RoundTrip",
        "async_text_binary_utf8_and_20kb",
        CompareMode::Exact,
        "非同期 Text(日本語UTF-8)＋Binary(20 KiB) 送受信往復",
        |w| {
            w.write_bool(true);
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Some(&"非同期WebSocket✨"), |pw, s| pw.write_str(s));
            w.write_option(Some(&bin_20k), |pw, b| pw.write_bytes(b));
            w.write_option(Option::<&Vec<u8>>::None.as_ref().copied(), |pw, b| {
                pw.write_bytes(b)
            });
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.RoundTrip",
        "sync_empty_text_and_empty_binary",
        CompareMode::Exact,
        "空Text＋空Binary境界送受信往復",
        |w| {
            let empty_bin: Vec<u8> = Vec::new();
            w.write_bool(false);
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Some(&""), |pw, s| pw.write_str(s));
            w.write_option(Some(&empty_bin), |pw, b| pw.write_bytes(b));
            w.write_option(Option::<&Vec<u8>>::None.as_ref().copied(), |pw, b| {
                pw.write_bytes(b)
            });
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.RoundTrip",
        "sync_subprotocol_and_custom_header",
        CompareMode::Exact,
        "サブプロトコル chat.v1 交渉＋カスタムヘッダ X-Conf-Id 送信",
        |w| {
            w.write_bool(false);
            w.write_option(Some(&"chat.v1"), |pw, s| pw.write_str(s));
            w.write_option(Some(&"X-Conf-Id"), |pw, s| pw.write_str(s));
            w.write_option(Some(&"unit09"), |pw, s| pw.write_str(s));
            w.write_option(Some(&"proto-ok"), |pw, s| pw.write_str(s));
            w.write_option(Option::<&Vec<u8>>::None.as_ref().copied(), |pw, b| {
                pw.write_bytes(b)
            });
            w.write_option(Option::<&Vec<u8>>::None.as_ref().copied(), |pw, b| {
                pw.write_bytes(b)
            });
        },
    );

    let ping_pl = b"ping-hb".to_vec();
    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.RoundTrip",
        "sync_server_ping_auto_pong_and_text",
        CompareMode::Exact,
        "同期 Ping 受信時自動 Pong 応答＋後続 Text 受信",
        |w| {
            w.write_bool(false);
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Some(&"after-ping"), |pw, s| pw.write_str(s));
            w.write_option(Option::<&Vec<u8>>::None.as_ref().copied(), |pw, b| {
                pw.write_bytes(b)
            });
            w.write_option(Some(&ping_pl), |pw, b| pw.write_bytes(b));
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.RoundTrip",
        "async_server_ping_auto_pong_and_text",
        CompareMode::Exact,
        "非同期 Ping 受信時自動 Pong 応答＋後続 Text 受信",
        |w| {
            w.write_bool(true);
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Option::<&str>::None.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(Some(&"after-ping-async"), |pw, s| pw.write_str(s));
            w.write_option(Option::<&Vec<u8>>::None.as_ref().copied(), |pw, b| {
                pw.write_bytes(b)
            });
            w.write_option(Some(&ping_pl), |pw, b| pw.write_bytes(b));
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.CloseHandshake",
        "sync_client_initiated_close",
        CompareMode::Exact,
        "同期 クライアント主導 Close ハンドシェイク",
        |w| {
            w.write_u8(0);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.CloseHandshake",
        "async_client_initiated_close",
        CompareMode::Exact,
        "非同期 クライアント主導 Close ハンドシェイク",
        |w| {
            w.write_u8(0);
            w.write_bool(true);
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.CloseHandshake",
        "sync_server_initiated_close",
        CompareMode::Exact,
        "同期 サーバー先行 Close(1001 GoingAway) 応答",
        |w| {
            w.write_u8(1);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.CloseHandshake",
        "async_server_initiated_close",
        CompareMode::Exact,
        "非同期 サーバー先行 Close(1001 GoingAway) 応答",
        |w| {
            w.write_u8(1);
            w.write_bool(true);
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.CloseHandshake",
        "sync_half_close_output_and_drain",
        CompareMode::Exact,
        "同期 ハーフクローズ close_output 後の残余メッセージ受信と Close 完了",
        |w| {
            w.write_u8(2);
            w.write_bool(false);
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.CloseHandshake",
        "async_half_close_output_and_drain",
        CompareMode::Exact,
        "非同期 ハーフクローズ close_output_async 後の残余受信と Close 完了",
        |w| {
            w.write_u8(2);
            w.write_bool(true);
        },
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.WssRoundTrip",
        "wss_custom_ca_succeeds",
        CompareMode::Exact,
        "wss:// ローカル TLS WebSocket サーバー接続 (カスタム CA 検証成功)",
        |w| w.write_u8(0),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.WssRoundTrip",
        "wss_untrusted_cert_rejected",
        CompareMode::Error,
        "wss:// 未信頼自己署名証明書拒否",
        |w| w.write_u8(1),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.WssRoundTrip",
        "wss_danger_accept_invalid_certs",
        CompareMode::Exact,
        "wss:// danger_accept_invalid_certs(true) で接続成功",
        |w| w.write_u8(2),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.Errors",
        "invalid_scheme_uri_rejected",
        CompareMode::Error,
        "ws/wss 以外スキーム http:// 拒否",
        |w| w.write_u8(0),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.Errors",
        "non_101_http_404_rejected",
        CompareMode::Error,
        "HTTP 404 Not Found 応答による Upgrade 拒否",
        |w| w.write_u8(1),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.Errors",
        "invalid_sec_websocket_accept_rejected",
        CompareMode::Error,
        "不正 Sec-WebSocket-Accept 応答拒否",
        |w| w.write_u8(2),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.Errors",
        "invalid_subprotocol_rejected",
        CompareMode::Error,
        "空白含み無効サブプロトコル拒否",
        |w| w.write_u8(3),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.Errors",
        "header_crlf_injection_rejected",
        CompareMode::Error,
        "ヘッダ値 CRLF インジェクション拒否",
        |w| w.write_u8(4),
    );

    reg.add(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.Errors",
        "unexpected_eof_before_close_rejected",
        CompareMode::Error,
        "Close フレーム受信前の TCP 切断 (UnexpectedEof) 拒否",
        |w| w.write_u8(5),
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.DotrsFeatures",
        "manual_ping_pong_sync_and_async",
        CompareMode::DotrsOnly,
        "with_auto_pong(false) / send_ping / send_pong 同期＆非同期検証",
        |w| w.write_u8(0),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.DotrsFeatures",
        "response_headers_and_default_connect",
        CompareMode::DotrsOnly,
        "response_headers() による 101 応答ヘッダ取得検証",
        |w| w.write_u8(1),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.DotrsFeatures",
        "reserved_headers_rejected_and_subproto_dedup",
        CompareMode::DotrsOnly,
        "予約ヘッダ上書き拒否とサブプロトコル重複排除検証",
        |w| w.write_u8(2),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.DotrsFeatures",
        "zero_connect_timeout_rejected",
        CompareMode::DotrsOnly,
        "Duration::ZERO 接続タイムアウト即時拒否",
        |w| w.write_u8(3),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.DotrsFeatures",
        "cancellation_token_connect_receive_send_close",
        CompareMode::DotrsOnly,
        "CancellationToken による接続/受信キャンセルとトークン付送受信/クローズ",
        |w| w.write_u8(4),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_WS,
        "System.Net.WebSockets.ClientWebSocket.DotrsFeatures",
        "frame_size_limit_aborts_connection",
        CompareMode::DotrsOnly,
        "WebSocketFrameOptions 超過による Aborted 遷移と NotConnected 拒否",
        |w| w.write_u8(5),
        verify_single_bool_true,
    );
}
