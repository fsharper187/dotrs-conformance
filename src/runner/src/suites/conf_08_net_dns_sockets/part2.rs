use alloc::format;
use alloc::vec::Vec;

use crate::engine::{CompareMode, SuiteRegistry};

use super::verifiers;

const NS_SOCKETS: &str = "System.Net.Sockets";

fn build_all_256() -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    for b in 0u16..=255u16 {
        out.push(b as u8);
    }
    out
}

fn build_64k_pattern() -> Vec<u8> {
    let mut out = Vec::with_capacity(65_536);
    for i in 0usize..65_536usize {
        out.push(((i.wrapping_mul(97)).wrapping_add(i >> 8) & 0xFF) as u8);
    }
    out
}

/// `System.Net.Sockets` 名前空間の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    // --- TcpListener & Incoming ---
    for (name, use_async, reuse_mode, ttl) in [
        ("default_sync_ttl64", false, -1i32, 64u32),
        ("reuse_false_ttl48", false, 0i32, 48u32),
        ("reuse_true_ttl32", false, 1i32, 32u32),
        ("bind_async_ttl64", true, -1i32, 64u32),
    ] {
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.TcpListener.BindAndLocalAddr",
            name,
            CompareMode::Exact,
            format!("use_async={use_async}, reuse_mode={reuse_mode}, ttl={ttl}"),
            |w| {
                w.write_bool(use_async);
                w.write_i32(reuse_mode);
                w.write_u32(ttl);
            },
        );
    }

    reg.add(
        NS_SOCKETS,
        "System.Net.Sockets.TcpListener.ConflictBind",
        "conflict_bind_exclusive_error",
        CompareMode::Error,
        "同一ポートへの重複バインド (reuse_addr=false)",
        |_| {},
    );

    let all_256 = build_all_256();
    let large_64k = build_64k_pattern();

    for (name, mode, data) in [
        ("accept_sync_hello", 0u8, b"HELLO-TCP".as_slice()),
        ("accept_sync_empty", 0u8, b"".as_slice()),
        ("accept_async_256", 1u8, all_256.as_slice()),
        ("accept_async_64k", 1u8, large_64k.as_slice()),
    ] {
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.TcpListener.AcceptModes",
            name,
            CompareMode::Exact,
            format!("mode={mode}, payload={} bytes", data.len()),
            |w| {
                w.write_u8(mode);
                w.write_bytes(data);
            },
        );
    }

    reg.add_with_verifier(
        NS_SOCKETS,
        "System.Net.Sockets.TcpListener.AcceptModes",
        "incoming_iterator_echo",
        CompareMode::DotrsOnly,
        "mode=2 (Incoming<'_>), payload=14 bytes",
        |w| {
            w.write_u8(2);
            w.write_bytes(b"INCOMING-HELLO");
        },
        verifiers::verify_dotrs_incoming_echo_hello,
    );

    reg.add(
        NS_SOCKETS,
        "System.Net.Sockets.TcpListener.NonblockingWouldBlock",
        "nonblocking_accept_would_block",
        CompareMode::Error,
        "set_nonblocking(true) 時の待機キュー空 accept",
        |_| {},
    );

    reg.add_with_verifier(
        NS_SOCKETS,
        "System.Net.Sockets.TcpListener.NonblockingAndSurvive",
        "nonblocking_toggle_and_accept",
        CompareMode::DotrsOnly,
        "WouldBlock 確認後にブロッキング復帰して接続受理",
        |_| {},
        verifiers::verify_dotrs_bool_true,
    );

    for (name, pre_cancelled) in [
        ("accept_cancel_pre_cancelled_and_survive", true),
        ("accept_cancel_timeout_and_survive", false),
    ] {
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.TcpListener.AcceptCancelAndSurvive",
            name,
            CompareMode::Exact,
            format!("pre_cancelled={pre_cancelled}（中断後も同一リスナー生存）"),
            |w| w.write_bool(pre_cancelled),
        );
    }

    // --- TcpStream & Shutdown ---
    for (suffix, use_async) in [("sync", false), ("async", true)] {
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.TcpStream.EchoAndHalfClose",
            format!("half_close_empty_{suffix}"),
            CompareMode::Exact,
            format!("async={use_async}, 0 bytes, Shutdown::Write"),
            |w| {
                w.write_bool(use_async);
                w.write_bytes(&[]);
            },
        );
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.TcpStream.EchoAndHalfClose",
            format!("half_close_utf8_{suffix}"),
            CompareMode::Exact,
            format!("async={use_async}, UTF-8マルチバイト, Shutdown::Write"),
            |w| {
                w.write_bool(use_async);
                w.write_bytes("日本語TCPテスト🚀\r\nOK".as_bytes());
            },
        );
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.TcpStream.EchoAndHalfClose",
            format!("half_close_all_256_{suffix}"),
            CompareMode::Exact,
            format!("async={use_async}, 0x00..=0xFF 256 bytes"),
            |w| {
                w.write_bool(use_async);
                w.write_bytes(&all_256);
            },
        );
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.TcpStream.EchoAndHalfClose",
            format!("half_close_64kb_{suffix}"),
            CompareMode::Exact,
            format!("async={use_async}, 65536 bytes (64 KiB)"),
            |w| {
                w.write_bool(use_async);
                w.write_bytes(&large_64k);
            },
        );
    }

    reg.add(
        NS_SOCKETS,
        "System.Net.Sockets.TcpStream.ConnectRefused",
        "connect_closed_port_refused",
        CompareMode::Error,
        "未バインド閉鎖ポートへの接続拒否",
        |_| {},
    );

    reg.add(
        NS_SOCKETS,
        "System.Net.Sockets.TcpStream.ReadTimeoutAndZero",
        "read_timeout_60ms_error",
        CompareMode::Error,
        "timeout_ms=60 での読取タイムアウト検出",
        |w| w.write_u32(60),
    );

    reg.add_with_verifier(
        NS_SOCKETS,
        "System.Net.Sockets.TcpStream.ReadTimeoutAndZero",
        "timeout_zero_rejected",
        CompareMode::Changed,
        "timeout_ms=0 (Duration::ZERO 拒否 vs 無期限設定)",
        |w| w.write_u32(0),
        verifiers::verify_timeout_zero_rejected,
    );

    reg.add(
        NS_SOCKETS,
        "System.Net.Sockets.TcpStream.ReadWriteWithToken",
        "rw_with_token_normal",
        CompareMode::Exact,
        "cancel_read=false（通常送受信）",
        |w| w.write_bool(false),
    );
    reg.add(
        NS_SOCKETS,
        "System.Net.Sockets.TcpStream.ReadWriteWithToken",
        "read_with_token_cancelled",
        CompareMode::Exact,
        "cancel_read=true（50ms 後キャンセル中断）",
        |w| w.write_bool(true),
    );

    reg.add_with_verifier(
        NS_SOCKETS,
        "System.Net.Sockets.TcpStream.DotrsExtended",
        "connect_variants_options_peek_clone",
        CompareMode::DotrsOnly,
        "connect_timeout/async/token, nodelay/ttl/keepalive, peek/async, try_clone",
        |_| {},
        verifiers::verify_dotrs_bool_true,
    );

    // --- UdpSocket ---
    for (suffix, use_async) in [("sync", false), ("async", true)] {
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.UdpSocket.SendToRecvFrom",
            format!("send_to_empty_{suffix}"),
            CompareMode::Exact,
            format!("async={use_async}, 0 bytes datagram"),
            |w| {
                w.write_bool(use_async);
                w.write_bytes(&[]);
            },
        );
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.UdpSocket.SendToRecvFrom",
            format!("send_to_utf8_{suffix}"),
            CompareMode::Exact,
            format!("async={use_async}, UTF-8 UDPデータグラム"),
            |w| {
                w.write_bool(use_async);
                w.write_bytes("UDP双方向🚀日本語".as_bytes());
            },
        );
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.UdpSocket.SendToRecvFrom",
            format!("send_to_256_{suffix}"),
            CompareMode::Exact,
            format!("async={use_async}, 0x00..=0xFF 256 bytes"),
            |w| {
                w.write_bool(use_async);
                w.write_bytes(&all_256);
            },
        );

        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.UdpSocket.ConnectedSendRecv",
            format!("connected_utf8_{suffix}"),
            CompareMode::Exact,
            format!("async={use_async}, connect済み send/recv"),
            |w| {
                w.write_bool(use_async);
                w.write_bytes("CONNECTED-UDP🔗".as_bytes());
            },
        );
        reg.add(
            NS_SOCKETS,
            "System.Net.Sockets.UdpSocket.ConnectedSendRecv",
            format!("connected_256_{suffix}"),
            CompareMode::Exact,
            format!("async={use_async}, connect済み 256 bytes"),
            |w| {
                w.write_bool(use_async);
                w.write_bytes(&all_256);
            },
        );
    }

    reg.add(
        NS_SOCKETS,
        "System.Net.Sockets.UdpSocket.TimeoutAndZero",
        "recv_timeout_60ms_error",
        CompareMode::Error,
        "timeout_ms=60 での UDP 受信タイムアウト検出",
        |w| w.write_u32(60),
    );

    reg.add_with_verifier(
        NS_SOCKETS,
        "System.Net.Sockets.UdpSocket.TimeoutAndZero",
        "timeout_zero_rejected",
        CompareMode::Changed,
        "timeout_ms=0 (Duration::ZERO 拒否 vs 無期限設定)",
        |w| w.write_u32(0),
        verifiers::verify_timeout_zero_rejected,
    );

    reg.add_with_verifier(
        NS_SOCKETS,
        "System.Net.Sockets.UdpSocket.DotrsExtended",
        "options_multicast_cancel_and_survive",
        CompareMode::DotrsOnly,
        "bind_async, try_clone, WouldBlock, broadcast/ttl/multicast, tokenキャンセル後再開",
        |_| {},
        verifiers::verify_dotrs_bool_true,
    );

    // --- LocalIpDiscovery ---
    reg.add_with_verifier(
        NS_SOCKETS,
        "System.Net.Sockets.LocalIpDiscovery.LocalIpForLoopback",
        "local_ip_for_loopback",
        CompareMode::DotrsOnly,
        "127.0.0.1:80 および 127.0.0.1:0 の経路解決",
        |_| {},
        verifiers::verify_local_ip_for_loopback,
    );

    reg.add_with_verifier(
        NS_SOCKETS,
        "System.Net.Sockets.LocalIpDiscovery.PrimaryLocalIps",
        "primary_local_ips_no_panic",
        CompareMode::DotrsOnly,
        "primary_local_ip / primary_local_ipv4 / primary_local_ipv6 非パニック・型検証",
        |_| {},
        verifiers::verify_primary_local_ips,
    );
}
