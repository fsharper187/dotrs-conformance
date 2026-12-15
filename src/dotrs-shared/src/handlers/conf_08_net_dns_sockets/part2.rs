use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;
use dotrs::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, Read, Write};
use dotrs::System::Net::Sockets::{
    Incoming, Shutdown, TcpListener, TcpStream, UdpSocket, local_ip_for, primary_local_ip,
    primary_local_ipv4, primary_local_ipv6,
};
use dotrs::System::Net::{IpAddr, Ipv4Addr, SocketAddr};
use dotrs::System::Threading::{CancellationTokenSource, Mutex, block_on, spawn_thread};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.Net.Sockets` 名前空間の適合テストハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Net.Sockets.TcpListener.BindAndLocalAddr", handle_tcp_listener_bind);
    reg.register("System.Net.Sockets.TcpListener.ConflictBind", handle_tcp_listener_conflict);
    reg.register("System.Net.Sockets.TcpListener.AcceptModes", handle_tcp_listener_accept_modes);
    reg.register("System.Net.Sockets.TcpListener.NonblockingWouldBlock", handle_tcp_listener_would_block);
    reg.register("System.Net.Sockets.TcpListener.NonblockingAndSurvive", handle_tcp_listener_nonblock_survive);
    reg.register("System.Net.Sockets.TcpListener.AcceptCancelAndSurvive", handle_tcp_listener_accept_cancel);
    reg.register("System.Net.Sockets.TcpStream.EchoAndHalfClose", handle_tcp_stream_echo_half_close);
    reg.register("System.Net.Sockets.TcpStream.ConnectRefused", handle_tcp_stream_connect_refused);
    reg.register("System.Net.Sockets.TcpStream.ReadTimeoutAndZero", handle_tcp_stream_read_timeout);
    reg.register("System.Net.Sockets.TcpStream.ReadWriteWithToken", handle_tcp_stream_rw_token);
    reg.register("System.Net.Sockets.TcpStream.DotrsExtended", handle_tcp_stream_dotrs_extended);
    reg.register("System.Net.Sockets.UdpSocket.SendToRecvFrom", handle_udp_send_to_recv_from);
    reg.register("System.Net.Sockets.UdpSocket.ConnectedSendRecv", handle_udp_connected_send_recv);
    reg.register("System.Net.Sockets.UdpSocket.TimeoutAndZero", handle_udp_timeout_and_zero);
    reg.register("System.Net.Sockets.UdpSocket.DotrsExtended", handle_udp_dotrs_extended);
    reg.register("System.Net.Sockets.LocalIpDiscovery.LocalIpForLoopback", handle_local_ip_for_loopback);
    reg.register("System.Net.Sockets.LocalIpDiscovery.PrimaryLocalIps", handle_primary_local_ips);
}

fn io_err_outcome(err: &IoError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{:?}: {err}", err.kind()))
}

fn handle_tcp_listener_bind(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let use_async = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let reuse_mode = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ttl = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener_res = match reuse_mode {
        0 => TcpListener::bind_with_reuse_addr("127.0.0.1:0", false),
        1 => TcpListener::bind_with_reuse_addr("127.0.0.1:0", true),
        _ => {
            if use_async {
                block_on(TcpListener::bind_async("127.0.0.1:0"))
            } else {
                TcpListener::bind("127.0.0.1:0")
            }
        }
    };
    let listener = match listener_res {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };

    if let Err(e) = listener.set_ttl(ttl) {
        return io_err_outcome(&e);
    }
    let got_ttl = match listener.ttl() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let addr = match listener.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let cloned = match listener.try_clone() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let cloned_addr = match cloned.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST));
        w.write_bool(addr.port() > 0);
        w.write_bool(got_ttl == ttl);
        w.write_bool(cloned_addr == addr);
    })
}

fn handle_tcp_listener_conflict(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let l1 = match TcpListener::bind_with_reuse_addr("127.0.0.1:0", false) {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let addr = match l1.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    match TcpListener::bind_with_reuse_addr(addr, false) {
        Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_tcp_listener_accept_modes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let payload = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let addr = match listener.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };

    let client_slot: Arc<Mutex<Option<Result<(SocketAddr, Vec<u8>), IoError>>>> =
        Arc::new(Mutex::new(None));
    let client_slot_bg = Arc::clone(&client_slot);
    let Some(client_thread) = spawn_thread(move || {
        let res = (|| -> Result<(SocketAddr, Vec<u8>), IoError> {
            let mut client = TcpStream::connect(addr)?;
            client.set_read_timeout(Some(Duration::from_secs(3)))?;
            client.set_write_timeout(Some(Duration::from_secs(3)))?;
            let local = client.local_addr()?;
            if !payload.is_empty() {
                client.write_all(&payload)?;
            }
            client.shutdown(Shutdown::Write)?;
            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed)?;
            Ok((local, echoed))
        })();
        let mut guard = client_slot_bg.lock();
        *guard = Some(res);
    }) else {
        return RpcOutcome::expected_error("クライアントスレッド起動失敗");
    };

    let accept_res: Result<(TcpStream, Option<SocketAddr>), IoError> = match mode {
        1 => block_on(listener.accept_async()).map(|(s, p)| (s, Some(p))),
        2 => {
            let mut inc: Incoming<'_> = listener.incoming();
            match inc.next() {
                Some(Ok(s)) => Ok((s, None)),
                Some(Err(e)) => Err(e),
                None => Err(IoError::new(IoErrorKind::UnexpectedEof, "incoming 終端")),
            }
        }
        _ => listener.accept().map(|(s, p)| (s, Some(p))),
    };

    let (mut srv, peer_opt) = match accept_res {
        Ok(v) => v,
        Err(e) => {
            let _ = client_thread.join();
            return io_err_outcome(&e);
        }
    };

    let srv_res: Result<(), IoError> = (|| {
        srv.set_read_timeout(Some(Duration::from_secs(3)))?;
        srv.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut received = Vec::new();
        srv.read_to_end(&mut received)?;
        if !received.is_empty() {
            srv.write_all(&received)?;
        }
        srv.shutdown(Shutdown::Write)?;
        Ok(())
    })();

    let joined = client_thread.join();
    if let Err(e) = srv_res {
        return io_err_outcome(&e);
    }
    if !joined {
        return RpcOutcome::expected_error("クライアントスレッド join 失敗");
    }

    let client_res = client_slot.lock().take();
    match client_res {
        Some(Ok((client_local, echoed))) => {
            let peer_matched = match peer_opt {
                Some(peer) => peer == client_local,
                None => true,
            };
            RpcOutcome::ok_with(|w| {
                w.write_bool(peer_matched);
                w.write_bytes(&echoed);
            })
        }
        Some(Err(e)) => io_err_outcome(&e),
        None => RpcOutcome::expected_error("クライアント結果未格納"),
    }
}

fn handle_tcp_listener_would_block(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    if let Err(e) = listener.set_nonblocking(true) {
        return io_err_outcome(&e);
    }
    match listener.accept() {
        Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(false)),
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_tcp_listener_nonblock_survive(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let addr = match listener.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    if let Err(e) = listener.set_nonblocking(true) {
        return io_err_outcome(&e);
    }
    let would_block = matches!(listener.accept(), Err(ref e) if e.kind() == IoErrorKind::WouldBlock);
    if let Err(e) = listener.set_nonblocking(false) {
        return io_err_outcome(&e);
    }

    let Some(client_thread) = spawn_thread(move || {
        if let Ok(mut c) = TcpStream::connect(addr) {
            let _ = c.write_all(b"NB");
            let _ = c.shutdown(Shutdown::Write);
        }
    }) else {
        return RpcOutcome::expected_error("スレッド起動失敗");
    };

    let res = listener.accept();
    let _ = client_thread.join();
    match res {
        Ok((mut srv, _)) => {
            let mut buf = [0u8; 2];
            let read_ok = srv.read_exact(&mut buf).is_ok() && &buf == b"NB";
            RpcOutcome::ok_with(|w| w.write_bool(would_block && read_ok))
        }
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_tcp_listener_accept_cancel(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pre_cancelled = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let addr = match listener.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };

    let cts = CancellationTokenSource::new();
    let token = cts.token();
    if pre_cancelled {
        cts.cancel();
    } else {
        cts.cancel_after_ms(50);
    }

    let was_canceled = matches!(
        block_on(listener.accept_with_token_async(&token)),
        Err(ref e) if e.kind() == IoErrorKind::OperationCanceled
    );
    if !was_canceled {
        return RpcOutcome::expected_error("accept_with_token_async がキャンセルされませんでした");
    }

    let client_slot: Arc<Mutex<Option<Result<Vec<u8>, IoError>>>> = Arc::new(Mutex::new(None));
    let client_slot_bg = Arc::clone(&client_slot);
    let Some(client_thread) = spawn_thread(move || {
        let res = (|| -> Result<Vec<u8>, IoError> {
            let mut c = TcpStream::connect(addr)?;
            c.set_read_timeout(Some(Duration::from_secs(3)))?;
            c.set_write_timeout(Some(Duration::from_secs(3)))?;
            c.write_all(b"ALIVE")?;
            c.shutdown(Shutdown::Write)?;
            let mut out = Vec::new();
            c.read_to_end(&mut out)?;
            Ok(out)
        })();
        let mut guard = client_slot_bg.lock();
        *guard = Some(res);
    }) else {
        return RpcOutcome::expected_error("クライアントスレッド起動失敗");
    };

    let accept_after = block_on(listener.accept_async());
    let srv_res: Result<(), IoError> = match accept_after {
        Ok((mut srv, _)) => (|| {
            srv.set_read_timeout(Some(Duration::from_secs(3)))?;
            srv.set_write_timeout(Some(Duration::from_secs(3)))?;
            let mut req = Vec::new();
            srv.read_to_end(&mut req)?;
            srv.write_all(&req)?;
            srv.shutdown(Shutdown::Write)?;
            Ok(())
        })(),
        Err(e) => Err(e),
    };

    let joined = client_thread.join();
    if let Err(e) = srv_res {
        return io_err_outcome(&e);
    }
    if !joined {
        return RpcOutcome::expected_error("スレッド join 失敗");
    }

    let client_res = client_slot.lock().take();
    match client_res {
        Some(Ok(echoed)) => RpcOutcome::ok_with(|w| {
            w.write_bool(was_canceled);
            w.write_bytes(&echoed);
        }),
        Some(Err(e)) => io_err_outcome(&e),
        None => RpcOutcome::expected_error("クライアント結果未格納"),
    }
}

fn handle_tcp_stream_echo_half_close(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let use_async = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let addr = match listener.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };

    let srv_slot: Arc<Mutex<Option<Result<(), IoError>>>> = Arc::new(Mutex::new(None));
    let srv_slot_bg = Arc::clone(&srv_slot);
    let Some(server_thread) = spawn_thread(move || {
        let res = (|| -> Result<(), IoError> {
            let (mut srv, _) = listener.accept()?;
            srv.set_read_timeout(Some(Duration::from_secs(3)))?;
            srv.set_write_timeout(Some(Duration::from_secs(3)))?;
            let mut req = Vec::new();
            srv.read_to_end(&mut req)?;
            if !req.is_empty() {
                srv.write_all(&req)?;
            }
            srv.shutdown(Shutdown::Write)?;
            Ok(())
        })();
        let mut guard = srv_slot_bg.lock();
        *guard = Some(res);
    }) else {
        return RpcOutcome::expected_error("サーバースレッド起動失敗");
    };

    let client_res: Result<(bool, Vec<u8>), IoError> = (|| {
        let mut client = if use_async {
            block_on(TcpStream::connect_async(addr))?
        } else {
            TcpStream::connect(addr)?
        };
        client.set_read_timeout(Some(Duration::from_secs(3)))?;
        client.set_write_timeout(Some(Duration::from_secs(3)))?;
        let addrs_ok = client.local_addr()?.port() > 0 && client.peer_addr()? == addr;

        if !data.is_empty() {
            if use_async {
                block_on(async {
                    client.write_all_async(&data).await?;
                    client.flush_async().await
                })?;
            } else {
                client.write_all(&data)?;
                client.flush()?;
            }
        }
        client.shutdown(Shutdown::Write)?;

        let mut echoed = Vec::new();
        if use_async {
            let _ = block_on(client.read_to_end_async(&mut echoed))?;
        } else {
            let _ = client.read_to_end(&mut echoed)?;
        }
        let _ = client.shutdown(Shutdown::Both);
        Ok((addrs_ok, echoed))
    })();

    let joined = server_thread.join();
    let srv_res = srv_slot.lock().take();
    match (client_res, joined, srv_res) {
        (Ok((addrs_ok, echoed)), true, Some(Ok(()))) => RpcOutcome::ok_with(|w| {
            w.write_bool(addrs_ok);
            w.write_bytes(&echoed);
        }),
        (Err(e), _, _) => io_err_outcome(&e),
        (_, _, Some(Err(e))) => io_err_outcome(&e),
        _ => RpcOutcome::expected_error("サーバースレッド実行失敗"),
    }
}

fn handle_tcp_stream_connect_refused(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let addr = {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(v) => v,
            Err(e) => return io_err_outcome(&e),
        };
        match listener.local_addr() {
            Ok(v) => v,
            Err(e) => return io_err_outcome(&e),
        }
    };

    match TcpStream::connect(addr) {
        Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_tcp_stream_read_timeout(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let timeout_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let addr = match listener.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };

    let Some(server_thread) = spawn_thread(move || {
        if let Ok((mut srv, _)) = listener.accept() {
            let _ = srv.set_read_timeout(Some(Duration::from_secs(3)));
            let mut tmp = [0u8; 1];
            let _ = srv.read(&mut tmp);
        }
    }) else {
        return RpcOutcome::expected_error("サーバースレッド起動失敗");
    };

    let res: Result<bool, IoError> = (|| {
        let mut client = TcpStream::connect(addr)?;
        let dur = Duration::from_millis(u64::from(timeout_ms));
        client.set_read_timeout(Some(dur))?;
        client.set_write_timeout(Some(dur))?;
        if timeout_ms == 0 {
            return Ok(true);
        }
        let mut buf = [0u8; 16];
        let _ = client.read(&mut buf)?;
        Ok(false)
    })();

    let _ = server_thread.join();
    match res {
        Ok(v) => RpcOutcome::ok_with(|w| w.write_bool(v)),
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_tcp_stream_rw_token(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let cancel_read = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let addr = match listener.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };

    let Some(server_thread) = spawn_thread(move || {
        if let Ok((mut srv, _)) = listener.accept() {
            let _ = srv.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = srv.set_write_timeout(Some(Duration::from_secs(3)));
            if cancel_read {
                let mut tmp = [0u8; 1];
                let _ = srv.read(&mut tmp);
            } else {
                let mut req = Vec::new();
                if srv.read_to_end(&mut req).is_ok() {
                    let _ = srv.write_all(&req);
                    let _ = srv.shutdown(Shutdown::Write);
                }
            }
        }
    }) else {
        return RpcOutcome::expected_error("サーバースレッド起動失敗");
    };

    let outcome = if cancel_read {
        let client_res: Result<bool, IoError> = (|| {
            let client = TcpStream::connect(addr)?;
            let cts = CancellationTokenSource::new();
            let token = cts.token();
            cts.cancel_after_ms(50);
            let mut buf = [0u8; 32];
            match block_on(client.read_with_token_async(&mut buf, &token)) {
                Err(e) if e.kind() == IoErrorKind::OperationCanceled => Ok(true),
                Ok(_) => Err(IoError::new(IoErrorKind::Other, "キャンセル前に読取完了")),
                Err(e) => Err(e),
            }
        })();
        match client_res {
            Ok(v) => RpcOutcome::ok_with(|w| {
                w.write_bool(v);
                w.write_bytes(&[]);
            }),
            Err(e) => io_err_outcome(&e),
        }
    } else {
        let client_res: Result<Vec<u8>, IoError> = (|| {
            let client = TcpStream::connect(addr)?;
            let cts = CancellationTokenSource::new();
            let token = cts.token();
            let msg = b"TOKEN";
            let mut sent = 0usize;
            while sent < msg.len() {
                let Some(rest) = msg.get(sent..) else {
                    break;
                };
                let n = block_on(client.write_with_token_async(rest, &token))?;
                if n == 0 {
                    return Err(IoError::new(IoErrorKind::WriteZero, "WriteZero"));
                }
                sent += n;
            }
            client.shutdown(Shutdown::Write)?;
            let mut out = Vec::new();
            let mut buf = [0u8; 32];
            loop {
                let n = block_on(client.read_with_token_async(&mut buf, &token))?;
                if n == 0 {
                    break;
                }
                if let Some(chunk) = buf.get(..n) {
                    out.extend_from_slice(chunk);
                }
            }
            Ok(out)
        })();
        match client_res {
            Ok(data) => RpcOutcome::ok_with(|w| {
                w.write_bool(false);
                w.write_bytes(&data);
            }),
            Err(e) => io_err_outcome(&e),
        }
    };

    let _ = server_thread.join();
    outcome
}

fn handle_tcp_stream_dotrs_extended(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let addr = match listener.local_addr() {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };

    let Some(srv_thread) = spawn_thread(move || {
        if let Ok((mut srv, _)) = listener.accept() {
            let _ = srv.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req = Vec::new();
            if srv.read_to_end(&mut req).is_ok() {
                let _ = srv.write_all(&req);
                let _ = srv.shutdown(Shutdown::Both);
            }
        }
    }) else {
        return RpcOutcome::expected_error("スレッド起動失敗");
    };

    let res: Result<bool, IoError> = (|| {
        let zero_sync = matches!(
            TcpStream::connect_timeout(&addr, Duration::ZERO),
            Err(ref e) if e.kind() == IoErrorKind::InvalidInput
        );
        let zero_async = matches!(
            block_on(TcpStream::connect_timeout_async(addr, Duration::ZERO)),
            Err(ref e) if e.kind() == IoErrorKind::InvalidInput
        );

        let cts_pre = CancellationTokenSource::new();
        cts_pre.cancel();
        let pre_tok = cts_pre.token();
        let pre_cancel = matches!(
            block_on(TcpStream::connect_with_token_async(addr, &pre_tok)),
            Err(ref e) if e.kind() == IoErrorKind::OperationCanceled
        );

        let mut client = block_on(TcpStream::connect_timeout_async(addr, Duration::from_secs(2)))?;
        client.set_nodelay(true)?;
        let nodelay_ok = client.nodelay()?;
        client.set_ttl(48)?;
        let ttl_ok = client.ttl()? == 48;
        client.set_keepalive(true)?;
        let keepalive_ok = client.keepalive()?;
        client.set_keepalive_time(Duration::from_secs(15))?;
        let ka_zero_err = matches!(
            client.set_keepalive_time(Duration::ZERO),
            Err(ref e) if e.kind() == IoErrorKind::InvalidInput
        );
        let take_err_ok = client.take_error()?.is_none();

        let mut writer = client.try_clone()?;
        writer.write_all(b"PEEKTEST")?;
        writer.shutdown(Shutdown::Write)?;

        let mut pbuf = [0u8; 8];
        let peek_n = client.peek(&mut pbuf)?;
        let mut pbuf2 = [0u8; 8];
        let peek_async_n = block_on(client.peek_async(&mut pbuf2))?;

        let mut rbuf = [0u8; 8];
        client.read_exact(&mut rbuf)?;
        let _ = client.shutdown(Shutdown::Read);

        Ok(zero_sync
            && zero_async
            && pre_cancel
            && nodelay_ok
            && ttl_ok
            && keepalive_ok
            && ka_zero_err
            && take_err_ok
            && peek_n > 0
            && peek_async_n > 0
            && &rbuf == b"PEEKTEST")
    })();

    let _ = srv_thread.join();
    match res {
        Ok(ok) => RpcOutcome::ok_with(|w| w.write_bool(ok)),
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_udp_send_to_recv_from(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let use_async = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(bool, bool, Vec<u8>), IoError> = (|| {
        let sock_a = UdpSocket::bind("127.0.0.1:0")?;
        let sock_b = UdpSocket::bind("127.0.0.1:0")?;
        sock_a.set_read_timeout(Some(Duration::from_secs(3)))?;
        sock_a.set_write_timeout(Some(Duration::from_secs(3)))?;
        sock_b.set_read_timeout(Some(Duration::from_secs(3)))?;
        sock_b.set_write_timeout(Some(Duration::from_secs(3)))?;

        let addr_a = sock_a.local_addr()?;
        let addr_b = sock_b.local_addr()?;

        if use_async {
            let _ = block_on(sock_a.send_to_async(&data, addr_b))?;
        } else {
            let _ = sock_a.send_to(&data, addr_b)?;
        }

        let mut peek_ok = true;
        if !data.is_empty() {
            let mut pbuf = vec![0u8; data.len().saturating_add(16)];
            let (pn, _) = if use_async {
                block_on(sock_b.peek_from_async(&mut pbuf))?
            } else {
                sock_b.peek_from(&mut pbuf)?
            };
            peek_ok = pn == data.len();
        }

        let mut rbuf = vec![0u8; data.len().saturating_add(16).max(1)];
        let (rn, from_a) = if use_async {
            block_on(sock_b.recv_from_async(&mut rbuf))?
        } else {
            sock_b.recv_from(&mut rbuf)?
        };
        let mut sender_ok = from_a == addr_a;
        let received = rbuf.get(..rn).unwrap_or(&[]).to_vec();

        if use_async {
            let _ = block_on(sock_b.send_to_async(&received, from_a))?;
        } else {
            let _ = sock_b.send_to(&received, from_a)?;
        }

        let mut reply_buf = vec![0u8; data.len().saturating_add(16).max(1)];
        let (rep_n, from_b) = if use_async {
            block_on(sock_a.recv_from_async(&mut reply_buf))?
        } else {
            sock_a.recv_from(&mut reply_buf)?
        };
        sender_ok = sender_ok && (from_b == addr_b);
        let reply = reply_buf.get(..rep_n).unwrap_or(&[]).to_vec();
        Ok((sender_ok, peek_ok, reply))
    })();

    match res {
        Ok((sender_ok, peek_ok, reply)) => RpcOutcome::ok_with(|w| {
            w.write_bool(sender_ok);
            w.write_bool(peek_ok);
            w.write_bytes(&reply);
        }),
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_udp_connected_send_recv(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let use_async = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(bool, bool, Vec<u8>), IoError> = (|| {
        let sock_a = UdpSocket::bind("127.0.0.1:0")?;
        let sock_b = UdpSocket::bind("127.0.0.1:0")?;
        sock_a.set_read_timeout(Some(Duration::from_secs(3)))?;
        sock_a.set_write_timeout(Some(Duration::from_secs(3)))?;
        sock_b.set_read_timeout(Some(Duration::from_secs(3)))?;
        sock_b.set_write_timeout(Some(Duration::from_secs(3)))?;

        let addr_a = sock_a.local_addr()?;
        let addr_b = sock_b.local_addr()?;
        if use_async {
            block_on(sock_a.connect_async(addr_b))?;
            block_on(sock_b.connect_async(addr_a))?;
        } else {
            sock_a.connect(addr_b)?;
            sock_b.connect(addr_a)?;
        }

        let peer_ok = sock_a.peer_addr()? == addr_b && sock_b.peer_addr()? == addr_a;

        if use_async {
            let _ = block_on(sock_a.send_async(&data))?;
        } else {
            let _ = sock_a.send(&data)?;
        }

        let mut peek_ok = true;
        if !data.is_empty() {
            let mut pbuf = vec![0u8; data.len().saturating_add(16)];
            let pn = if use_async {
                block_on(sock_b.peek_async(&mut pbuf))?
            } else {
                sock_b.peek(&mut pbuf)?
            };
            peek_ok = pn == data.len();
        }

        let mut rbuf = vec![0u8; data.len().saturating_add(16).max(1)];
        let rn = if use_async {
            block_on(sock_b.recv_async(&mut rbuf))?
        } else {
            sock_b.recv(&mut rbuf)?
        };
        let echoed = rbuf.get(..rn).unwrap_or(&[]).to_vec();

        if use_async {
            let _ = block_on(sock_b.send_async(&echoed))?;
        } else {
            let _ = sock_b.send(&echoed)?;
        }

        let mut reply_buf = vec![0u8; data.len().saturating_add(16).max(1)];
        let rep_n = if use_async {
            block_on(sock_a.recv_async(&mut reply_buf))?
        } else {
            sock_a.recv(&mut reply_buf)?
        };
        let reply = reply_buf.get(..rep_n).unwrap_or(&[]).to_vec();
        Ok((peer_ok, peek_ok, reply))
    })();

    match res {
        Ok((peer_ok, peek_ok, reply)) => RpcOutcome::ok_with(|w| {
            w.write_bool(peer_ok);
            w.write_bool(peek_ok);
            w.write_bytes(&reply);
        }),
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_udp_timeout_and_zero(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let timeout_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<bool, IoError> = (|| {
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        let dur = Duration::from_millis(u64::from(timeout_ms));
        sock.set_read_timeout(Some(dur))?;
        sock.set_write_timeout(Some(dur))?;
        if timeout_ms == 0 {
            return Ok(true);
        }
        let mut buf = [0u8; 16];
        let _ = sock.recv_from(&mut buf)?;
        Ok(false)
    })();

    match res {
        Ok(v) => RpcOutcome::ok_with(|w| w.write_bool(v)),
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_udp_dotrs_extended(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<bool, IoError> = (|| {
        let s1 = block_on(UdpSocket::bind_async("127.0.0.1:0"))?;
        let s2 = UdpSocket::bind_with_reuse_addr("127.0.0.1:0", true)?;
        let s1_clone = s1.try_clone()?;
        let clone_ok = s1_clone.local_addr()? == s1.local_addr()?;

        s1.set_nonblocking(true)?;
        let mut nb_buf = [0u8; 8];
        let wb_ok = matches!(s1.recv_from(&mut nb_buf), Err(ref e) if e.kind() == IoErrorKind::WouldBlock);
        s1.set_nonblocking(false)?;

        s1.set_broadcast(true)?;
        let bcast_ok = s1.broadcast()?;
        s1.set_ttl(32)?;
        let ttl_ok = s1.ttl()? == 32;
        s1.set_multicast_loop_v4(true)?;
        let mloop_ok = s1.multicast_loop_v4()?;
        s1.set_multicast_ttl_v4(2)?;
        let mttl_ok = s1.multicast_ttl_v4()? == 2;
        let _ = s1.set_multicast_if_v4(Ipv4Addr::LOCALHOST);
        let group4 = Ipv4Addr::new(239, 255, 42, 99);
        if s1.join_multicast_v4(group4, Ipv4Addr::LOCALHOST).is_ok() {
            s1.leave_multicast_v4(group4, Ipv4Addr::LOCALHOST)?;
        }
        let take_err_ok = s1.take_error()?.is_none();

        let cts = CancellationTokenSource::new();
        let tok = cts.token();
        cts.cancel_after_ms(40);
        let mut cbuf = [0u8; 32];
        let canceled_ok = matches!(
            block_on(s1.recv_from_with_token_async(&mut cbuf, &tok)),
            Err(ref e) if e.kind() == IoErrorKind::OperationCanceled
        );

        let cts2 = CancellationTokenSource::new();
        let tok2 = cts2.token();
        let _ = block_on(s2.send_to_with_token_async(b"AFTER-CANCEL", s1.local_addr()?, &tok2))?;
        let (rn, _) = block_on(s1.recv_from_with_token_async(&mut cbuf, &tok2))?;
        let after_ok = cbuf.get(..rn) == Some(b"AFTER-CANCEL".as_slice());

        s1.connect(s2.local_addr()?)?;
        s2.connect(s1.local_addr()?)?;
        let _ = block_on(s2.send_with_token_async(b"CONN-TOK", &tok2))?;
        let rn2 = block_on(s1.recv_with_token_async(&mut cbuf, &tok2))?;
        let conn_ok = cbuf.get(..rn2) == Some(b"CONN-TOK".as_slice());

        Ok(clone_ok
            && wb_ok
            && bcast_ok
            && ttl_ok
            && mloop_ok
            && mttl_ok
            && take_err_ok
            && canceled_ok
            && after_ok
            && conn_ok)
    })();

    match res {
        Ok(v) => RpcOutcome::ok_with(|w| w.write_bool(v)),
        Err(e) => io_err_outcome(&e),
    }
}

fn handle_local_ip_for_loopback(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let t80 = SocketAddr::from((Ipv4Addr::LOCALHOST, 80));
    let t0 = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let ip1 = match local_ip_for(&t80) {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };
    let ip2 = match local_ip_for(&t0) {
        Ok(v) => v,
        Err(e) => return io_err_outcome(&e),
    };

    RpcOutcome::ok_with(|w| {
        w.write_str(&format!("{ip1}"));
        w.write_str(&format!("{ip2}"));
    })
}

fn handle_primary_local_ips(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let (p_ok, p_valid, p_detail) = match primary_local_ip() {
        Ok(ip) => (true, !ip.is_unspecified(), format!("{ip}")),
        Err(e) => (false, true, format!("{:?}", e.kind())),
    };
    let (v4_ok, v4_valid, v4_detail) = match primary_local_ipv4() {
        Ok(ip) => (true, !ip.is_unspecified(), format!("{ip}")),
        Err(e) => (false, true, format!("{:?}", e.kind())),
    };
    let (v6_ok, v6_valid, v6_detail) = match primary_local_ipv6() {
        Ok(ip) => (true, !ip.is_unspecified(), format!("{ip}")),
        Err(e) => (false, true, format!("{:?}", e.kind())),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(p_ok);
        w.write_bool(p_valid);
        w.write_str(&p_detail);
        w.write_bool(v4_ok);
        w.write_bool(v4_valid);
        w.write_str(&v4_detail);
        w.write_bool(v6_ok);
        w.write_bool(v6_valid);
        w.write_str(&v6_detail);
    })
}
