use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;
use dotrs::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, Read, Write};
use dotrs::System::Net::Sockets::{Incoming, Shutdown, TcpListener, TcpStream};
use dotrs::System::Net::{IpAddr, Ipv4Addr, SocketAddr};
use dotrs::System::Threading::{CancellationTokenSource, Mutex, block_on, spawn_thread};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.Net.Sockets` 前半（`TcpListener`・基本 `TcpStream`）の適合テストハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.Sockets.TcpListener.BindAndLocalAddr",
        handle_tcp_listener_bind,
    );
    reg.register(
        "System.Net.Sockets.TcpListener.ConflictBind",
        handle_tcp_listener_conflict,
    );
    reg.register(
        "System.Net.Sockets.TcpListener.AcceptModes",
        handle_tcp_listener_accept_modes,
    );
    reg.register(
        "System.Net.Sockets.TcpListener.NonblockingWouldBlock",
        handle_tcp_listener_would_block,
    );
    reg.register(
        "System.Net.Sockets.TcpListener.NonblockingAndSurvive",
        handle_tcp_listener_nonblock_survive,
    );
    reg.register(
        "System.Net.Sockets.TcpListener.AcceptCancelAndSurvive",
        handle_tcp_listener_accept_cancel,
    );
    reg.register(
        "System.Net.Sockets.TcpStream.EchoAndHalfClose",
        handle_tcp_stream_echo_half_close,
    );
    reg.register(
        "System.Net.Sockets.TcpStream.ConnectRefused",
        handle_tcp_stream_connect_refused,
    );
    reg.register(
        "System.Net.Sockets.TcpStream.ReadTimeoutAndZero",
        handle_tcp_stream_read_timeout,
    );
}

pub(super) fn io_err_outcome(err: &IoError) -> RpcOutcome {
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
    let would_block =
        matches!(listener.accept(), Err(ref e) if e.kind() == IoErrorKind::WouldBlock);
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
