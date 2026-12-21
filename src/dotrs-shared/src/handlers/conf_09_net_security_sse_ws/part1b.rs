use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;
use dotrs::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, Read, Write};
use dotrs::System::Net::Security::{
    ClientAuthPolicy, SslProtocols, TlsCertificate, TlsClientConfig, TlsServerConfig, TlsStream,
};
use dotrs::System::Net::Sockets::{TcpListener, TcpStream};
use dotrs::System::Threading::{Mutex, Task, ThreadHandle, block_on, spawn_thread};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        handle_tls_loopback_round_trip,
    );
    reg.register(
        "System.Net.Security.TlsStream.AlpnNegotiation",
        handle_tls_alpn_negotiation,
    );
    reg.register(
        "System.Net.Security.TlsStream.MutualTls",
        handle_tls_mutual_tls,
    );
    reg.register(
        "System.Net.Security.TlsStream.DotrsFeatures",
        handle_tls_dotrs_features,
    );
}

fn expected_io(err: &IoError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{err}"))
}

fn drain_tls_sync(tls: &mut TlsStream<TcpStream>) -> IoResult<()> {
    let mut buf = [0u8; 64];
    while tls.read(&mut buf)? > 0 {}
    Ok(())
}

fn join_result<T>(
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

fn map_protocol_mode(mode: u8) -> SslProtocols {
    match mode {
        1 => SslProtocols::Tls12,
        2 => SslProtocols::Tls13,
        3 => SslProtocols::Tls12Or13,
        _ => SslProtocols::SystemDefault,
    }
}

fn handle_tls_loopback_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let is_async = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let protocol_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let trust_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let server_name = match reader.read_string() {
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

    let cert = match TlsCertificate::create_self_signed("CN=localhost") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let cert_pem = match cert.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let protocols = map_protocol_mode(protocol_mode);
    let server_cfg = TlsServerConfig::from_certificate(cert).with_protocols(protocols);

    let mut client_cfg = TlsClientConfig::new().with_protocols(protocols);
    if trust_mode == 0 {
        client_cfg = match client_cfg.add_root_certificate_pem(&cert_pem) {
            Ok(v) => v,
            Err(e) => return expected_io(&e),
        };
    } else if trust_mode == 2 {
        client_cfg = client_cfg.danger_accept_invalid_certs(true);
    }

    if is_async {
        run_tls_loopback_async(&server_cfg, &client_cfg, &server_name, &payload)
    } else {
        run_tls_loopback_sync(&server_cfg, &client_cfg, &server_name, &payload)
    }
}

fn run_tls_loopback_sync(
    server_cfg: &TlsServerConfig,
    client_cfg: &TlsClientConfig,
    server_name: &str,
    payload: &[u8],
) -> RpcOutcome {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(e) => return expected_io(&e),
    };

    let srv_cfg = server_cfg.clone();
    let payload_len = payload.len();
    let srv_slot: Arc<Mutex<Option<IoResult<()>>>> = Arc::new(Mutex::new(None));
    let srv_slot_c = Arc::clone(&srv_slot);
    let server_thread = spawn_thread(move || {
        let res = (|| -> IoResult<()> {
            let (tcp, _) = listener.accept()?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
            let mut tls = TlsStream::accept(tcp, &srv_cfg)?;
            let mut buf = vec![0u8; payload_len];
            tls.read_exact(&mut buf)?;
            for b in buf.iter_mut() {
                *b ^= 0x5A;
            }
            tls.write_all(&buf)?;
            tls.flush()?;
            tls.shutdown_tls()?;
            let mut drain = [0u8; 64];
            while tls.read(&mut drain)? > 0 {}
            Ok(())
        })();
        *srv_slot_c.lock() = Some(res);
    });

    let tcp = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(v) => v,
        Err(e) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return expected_io(&e);
        }
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

    let mut tls = match TlsStream::connect_with_config(tcp, server_name, client_cfg) {
        Ok(v) => v,
        Err(e) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return expected_io(&e);
        }
    };

    if let Err(e) = tls
        .write(&[])
        .and_then(|_| tls.write_all(payload))
        .and_then(|_| tls.flush())
    {
        if let Some(h) = server_thread {
            let _ = h.join();
        }
        return expected_io(&e);
    }

    let mut echoed = vec![0u8; payload_len];
    if let Err(e) = tls
        .read_exact(&mut echoed)
        .and_then(|_| tls.shutdown_tls())
        .and_then(|_| drain_tls_sync(&mut tls))
    {
        if let Some(h) = server_thread {
            let _ = h.join();
        }
        return expected_io(&e);
    }

    let proto_valid = matches!(
        tls.negotiated_protocol(),
        Some(SslProtocols::Tls12 | SslProtocols::Tls13)
    );
    let peer_present = tls.peer_certificate_present();

    if let Err(out) = join_result(server_thread, &srv_slot, "TLS サーバースレッド異常終了")
    {
        return out;
    }
    drop(tls);

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&echoed);
        w.write_bool(proto_valid);
        w.write_bool(peer_present);
    })
}

fn run_tls_loopback_async(
    server_cfg: &TlsServerConfig,
    client_cfg: &TlsClientConfig,
    server_name: &str,
    payload: &[u8],
) -> RpcOutcome {
    let outcome: IoResult<(Vec<u8>, bool, bool)> = block_on(async {
        let listener = TcpListener::bind_async("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let srv_cfg = server_cfg.clone();
        let payload_len = payload.len();

        let server_fut = async move {
            let (tcp, _) = listener.accept_async().await?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
            let mut tls = TlsStream::accept_async(tcp, &srv_cfg).await?;
            let mut buf = vec![0u8; payload_len];
            tls.read_exact_async(&mut buf).await?;
            for b in buf.iter_mut() {
                *b ^= 0x5A;
            }
            tls.write_all_async(&buf).await?;
            tls.flush_async().await?;
            tls.shutdown_tls_async().await?;
            let mut drain = [0u8; 64];
            while tls.read_async(&mut drain).await? > 0 {}
            Ok::<(), IoError>(())
        };

        let client_fut = async move {
            let tcp = TcpStream::connect_async(("127.0.0.1", port)).await?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
            let mut tls =
                TlsStream::connect_with_config_async(tcp, server_name, client_cfg).await?;
            let _ = tls.write_async(&[]).await?;
            tls.write_all_async(payload).await?;
            tls.flush_async().await?;
            let mut echoed = vec![0u8; payload_len];
            tls.read_exact_async(&mut echoed).await?;
            tls.shutdown_tls_async().await?;
            let mut drain = [0u8; 64];
            while tls.read_async(&mut drain).await? > 0 {}
            let proto_valid = matches!(
                tls.negotiated_protocol(),
                Some(SslProtocols::Tls12 | SslProtocols::Tls13)
            );
            let peer_present = tls.peer_certificate_present();
            Ok::<(Vec<u8>, bool, bool), IoError>((echoed, proto_valid, peer_present))
        };

        let (srv_res, cli_res) = Task::when_all(server_fut, client_fut).await;
        let cli_val = cli_res?;
        srv_res?;
        Ok(cli_val)
    });

    match outcome {
        Ok((echoed, proto_valid, peer_present)) => RpcOutcome::ok_with(|w| {
            w.write_bytes(&echoed);
            w.write_bool(proto_valid);
            w.write_bool(peer_present);
        }),
        Err(e) => expected_io(&e),
    }
}

fn handle_tls_alpn_negotiation(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let server_alpn = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let client_alpn = match reader.read_string_array() {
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
    let cert_pem = match cert.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };

    let srv_refs: Vec<&str> = server_alpn.iter().map(String::as_str).collect();
    let cli_refs: Vec<&str> = client_alpn.iter().map(String::as_str).collect();

    let mut server_cfg = TlsServerConfig::from_certificate(cert);
    if !srv_refs.is_empty() {
        server_cfg = match server_cfg.with_alpn_protocols(&srv_refs) {
            Ok(v) => v,
            Err(e) => return expected_io(&e),
        };
    }

    let mut client_cfg = match TlsClientConfig::new().add_root_certificate_pem(&cert_pem) {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    if !cli_refs.is_empty() {
        client_cfg = match client_cfg.with_alpn_protocols(&cli_refs) {
            Ok(v) => v,
            Err(e) => return expected_io(&e),
        };
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(e) => return expected_io(&e),
    };

    let srv_slot: Arc<Mutex<Option<IoResult<Option<String>>>>> = Arc::new(Mutex::new(None));
    let srv_slot_c = Arc::clone(&srv_slot);
    let server_thread = spawn_thread(move || {
        let res = (|| -> IoResult<Option<String>> {
            let (tcp, _) = listener.accept()?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
            let mut tls = TlsStream::accept(tcp, &server_cfg)?;
            let negotiated = tls.negotiated_alpn_str().map(ToString::to_string);
            tls.shutdown_tls()?;
            let mut drain = [0u8; 64];
            while tls.read(&mut drain)? > 0 {}
            Ok(negotiated)
        })();
        *srv_slot_c.lock() = Some(res);
    });

    let tcp = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(v) => v,
        Err(e) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return expected_io(&e);
        }
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let mut tls = match TlsStream::connect_with_config(tcp, "localhost", &client_cfg) {
        Ok(v) => v,
        Err(e) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return expected_io(&e);
        }
    };
    let client_neg = tls.negotiated_alpn_str().map(ToString::to_string);
    if let Err(e) = tls.shutdown_tls().and_then(|_| drain_tls_sync(&mut tls)) {
        if let Some(h) = server_thread {
            let _ = h.join();
        }
        return expected_io(&e);
    }

    let server_neg = match join_result(server_thread, &srv_slot, "ALPN サーバースレッド異常終了")
    {
        Ok(v) => v,
        Err(out) => return out,
    };
    drop(tls);

    RpcOutcome::ok_with(|w| {
        w.write_option(client_neg.as_ref(), |pw, s| pw.write_str(s.as_str()));
        w.write_option(server_neg.as_ref(), |pw, s| pw.write_str(s.as_str()));
    })
}

fn handle_tls_mutual_tls(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let policy_raw = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let client_cert_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let policy = match policy_raw {
        1 => ClientAuthPolicy::Optional,
        2 => ClientAuthPolicy::Required,
        _ => ClientAuthPolicy::None,
    };

    let server_cert = match TlsCertificate::create_self_signed("CN=localhost") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let server_ca_pem = match server_cert.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let trusted_client = match TlsCertificate::create_self_signed("CN=trusted-client") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let client_ca_pem = match trusted_client.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let untrusted_client = match TlsCertificate::create_self_signed("CN=untrusted-client") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };

    let mut server_cfg = TlsServerConfig::from_certificate(server_cert).with_client_auth(policy);
    if policy != ClientAuthPolicy::None {
        server_cfg = match server_cfg.add_client_ca_pem(&client_ca_pem) {
            Ok(v) => v,
            Err(e) => return expected_io(&e),
        };
    }

    let mut client_cfg = match TlsClientConfig::new().add_root_certificate_pem(&server_ca_pem) {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    if client_cert_mode == 1 {
        client_cfg = client_cfg.with_client_certificate(trusted_client);
    } else if client_cert_mode == 2 {
        client_cfg = client_cfg.with_client_certificate(untrusted_client);
    }

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(e) => return expected_io(&e),
    };

    let srv_slot: Arc<Mutex<Option<IoResult<bool>>>> = Arc::new(Mutex::new(None));
    let srv_slot_c = Arc::clone(&srv_slot);
    let server_thread = spawn_thread(move || {
        let res = (|| -> IoResult<bool> {
            let (tcp, _) = listener.accept()?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
            let mut tls = TlsStream::accept(tcp, &server_cfg)?;
            let saw_cert = tls.peer_certificate_present();
            let mut ping_buf = [0u8; 9];
            tls.read_exact(&mut ping_buf)?;
            tls.write_all(b"mtls-pong")?;
            tls.flush()?;
            tls.shutdown_tls()?;
            let mut drain = [0u8; 64];
            while tls.read(&mut drain)? > 0 {}
            Ok(saw_cert)
        })();
        *srv_slot_c.lock() = Some(res);
    });

    let tcp = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(v) => v,
        Err(e) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return expected_io(&e);
        }
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

    let mut tls = match TlsStream::connect_with_config(tcp, "localhost", &client_cfg) {
        Ok(v) => v,
        Err(e) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return expected_io(&e);
        }
    };
    if let Err(e) = tls.write_all(b"mtls-ping").and_then(|_| tls.flush()) {
        if let Some(h) = server_thread {
            let _ = h.join();
        }
        return expected_io(&e);
    }
    let mut pong_buf = [0u8; 9];
    if let Err(e) = tls.read_exact(&mut pong_buf) {
        if let Some(h) = server_thread {
            let _ = h.join();
        }
        return expected_io(&e);
    }
    let pong_str = match core::str::from_utf8(&pong_buf) {
        Ok(s) => String::from(s),
        Err(_) => {
            if let Some(h) = server_thread {
                let _ = h.join();
            }
            return RpcOutcome::expected_error("不正 UTF-8 応答");
        }
    };
    if let Err(e) = tls.shutdown_tls().and_then(|_| drain_tls_sync(&mut tls)) {
        if let Some(h) = server_thread {
            let _ = h.join();
        }
        return expected_io(&e);
    }

    let saw_cert = match join_result(server_thread, &srv_slot, "mTLS サーバースレッド異常終了")
    {
        Ok(v) => v,
        Err(out) => return out,
    };
    drop(tls);

    RpcOutcome::ok_with(|w| {
        w.write_bool(saw_cert);
        w.write_str(&pong_str);
    })
}

fn handle_tls_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let subcase = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match subcase {
        0 => {
            let cert = match TlsCertificate::create_self_signed("CN=localhost") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let (cert_pem, key_pem) = match cert.export_pem() {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let pfx = match cert.export_pfx("pw") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let ok_pem = TlsServerConfig::from_pem(&cert_pem, &key_pem).is_ok();
            let ok_pfx = TlsServerConfig::from_pfx(&pfx, "pw").is_ok();
            let ok_ss = TlsServerConfig::self_signed("CN=localhost").is_ok();

            let srv_cfg = match TlsServerConfig::from_pfx(&pfx, "pw") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let listener = match TcpListener::bind("127.0.0.1:0") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let port = match listener.local_addr() {
                Ok(a) => a.port(),
                Err(e) => return expected_io(&e),
            };
            let h = spawn_thread(move || {
                if let Ok((tcp, _)) = listener.accept() {
                    let _ = TlsStream::accept(tcp, &srv_cfg);
                }
            });
            let connect_rejected = match TcpStream::connect(("127.0.0.1", port)) {
                Ok(tcp) => TlsStream::connect(tcp, "localhost").is_err(),
                Err(_) => false,
            };
            if let Some(th) = h {
                let _ = th.join();
            }

            RpcOutcome::ok_with(|w| w.write_bool(ok_pem && ok_pfx && ok_ss && connect_rejected))
        }
        1 => {
            let cert = match TlsCertificate::create_self_signed("CN=localhost") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let ca_pem = match cert.to_cert_pem() {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let srv_cfg = match TlsServerConfig::from_certificate(cert)
                .with_alpn_protocols(&["h2", "http/1.1"])
            {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let cli_cfg = match TlsClientConfig::new()
                .add_root_certificate_pem(&ca_pem)
                .and_then(|c| c.with_alpn_protocols(&["h2"]))
            {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let listener = match TcpListener::bind("127.0.0.1:0") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let port = match listener.local_addr() {
                Ok(a) => a.port(),
                Err(e) => return expected_io(&e),
            };
            let h = spawn_thread(move || {
                if let Ok((tcp, _)) = listener.accept()
                    && let Ok(mut tls) = TlsStream::accept(tcp, &srv_cfg)
                {
                    let mut drain = [0u8; 64];
                    while let Ok(n) = tls.read(&mut drain) {
                        if n == 0 {
                            break;
                        }
                    }
                    let _ = tls.shutdown_tls();
                }
            });
            let tcp = match TcpStream::connect(("127.0.0.1", port)) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(th) = h {
                        let _ = th.join();
                    }
                    return expected_io(&e);
                }
            };
            let mut tls = match TlsStream::connect_with_config(tcp, "localhost", &cli_cfg) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(th) = h {
                        let _ = th.join();
                    }
                    return expected_io(&e);
                }
            };
            let ref_ok = tls.get_ref().peer_addr().is_ok();
            let mut_ok = tls
                .get_mut()
                .set_read_timeout(Some(Duration::from_secs(5)))
                .is_ok();
            let alpn_ok = tls.negotiated_alpn() == Some(b"h2");
            let s1 = tls.shutdown_tls().is_ok();
            let s2 = tls.shutdown_tls().is_ok();
            let write_after_close = match tls.write(b"x") {
                Err(e) => e.kind() == IoErrorKind::NotConnected,
                Ok(_) => false,
            };
            let inner = tls.into_inner();
            drop(inner);
            if let Some(th) = h {
                let _ = th.join();
            }
            RpcOutcome::ok_with(|w| {
                w.write_bool(ref_ok && mut_ok && alpn_ok && s1 && s2 && write_after_close)
            })
        }
        2 => {
            let empty_alpn = TlsClientConfig::new().with_alpn_protocols(&[""]).is_err();
            let long_proto = "a".repeat(256);
            let too_long_alpn = TlsClientConfig::new()
                .with_alpn_protocols(&[long_proto.as_str()])
                .is_err();
            let empty_ca = TlsClientConfig::new().add_root_certificate_pem("").is_err();
            let cert = match TlsCertificate::create_self_signed("CN=localhost") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let srv_bad_alpn = TlsServerConfig::from_certificate(cert.clone())
                .with_alpn_protocols(&[""])
                .is_err();
            let srv_bad_ca = TlsServerConfig::from_certificate(cert)
                .add_client_ca_pem("")
                .is_err();
            RpcOutcome::ok_with(|w| {
                w.write_bool(empty_alpn && too_long_alpn && empty_ca && srv_bad_alpn && srv_bad_ca)
            })
        }
        3 => {
            let cert = match TlsCertificate::create_self_signed("CN=localhost") {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let ca_pem = match cert.to_cert_pem() {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let srv_cfg = TlsServerConfig::from_certificate(cert);
            let cli_cfg = match TlsClientConfig::new().add_root_certificate_pem(&ca_pem) {
                Ok(v) => v,
                Err(e) => return expected_io(&e),
            };
            let ok = block_on(async {
                let listener = TcpListener::bind_async("127.0.0.1:0").await?;
                let port = listener.local_addr()?.port();
                let srv = async move {
                    let (tcp, _) = listener.accept_async().await?;
                    let mut tls = TlsStream::accept_async(tcp, &srv_cfg).await?;
                    let mut drain = [0u8; 64];
                    while tls.read_async(&mut drain).await? > 0 {}
                    let _ = tls.shutdown_tls_async().await;
                    Ok::<(), IoError>(())
                };
                let cli = async move {
                    let tcp = TcpStream::connect_async(("127.0.0.1", port)).await?;
                    let mut tls =
                        TlsStream::connect_with_config_async(tcp, "localhost", &cli_cfg).await?;
                    tls.shutdown_tls_async().await?;
                    tls.shutdown_tls_async().await?;
                    let after = match tls.write_async(b"x").await {
                        Err(e) => e.kind() == IoErrorKind::NotConnected,
                        Ok(_) => false,
                    };
                    Ok::<bool, IoError>(after)
                };
                let (sr, cr) = Task::when_all(srv, cli).await;
                let after = cr?;
                sr?;
                Ok::<bool, IoError>(after)
            });
            match ok {
                Ok(v) => RpcOutcome::ok_with(|w| w.write_bool(v)),
                Err(e) => expected_io(&e),
            }
        }
        _ => RpcOutcome::expected_error("未知のサブケース"),
    }
}
