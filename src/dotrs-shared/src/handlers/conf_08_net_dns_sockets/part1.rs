use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::IoErrorKind;
use dotrs::System::Net::{
    AddrParseError, AddrTarget, Dns, IPNetwork, IpAddr, IpNetworkError, Ipv4Addr, Ipv6Addr,
    SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs,
};
use dotrs::System::Threading::block_on;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.Net` 名前空間の適合テストハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.Dns.GetHostAddresses",
        handle_dns_get_host_addresses,
    );
    reg.register("System.Net.Dns.LookupHost", handle_dns_lookup_host);
    reg.register(
        "System.Net.IPNetwork.ParseAndInspect",
        handle_ipnetwork_parse_and_inspect,
    );
    reg.register("System.Net.IPNetwork.Create", handle_ipnetwork_create);
    reg.register("System.Net.IPNetwork.Contains", handle_ipnetwork_contains);
    reg.register("System.Net.IPNetwork.Extended", handle_ipnetwork_extended);
    reg.register(
        "System.Net.IpAddresses.ParseIpAndInspect",
        handle_parse_ip_and_inspect,
    );
    reg.register(
        "System.Net.IpAddresses.ParseSocketAddr",
        handle_parse_socket_addr,
    );
    reg.register(
        "System.Net.IpAddresses.MutatorsAndV6",
        handle_ip_mutators_and_v6,
    );
    reg.register(
        "System.Net.ToSocketAddrs.InspectTargets",
        handle_to_socket_addrs_inspect,
    );
}

fn handle_dns_get_host_addresses(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let host = match reader.read_str() {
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

    let res = if is_async {
        block_on(Dns::get_host_addresses_async(host))
    } else {
        Dns::get_host_addresses(host)
    };

    match res {
        Ok(addrs) => {
            let formatted: Vec<String> = addrs.iter().map(|ip| format!("{ip}")).collect();
            RpcOutcome::ok_with(|w| w.write_string_array(&formatted))
        }
        Err(err) => RpcOutcome::expected_error(&format!("{:?}", err.kind())),
    }
}

fn handle_dns_lookup_host(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let host = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let port = match reader.read_u16() {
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

    let res = if is_async {
        block_on(Dns::lookup_host_async(host, port))
    } else {
        Dns::lookup_host(host, port)
    };

    match res {
        Ok(addrs) => {
            let formatted: Vec<String> = addrs.iter().map(|sa| format!("{sa}")).collect();
            RpcOutcome::ok_with(|w| w.write_string_array(&formatted))
        }
        Err(err) => RpcOutcome::expected_error(&format!("{:?}", err.kind())),
    }
}

fn handle_ipnetwork_parse_and_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let cidr = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match IPNetwork::parse(cidr) {
        Ok(net) => RpcOutcome::ok_with(|w| {
            w.write_str(&format!("{}", net.base_address()));
            w.write_u8(net.prefix_length());
            w.write_str(&format!("{net}"));
        }),
        Err(err) => RpcOutcome::expected_error(&format!("{err:?}: {err}")),
    }
}

fn handle_ipnetwork_create(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let addr_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let prefix_len = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let ip: IpAddr = match addr_str.parse() {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(&format!("InvalidIp: {err}")),
    };

    match IPNetwork::create(ip, prefix_len) {
        Ok(net) => RpcOutcome::ok_with(|w| {
            w.write_str(&format!("{}", net.base_address()));
            w.write_u8(net.prefix_length());
            w.write_str(&format!("{net}"));
        }),
        Err(err) => RpcOutcome::expected_error(&format!("{err:?}: {err}")),
    }
}

fn handle_ipnetwork_contains(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let cidr = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ip_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let net = match IPNetwork::parse(cidr) {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(&format!("{err:?}")),
    };
    let ip: IpAddr = match ip_str.parse() {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
    };

    RpcOutcome::ok_with(|w| w.write_bool(net.contains(ip)))
}

fn handle_ipnetwork_extended(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let v4 = match IPNetwork::create_v4(Ipv4Addr::new(192, 168, 10, 99), 24) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };
    let v4_sub = match "192.168.10.128/25".parse::<IPNetwork>() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };
    let v4_other = match IPNetwork::create_v4(Ipv4Addr::new(10, 0, 0, 1), 8) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };
    let v6 = match IPNetwork::create_v6(
        Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x0001, 0, 0, 0, 1),
        32,
    ) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };
    let v6_sub = match IPNetwork::parse("2001:db8:ffff::1/48") {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };

    let err_empty = IPNetwork::parse("").err();
    let err_missing = IPNetwork::parse("192.168.1.0").err();
    let err_addr = IPNetwork::parse("999.0.0.1/24").err();
    let err_prefix = IPNetwork::create_v4(Ipv4Addr::LOCALHOST, 33).err();
    let err_prefix_v6 = IPNetwork::create_v6(Ipv6Addr::LOCALHOST, 129).err();

    let all_checks_ok = v4.is_ipv4()
        && !v4.is_ipv6()
        && v4.network_address() == v4.base_address()
        && v4.netmask_v4() == Some(Ipv4Addr::new(255, 255, 255, 0))
        && v4.broadcast_v4() == Some(Ipv4Addr::new(192, 168, 10, 255))
        && v4.last_address() == IpAddr::V4(Ipv4Addr::new(192, 168, 10, 255))
        && v4.contains_network(&v4)
        && v4.contains_network(&v4_sub)
        && !v4_sub.contains_network(&v4)
        && !v4.contains_network(&v4_other)
        && !v4.contains_network(&v6)
        && v6.is_ipv6()
        && !v6.is_ipv4()
        && v6.netmask_v4().is_none()
        && v6.broadcast_v4().is_none()
        && v6.last_address()
            == IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x0db8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ))
        && v6.contains_network(&v6_sub)
        && err_empty == Some(IpNetworkError::Empty)
        && err_missing == Some(IpNetworkError::MissingPrefixLength)
        && err_addr == Some(IpNetworkError::InvalidAddress)
        && err_prefix == Some(IpNetworkError::InvalidPrefixLength)
        && err_prefix_v6 == Some(IpNetworkError::InvalidPrefixLength);

    let err_msgs = [
        err_empty.map(|e| format!("{e}")).unwrap_or_default(),
        err_missing.map(|e| format!("{e}")).unwrap_or_default(),
        err_addr.map(|e| format!("{e}")).unwrap_or_default(),
        err_prefix.map(|e| format!("{e}")).unwrap_or_default(),
    ];

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_checks_ok);
        w.write_str(&format!("{v4}"));
        w.write_str(&format!("{v6}"));
        w.write_string_array(&err_msgs);
    })
}

fn handle_parse_ip_and_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let ip: IpAddr = match text.parse() {
        Ok(v) => v,
        Err(err) => {
            let typed_err: AddrParseError = err;
            return RpcOutcome::expected_error(&format!("{typed_err}"));
        }
    };

    let raw_bytes: Vec<u8> = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(ip.is_ipv4());
        w.write_bool(ip.is_loopback());
        w.write_bool(ip.is_unspecified());
        w.write_bool(ip.is_multicast());
        w.write_str(&format!("{}", ip.to_canonical()));
        w.write_bytes(&raw_bytes);
    })
}

fn handle_parse_socket_addr(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sa: SocketAddr = match text.parse() {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
    };

    RpcOutcome::ok_with(|w| {
        w.write_str(&format!("{}", sa.ip()));
        w.write_u16(sa.port());
        w.write_bool(sa.is_ipv4());
        w.write_str(&format!("{sa}"));
    })
}

fn handle_ip_mutators_and_v6(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let v4 = Ipv4Addr::new(192, 168, 1, 10);
    let mapped_v6 = v4.to_ipv6_mapped();
    let back_v4 = mapped_v6.to_ipv4_mapped();

    let mut sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000);
    sa.set_ip(IpAddr::V6(Ipv6Addr::LOCALHOST));
    sa.set_port(8443);

    let mut sa4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 80);
    sa4.set_ip(Ipv4Addr::LOCALHOST);
    sa4.set_port(8080);

    let mut sa6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 1, 2);
    sa6.set_flowinfo(7);
    sa6.set_scope_id(3);
    sa6.set_port(9443);

    let segs = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).segments();
    let bad_parse = "bad-addr".parse::<IpAddr>().err().map(|e| format!("{e}"));

    let ok = v4.is_private()
        && back_v4 == Some(v4)
        && sa.is_ipv6()
        && sa.port() == 8443
        && *sa4.ip() == Ipv4Addr::LOCALHOST
        && sa4.port() == 8080
        && sa6.flowinfo() == 7
        && sa6.scope_id() == 3
        && sa6.port() == 9443
        && segs.first().copied() == Some(0x2001)
        && segs.get(7).copied() == Some(1)
        && bad_parse.is_some();

    RpcOutcome::ok_with(|w| {
        w.write_bool(ok);
        w.write_str(&format!("{sa}"));
        w.write_str(&format!("{sa4}"));
        w.write_str(&format!("{sa6}"));
    })
}

fn handle_to_socket_addrs_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sa4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
    let sa6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8443, 0, 0);
    let sa = SocketAddr::V4(sa4);
    let sa_vec = vec![sa, SocketAddr::V6(sa6)];

    let r_sa = sa.to_addr_target();
    let r_sa4 = sa4.to_addr_target();
    let r_sa6 = sa6.to_addr_target();
    let r_slice = sa_vec.as_slice().to_addr_target();
    let r_vec = sa_vec.to_addr_target();
    let r_ip_tuple = (IpAddr::V4(Ipv4Addr::LOCALHOST), 9000u16).to_addr_target();
    let r_v4_tuple = (Ipv4Addr::LOCALHOST, 9001u16).to_addr_target();
    let r_v6_tuple = (Ipv6Addr::LOCALHOST, 9002u16).to_addr_target();
    let r_str_ip = "[::1]:8080".to_addr_target();
    let r_pair_ip = ("[::1]", 8080u16).to_addr_target();
    let r_pair_host = ("localhost", 443u16).to_addr_target();
    let r_string_host = (String::from("localhost"), 80u16).to_addr_target();
    let r_resolved = "127.0.0.1:7070".to_socket_addrs();

    let empty_slice: &[SocketAddr] = &[];
    let err_empty_slice = empty_slice
        .to_addr_target()
        .err()
        .map(|e| e.kind() == IoErrorKind::InvalidInput)
        .unwrap_or(false);
    let err_empty_host = ("", 80u16)
        .to_addr_target()
        .err()
        .map(|e| e.kind() == IoErrorKind::InvalidInput)
        .unwrap_or(false);
    let err_no_colon = "localhost"
        .to_addr_target()
        .err()
        .map(|e| e.kind() == IoErrorKind::InvalidInput)
        .unwrap_or(false);
    let err_unbracketed_v6 = "::1:8080"
        .to_addr_target()
        .err()
        .map(|e| e.kind() == IoErrorKind::InvalidInput)
        .unwrap_or(false);
    let err_bad_port = "127.0.0.1:99999"
        .to_addr_target()
        .err()
        .map(|e| e.kind() == IoErrorKind::InvalidInput)
        .unwrap_or(false);

    let targets_ok = matches!(r_sa, Ok(AddrTarget::Ready(ref v)) if v.len() == 1)
        && matches!(r_sa4, Ok(AddrTarget::Ready(ref v)) if v.len() == 1)
        && matches!(r_sa6, Ok(AddrTarget::Ready(ref v)) if v.len() == 1)
        && matches!(r_slice, Ok(AddrTarget::Ready(ref v)) if v.len() == 2)
        && matches!(r_vec, Ok(AddrTarget::Ready(ref v)) if v.len() == 2)
        && matches!(r_ip_tuple, Ok(AddrTarget::Ready(ref v)) if v.first().map(|a| a.port()) == Some(9000))
        && matches!(r_v4_tuple, Ok(AddrTarget::Ready(ref v)) if v.first().map(|a| a.port()) == Some(9001))
        && matches!(r_v6_tuple, Ok(AddrTarget::Ready(ref v)) if v.first().map(|a| a.port()) == Some(9002))
        && matches!(r_str_ip, Ok(AddrTarget::Ready(ref v)) if v.first() == Some(&SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8080, 0, 0))))
        && matches!(r_pair_ip, Ok(AddrTarget::Ready(ref v)) if v.first() == Some(&SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8080, 0, 0))))
        && matches!(r_pair_host, Ok(AddrTarget::Lookup { ref host, port: 443 }) if host == "localhost")
        && matches!(r_string_host, Ok(AddrTarget::Lookup { ref host, port: 80 }) if host == "localhost")
        && matches!(r_resolved, Ok(ref v) if v.first().map(|a| a.port()) == Some(7070))
        && err_empty_slice
        && err_empty_host
        && err_no_colon
        && err_unbracketed_v6
        && err_bad_port;

    let _ = to_string_check(String::from("127.0.0.1:80"));

    RpcOutcome::ok_with(|w| w.write_bool(targets_ok))
}

fn to_string_check(s: String) -> bool {
    s.to_addr_target().is_ok()
}
