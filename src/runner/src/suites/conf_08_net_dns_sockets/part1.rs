use alloc::format;

use crate::engine::{CompareMode, SuiteRegistry};

use super::verifiers;

const NS_NET: &str = "System.Net";

/// `System.Net` 名前空間の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    // --- Dns ---
    for (suffix, is_async) in [("sync", false), ("async", true)] {
        reg.add(
            NS_NET,
            "System.Net.Dns.GetHostAddresses",
            format!("literal_ipv4_{suffix}"),
            CompareMode::Exact,
            format!("host=\"127.0.0.1\", async={is_async}"),
            |w| {
                w.write_str("127.0.0.1");
                w.write_bool(is_async);
            },
        );
        reg.add(
            NS_NET,
            "System.Net.Dns.GetHostAddresses",
            format!("literal_ipv6_{suffix}"),
            CompareMode::Exact,
            format!("host=\"::1\", async={is_async}"),
            |w| {
                w.write_str("::1");
                w.write_bool(is_async);
            },
        );
        reg.add_with_verifier(
            NS_NET,
            "System.Net.Dns.GetHostAddresses",
            format!("bracketed_ipv6_{suffix}"),
            CompareMode::Changed,
            format!("host=\"[::1]\", async={is_async}"),
            |w| {
                w.write_str("[::1]");
                w.write_bool(is_async);
            },
            verifiers::verify_dns_bracketed_v6,
        );
        reg.add_with_verifier(
            NS_NET,
            "System.Net.Dns.GetHostAddresses",
            format!("localhost_loopback_{suffix}"),
            CompareMode::Changed,
            format!("host=\"localhost\", async={is_async}"),
            |w| {
                w.write_str("localhost");
                w.write_bool(is_async);
            },
            verifiers::verify_dns_localhost,
        );
        reg.add_with_verifier(
            NS_NET,
            "System.Net.Dns.GetHostAddresses",
            format!("empty_host_{suffix}"),
            CompareMode::Changed,
            format!("host=\"\", async={is_async}"),
            |w| {
                w.write_str("");
                w.write_bool(is_async);
            },
            verifiers::verify_dns_empty_rejected,
        );
    }

    reg.add(
        NS_NET,
        "System.Net.Dns.GetHostAddresses",
        "nul_byte_host_error",
        CompareMode::Error,
        "host=\"local\\0host\"",
        |w| {
            w.write_str("local\0host");
            w.write_bool(false);
        },
    );
    reg.add(
        NS_NET,
        "System.Net.Dns.GetHostAddresses",
        "nonexistent_invalid_host_error",
        CompareMode::Error,
        "host=\"nonexistent.invalid\"",
        |w| {
            w.write_str("nonexistent.invalid");
            w.write_bool(false);
        },
    );

    // Dns.LookupHost (DotrsOnly)
    for (suffix, is_async) in [("sync", false), ("async", true)] {
        reg.add_with_verifier(
            NS_NET,
            "System.Net.Dns.LookupHost",
            format!("lookup_v4_8080_{suffix}"),
            CompareMode::DotrsOnly,
            format!("host=\"127.0.0.1\", port=8080, async={is_async}"),
            |w| {
                w.write_str("127.0.0.1");
                w.write_u16(8080);
                w.write_bool(is_async);
            },
            verifiers::verify_dotrs_dns_lookup_v4_8080,
        );
        reg.add_with_verifier(
            NS_NET,
            "System.Net.Dns.LookupHost",
            format!("lookup_bracketed_v6_443_{suffix}"),
            CompareMode::DotrsOnly,
            format!("host=\"[::1]\", port=443, async={is_async}"),
            |w| {
                w.write_str("[::1]");
                w.write_u16(443);
                w.write_bool(is_async);
            },
            verifiers::verify_dotrs_dns_lookup_v6_443,
        );
    }
    reg.add_with_verifier(
        NS_NET,
        "System.Net.Dns.LookupHost",
        "lookup_localhost_9090",
        CompareMode::DotrsOnly,
        "host=\"localhost\", port=9090, async=false",
        |w| {
            w.write_str("localhost");
            w.write_u16(9090);
            w.write_bool(false);
        },
        verifiers::verify_dotrs_dns_lookup_localhost_9090,
    );
    reg.add_with_verifier(
        NS_NET,
        "System.Net.Dns.LookupHost",
        "lookup_empty_invalid_input",
        CompareMode::DotrsOnly,
        "host=\"\", port=80, async=false",
        |w| {
            w.write_str("");
            w.write_u16(80);
            w.write_bool(false);
        },
        verifiers::verify_dotrs_dns_lookup_invalid_input,
    );
    reg.add_with_verifier(
        NS_NET,
        "System.Net.Dns.LookupHost",
        "lookup_nul_invalid_input",
        CompareMode::DotrsOnly,
        "host=\"a\\0b\", port=80, async=true",
        |w| {
            w.write_str("a\0b");
            w.write_u16(80);
            w.write_bool(true);
        },
        verifiers::verify_dotrs_dns_lookup_invalid_input,
    );

    // --- IPNetwork ---
    for (name, cidr) in [
        ("v4_24", "192.168.1.0/24"),
        ("v4_0_min", "0.0.0.0/0"),
        ("v4_32_max", "10.0.0.1/32"),
        ("v6_32", "2001:db8::/32"),
        ("v6_0_min", "::/0"),
        ("v6_128_max", "::1/128"),
        ("nonzero_host_bits_v4_24", "192.168.1.42/24"),
        ("nonzero_host_bits_v4_16", "10.20.30.40/16"),
        ("nonzero_host_bits_v6_32", "2001:db8:abcd:1::1/32"),
    ] {
        reg.add(
            NS_NET,
            "System.Net.IPNetwork.ParseAndInspect",
            format!("parse_{name}"),
            CompareMode::Exact,
            format!("cidr=\"{cidr}\""),
            |w| w.write_str(cidr),
        );
    }

    for (name, bad_cidr) in [
        ("empty", ""),
        ("missing_slash", "192.168.1.0"),
        ("bad_ip", "999.999.999.999/24"),
        ("v4_prefix_33", "192.168.1.0/33"),
        ("negative_prefix", "192.168.1.0/-1"),
        ("empty_prefix", "192.168.1.0/"),
        ("v6_prefix_129", "2001:db8::/129"),
        ("extra_slash", "192.168.1.0/24/1"),
        ("leading_space", " 192.168.1.0/24"),
    ] {
        reg.add(
            NS_NET,
            "System.Net.IPNetwork.ParseAndInspect",
            format!("parse_error_{name}"),
            CompareMode::Error,
            format!("cidr=\"{bad_cidr}\""),
            |w| w.write_str(bad_cidr),
        );
    }

    for (name, addr, prefix) in [
        ("v4_8", "10.0.0.0", 8u8),
        ("v4_0", "0.0.0.0", 0u8),
        ("v6_10", "fe80::", 10u8),
        ("v6_128", "::1", 128u8),
        ("nonzero_host_v4", "192.168.1.42", 24u8),
        ("nonzero_host_v6", "2001:db8::1", 32u8),
    ] {
        reg.add(
            NS_NET,
            "System.Net.IPNetwork.Create",
            format!("create_{name}"),
            CompareMode::Exact,
            format!("addr=\"{addr}\", prefix={prefix}"),
            |w| {
                w.write_str(addr);
                w.write_u8(prefix);
            },
        );
    }

    for (name, addr, prefix) in [
        ("v4_33", "192.168.1.0", 33u8),
        ("v4_255", "192.168.1.0", 255u8),
        ("v6_129", "::1", 129u8),
    ] {
        reg.add(
            NS_NET,
            "System.Net.IPNetwork.Create",
            format!("create_error_{name}"),
            CompareMode::Error,
            format!("addr=\"{addr}\", prefix={prefix}"),
            |w| {
                w.write_str(addr);
                w.write_u8(prefix);
            },
        );
    }

    for (name, cidr, ip) in [
        ("v4_in_start", "192.168.1.0/24", "192.168.1.0"),
        ("v4_in_end", "192.168.1.0/24", "192.168.1.255"),
        ("v4_out", "192.168.1.0/24", "192.168.2.0"),
        ("v4_cross_v6", "192.168.1.0/24", "2001:db8::1"),
        ("v4_all_in", "0.0.0.0/0", "8.8.8.8"),
        ("v6_in", "2001:db8::/32", "2001:db8:ffff::1"),
        ("v6_out", "2001:db8::/32", "2001:db9::1"),
        ("v6_cross_v4", "2001:db8::/32", "192.0.2.1"),
        ("v6_all_in", "::/0", "::1"),
    ] {
        reg.add(
            NS_NET,
            "System.Net.IPNetwork.Contains",
            format!("contains_{name}"),
            CompareMode::Exact,
            format!("cidr=\"{cidr}\", ip=\"{ip}\""),
            |w| {
                w.write_str(cidr);
                w.write_str(ip);
            },
        );
    }

    reg.add_with_verifier(
        NS_NET,
        "System.Net.IPNetwork.Contains",
        "contains_v4_cross_mapped",
        CompareMode::Changed,
        "cidr=\"192.168.1.0/24\", ip=\"::ffff:192.168.1.1\" (dotrs仕様: false vs .NET: true)",
        |w| {
            w.write_str("192.168.1.0/24");
            w.write_str("::ffff:192.168.1.1");
        },
        verifiers::verify_ipnet_contains_v4_mapped_false,
    );

    reg.add_with_verifier(
        NS_NET,
        "System.Net.IPNetwork.Extended",
        "create_v4_v6_masks_contains_network_errors",
        CompareMode::DotrsOnly,
        "create_v4/v6, netmask_v4, broadcast_v4, last_address, contains_network, IpNetworkError",
        |_| {},
        verifiers::verify_ipnet_extended,
    );

    // --- IpAddresses & ToSocketAddrs ---
    for (name, text) in [
        ("v4_loopback", "127.0.0.1"),
        ("v4_unspecified", "0.0.0.0"),
        ("v4_multicast", "224.0.0.1"),
        ("v4_private", "192.168.1.10"),
        ("v6_loopback", "::1"),
        ("v6_unspecified", "::"),
        ("v6_multicast", "ff02::1"),
        ("v6_unicast", "2001:db8::1"),
    ] {
        reg.add(
            NS_NET,
            "System.Net.IpAddresses.ParseIpAndInspect",
            format!("ip_{name}"),
            CompareMode::Exact,
            format!("text=\"{text}\""),
            |w| w.write_str(text),
        );
    }

    reg.add_with_verifier(
        NS_NET,
        "System.Net.IpAddresses.ParseIpAndInspect",
        "ip_v4_mapped_canonical",
        CompareMode::Changed,
        "text=\"::ffff:127.0.0.1\"",
        |w| w.write_str("::ffff:127.0.0.1"),
        verifiers::verify_ip_v4_mapped_canonical,
    );

    for (name, bad_ip) in [
        ("empty", ""),
        ("octet_256", "256.0.0.1"),
        ("alpha", "not-an-ip"),
        ("double_colons", "1::2::3"),
    ] {
        reg.add(
            NS_NET,
            "System.Net.IpAddresses.ParseIpAndInspect",
            format!("ip_error_{name}"),
            CompareMode::Error,
            format!("text=\"{bad_ip}\""),
            |w| w.write_str(bad_ip),
        );
    }

    reg.add_with_verifier(
        NS_NET,
        "System.Net.IpAddresses.ParseIpAndInspect",
        "ip_error_short",
        CompareMode::Changed,
        "text=\"1.2.3\" (.NET 省略表記 1.2.0.3 受理 vs dotrs 4オクテット厳格拒否)",
        |w| w.write_str("1.2.3"),
        verifiers::verify_ip_short_rejected,
    );

    for (name, text) in [
        ("v4_8080", "127.0.0.1:8080"),
        ("v4_port_zero", "0.0.0.0:0"),
        ("v4_port_max", "255.255.255.255:65535"),
        ("v6_443", "[::1]:443"),
        ("v6_port_zero", "[::]:0"),
        ("v6_2001", "[2001:db8::1]:8080"),
    ] {
        reg.add(
            NS_NET,
            "System.Net.IpAddresses.ParseSocketAddr",
            format!("sa_{name}"),
            CompareMode::Exact,
            format!("text=\"{text}\""),
            |w| w.write_str(text),
        );
    }

    for (name, bad_sa) in [
        ("empty", ""),
        ("port_overflow", "127.0.0.1:65536"),
        ("bad_host", "invalid:80"),
    ] {
        reg.add(
            NS_NET,
            "System.Net.IpAddresses.ParseSocketAddr",
            format!("sa_error_{name}"),
            CompareMode::Error,
            format!("text=\"{bad_sa}\""),
            |w| w.write_str(bad_sa),
        );
    }

    for (name, text, desc) in [
        (
            "no_port",
            "127.0.0.1",
            "text=\"127.0.0.1\" (.NET ポート0補完 vs dotrs :port 明示必須)",
        ),
        (
            "unbracketed_v6",
            "::1:8080",
            "text=\"::1:8080\" (.NET ポート0解釈 vs dotrs [addr]:port 必須)",
        ),
        (
            "v6_no_port",
            "[::1]",
            "text=\"[::1]\" (.NET ポート0補完 vs dotrs :port 明示必須)",
        ),
    ] {
        reg.add_with_verifier(
            NS_NET,
            "System.Net.IpAddresses.ParseSocketAddr",
            format!("sa_error_{name}"),
            CompareMode::Changed,
            desc,
            |w| w.write_str(text),
            verifiers::verify_socket_addr_strict_rejected,
        );
    }

    reg.add_with_verifier(
        NS_NET,
        "System.Net.IpAddresses.MutatorsAndV6",
        "mutators_and_v6_segments",
        CompareMode::DotrsOnly,
        "SocketAddr/V4/V6 セッタ, to_ipv6_mapped, segments, AddrParseError",
        |_| {},
        verifiers::verify_dotrs_ip_mutators,
    );

    reg.add_with_verifier(
        NS_NET,
        "System.Net.ToSocketAddrs.InspectTargets",
        "addr_target_variants_and_errors",
        CompareMode::DotrsOnly,
        "ToSocketAddrs 全実装型・Ready/Lookup 変換・InvalidInput 境界",
        |_| {},
        verifiers::verify_dotrs_bool_true,
    );
}
