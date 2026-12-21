use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::uri_builder_suite::read_kv_pairs;
use super::{
    NS, ensure_dotrs_three_error, ensure_dotrs_three_ok, expect_err_env, expect_ok_env, expect_orig,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    // Uri::ParseComponents (Exact)
    for (name, input) in [
        (
            "https_full_uppercase",
            "HTTPS://Example.COM:8443/api/v1/items?page=2#top",
        ),
        ("empty_path_root_slash", "https://example.com"),
        ("ipv6_loopback_port", "http://[::1]:8080/health"),
        ("userinfo_present", "https://alice:secret@example.com/repo"),
        ("ws_explicit_port", "ws://localhost:9000/stream"),
        ("file_local", "file:///tmp/sample.txt"),
        ("port_empty", "http://example.com:/"),
    ] {
        reg.add(
            NS,
            "System.Uri.ParseComponents",
            name,
            CompareMode::Exact,
            format!("input={input:?}"),
            |w| w.write_str(input),
        );
    }

    // ws / wss 既定ポート省略時は .NET が -1、dotrs が 80/443 を返す
    reg.add_with_verifier(
        NS,
        "System.Uri.ParseComponents",
        "ws_default_port_changed",
        CompareMode::Changed,
        "ws://localhost/stream (.NET Port=-1 vs dotrs Some(80))",
        |w| w.write_str("ws://localhost/stream"),
        |r| verify_uri_ws_default_port(r, 80, true, false),
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.ParseComponents",
        "wss_default_port_changed",
        CompareMode::Changed,
        "wss://example.com/ws (.NET Port=-1 vs dotrs Some(443))",
        |w| w.write_str("wss://example.com/ws"),
        |r| verify_uri_ws_default_port(r, 443, false, true),
    );

    // Uri::ParseComponents (Error)
    for (name, input) in [
        ("empty", ""),
        ("missing_scheme", "example.com/path"),
        ("invalid_scheme_digit", "1http://example.com"),
        ("empty_host", "http:///path"),
        ("unbracketed_ipv6", "http://::1/path"),
        ("unclosed_ipv6", "http://[::1/path"),
        ("port_out_of_range", "http://example.com:65536/"),
        ("port_non_digit", "http://example.com:abc/"),
    ] {
        reg.add(
            NS,
            "System.Uri.ParseComponents",
            name,
            CompareMode::Error,
            format!("input={input:?}"),
            |w| w.write_str(input),
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Uri.ParseComponents",
        "nul_byte",
        CompareMode::Changed,
        "input=\"http://example.com/\\0\" (.NET 受理 vs dotrs 制御文字 InvalidCharacter 遮断)",
        |w| w.write_str("http://example.com/\x00"),
        verify_uri_nul_byte_changed,
    );

    // Uri::ParseDotrsDetails (Changed)
    reg.add_with_verifier(
        NS,
        "System.Uri.ParseDotrsDetails",
        "authority_userinfo_and_host_header",
        CompareMode::Changed,
        "https://user@example.com:443/v1",
        |w| w.write_str("https://user@example.com:443/v1"),
        verify_dotrs_details_userinfo_default_port,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.ParseDotrsDetails",
        "ipv6_host_header_with_port",
        CompareMode::Changed,
        "http://[::1]:8080/health",
        |w| w.write_str("http://[::1]:8080/health"),
        verify_dotrs_details_ipv6,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.ParseDotrsDetails",
        "crlf_injection_blocked",
        CompareMode::Changed,
        "http://example.com/test\\r\\nEvil: 1",
        |w| w.write_str("http://example.com/test\r\nEvil: 1"),
        verify_dotrs_blocked_invalid_char,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.ParseDotrsDetails",
        "leading_space_blocked",
        CompareMode::Changed,
        "\" http://example.com/ \" (dotrs は空白拒否)",
        |w| w.write_str(" http://example.com/ "),
        verify_dotrs_blocked_invalid_char,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.ParseDotrsDetails",
        "path_space_blocked",
        CompareMode::Changed,
        "\"http://example.com/a b\" (dotrs は未エンコード空白拒否)",
        |w| w.write_str("http://example.com/a b"),
        verify_dotrs_blocked_invalid_char,
    );

    // Uri::ParseErrorVariant (DotrsOnly)
    let uri_err_variants: &[(&str, &str, fn(&FourEnvResponses) -> Result<(), String>)] = &[
        ("empty", "", |r| ensure_dotrs_three_error(r, Some("Empty"))),
        ("missing_scheme", "/relative/path", |r| {
            ensure_dotrs_three_error(r, Some("MissingScheme"))
        }),
        ("invalid_scheme", "1http://example.com", |r| {
            ensure_dotrs_three_error(r, Some("InvalidScheme"))
        }),
        ("empty_host", "http:///path", |r| {
            ensure_dotrs_three_error(r, Some("EmptyHost"))
        }),
        ("invalid_host", "http://::1/path", |r| {
            ensure_dotrs_three_error(r, Some("InvalidHost"))
        }),
        ("invalid_port", "http://example.com:70000/", |r| {
            ensure_dotrs_three_error(r, Some("InvalidPort"))
        }),
        ("invalid_char", "http://example.com/a b", |r| {
            ensure_dotrs_three_error(r, Some("InvalidCharacter"))
        }),
    ];
    for &(name, input, verifier) in uri_err_variants {
        reg.add_with_verifier(
            NS,
            "System.Uri.ParseErrorVariant",
            name,
            CompareMode::DotrsOnly,
            format!("input={input:?}"),
            |w| w.write_str(input),
            verifier,
        );
    }

    // Uri::Resolve
    let base = "https://example.com:8443/api/v1/items?page=2#top";
    for (name, rel) in [
        ("parent_relative", "../users?active=true"),
        ("root_relative", "/login?redirect=other"),
        ("scheme_relative", "//cdn.example.com/app.js"),
        ("query_only", "?page=3"),
        ("fragment_only", "#bottom"),
        ("excess_dotdot", "../../../../x"),
        ("dot_segments", "./sub/./file"),
        ("absolute_override", "http://other.org/x"),
    ] {
        reg.add(
            NS,
            "System.Uri.Resolve",
            name,
            CompareMode::Exact,
            format!("base={base}, ref={rel:?}"),
            |w| {
                w.write_str(base);
                w.write_str(rel);
            },
        );
    }
    reg.add_with_verifier(
        NS,
        "System.Uri.Resolve",
        "empty_ref_strips_fragment",
        CompareMode::Changed,
        "base=#top + ref=\"\" -> フラグメント除去",
        |w| {
            w.write_str(base);
            w.write_str("");
        },
        verify_resolve_empty_ref,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.Resolve",
        "crlf_ref_rejected",
        CompareMode::Changed,
        "ref=\"../bad\\r\\n\"",
        |w| {
            w.write_str(base);
            w.write_str("../bad\r\n");
        },
        verify_dotrs_blocked_invalid_char,
    );

    // Uri::EncodeComponent & DecodeComponent
    for (name, raw) in [
        ("empty", ""),
        (
            "unreserved",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~",
        ),
        ("multibyte_and_reserved", "日本語 & Rust=100%"),
        ("emoji_space", "hello world🚀"),
    ] {
        reg.add(
            NS,
            "System.Uri.EncodeComponent",
            name,
            CompareMode::Exact,
            format!("input={raw:?}"),
            |w| w.write_str(raw),
        );
    }
    for (name, enc) in [
        ("empty", ""),
        (
            "multibyte_and_reserved",
            "%E6%97%A5%E6%9C%AC%E8%AA%9E%20%26%20Rust%3D100%25",
        ),
        ("plus_kept_literal", "a+b"),
    ] {
        reg.add(
            NS,
            "System.Uri.DecodeComponent",
            name,
            CompareMode::Exact,
            format!("input={enc:?}"),
            |w| w.write_str(enc),
        );
    }
    for (name, bad) in [
        ("invalid_hex_changed", "%ZZ"),
        ("truncated_pct_changed", "abc%2"),
        ("invalid_utf8_changed", "%FF%FE"),
    ] {
        reg.add_with_verifier(
            NS,
            "System.Uri.DecodeComponent",
            name,
            CompareMode::Changed,
            format!("input={bad:?} (.NET はパススルー、dotrs はエラー)"),
            |w| w.write_str(bad),
            verify_decode_invalid_changed,
        );
    }

    // Uri::FilePathRoundTrip (OsSpecific & Error)
    reg.add_with_verifier(
        NS,
        "System.Uri.FilePathRoundTrip",
        "windows_drive_path",
        CompareMode::OsSpecific,
        "C:\\data\\dotrs_test\\サンプル file.txt",
        |w| {
            w.write_u8(2);
            w.write_str("C:\\data\\dotrs_test\\サンプル file.txt");
        },
        verify_fp_win_drive,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.FilePathRoundTrip",
        "windows_unc_path",
        CompareMode::OsSpecific,
        "\\\\fileserver\\share\\docs\\readme.txt",
        |w| {
            w.write_u8(2);
            w.write_str("\\\\fileserver\\share\\docs\\readme.txt");
        },
        verify_fp_win_unc,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.FilePathRoundTrip",
        "linux_posix_path",
        CompareMode::OsSpecific,
        "/tmp/dotrs_test/サンプル file.txt",
        |w| {
            w.write_u8(2);
            w.write_str("/tmp/dotrs_test/サンプル file.txt");
        },
        verify_fp_linux_posix,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.FilePathRoundTrip",
        "to_file_path_unc_uri",
        CompareMode::OsSpecific,
        "file://fileserver/share/docs/readme.txt",
        |w| {
            w.write_u8(1);
            w.write_str("file://fileserver/share/docs/readme.txt");
        },
        verify_to_fp_unc,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.FilePathRoundTrip",
        "to_file_path_localhost_posix",
        CompareMode::OsSpecific,
        "file://localhost/tmp/test.txt",
        |w| {
            w.write_u8(1);
            w.write_str("file://localhost/tmp/test.txt");
        },
        verify_to_fp_localhost_posix,
    );

    for (name, mode, inp) in [
        ("relative_path_error", 0u8, "relative/sample.txt"),
        ("empty_path_error", 0, ""),
        ("non_file_scheme_error", 1, "https://example.com/a"),
        ("file_with_userinfo_error", 1, "file://user@localhost/tmp/a"),
        ("file_with_port_error", 1, "file://localhost:8080/tmp/a"),
        ("file_with_nul_error", 1, "file:///tmp/a%00b"),
    ] {
        reg.add(
            NS,
            "System.Uri.FilePathRoundTrip",
            name,
            CompareMode::Error,
            format!("mode={mode}, input={inp:?}"),
            |w| {
                w.write_u8(mode);
                w.write_str(inp);
            },
        );
    }

    // Uri::QueryParamsFromUri (DotrsOnly)
    reg.add_with_verifier(
        NS,
        "System.Uri.QueryParamsFromUri",
        "decode_multibyte_and_duplicate",
        CompareMode::DotrsOnly,
        "https://example.com/search?q=Rust%20%E6%A8%99%E6%BA%96&tag=a&tag=b",
        |w| w.write_str("https://example.com/search?q=Rust%20%E6%A8%99%E6%BA%96&tag=a&tag=b"),
        verify_uri_qp_ok,
    );
    reg.add_with_verifier(
        NS,
        "System.Uri.QueryParamsFromUri",
        "invalid_percent_error",
        CompareMode::DotrsOnly,
        "https://example.com/?bad=%ZZ",
        |w| w.write_str("https://example.com/?bad=%ZZ"),
        |r| ensure_dotrs_three_error(r, Some("InvalidPercentEncoding")),
    );
}

fn verify_uri_ws_default_port(
    resp: &FourEnvResponses,
    exp_port: u16,
    exp_ws: bool,
    exp_wss: bool,
) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_ok_env("csharp", orig)?;
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let _scheme = r.read_str()?;
    let _host = r.read_str()?;
    let port_or_def = r.read_option(|rd| rd.read_u16())?;
    let _path = r.read_str()?;
    let _query = r.read_option(|rd| rd.read_string())?;
    let _pq = r.read_str()?;
    let _frag = r.read_option(|rd| rd.read_string())?;
    let _ui = r.read_option(|rd| rd.read_string())?;
    let _is_http = r.read_bool()?;
    let _is_https = r.read_bool()?;
    let _is_file = r.read_bool()?;
    let is_ws = r.read_bool()?;
    let is_wss = r.read_bool()?;
    r.ensure_exhausted()?;
    if port_or_def != Some(exp_port) || is_ws != exp_ws || is_wss != exp_wss {
        return Err(format!(
            "ws/wss ポート不一致: port={port_or_def:?}, is_ws={is_ws}, is_wss={is_wss}"
        ));
    }
    Ok(())
}

fn verify_dotrs_details_userinfo_default_port(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let _o_abs = ro.read_str()?;
    let o_auth = ro.read_str()?;
    let _o_port = ro.read_option(|rd| rd.read_u16())?;
    let _o_hh = ro.read_str()?;
    ro.ensure_exhausted()?;
    if o_auth != "example.com" {
        return Err(format!("[csharp] Authority 不一致: {o_auth}"));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let as_str = r.read_str()?;
    let auth = r.read_str()?;
    let port = r.read_option(|rd| rd.read_u16())?;
    let host_header = r.read_str()?;
    r.ensure_exhausted()?;
    if as_str != "https://user@example.com:443/v1"
        || auth != "user@example.com:443"
        || port != Some(443)
        || host_header != "example.com"
    {
        return Err(format!(
            "[dotrs] Uri details 不一致: as_str={as_str}, auth={auth}, port={port:?}, host_header={host_header}"
        ));
    }
    Ok(())
}

fn verify_dotrs_details_ipv6(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_ok_env("csharp", orig)?;
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let as_str = r.read_str()?;
    let auth = r.read_str()?;
    let port = r.read_option(|rd| rd.read_u16())?;
    let host_header = r.read_str()?;
    r.ensure_exhausted()?;
    if as_str != "http://[::1]:8080/health"
        || auth != "[::1]:8080"
        || port != Some(8080)
        || host_header != "[::1]:8080"
    {
        return Err(format!(
            "[dotrs] IPv6 details 不一致: as_str={as_str}, auth={auth}, port={port:?}, host_header={host_header}"
        ));
    }
    Ok(())
}

fn verify_dotrs_blocked_invalid_char(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    match orig {
        Ok(_) => {}
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }
    ensure_dotrs_three_error(resp, Some("InvalidCharacter"))
}

fn verify_resolve_empty_ref(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_ok_env("csharp", orig)?;
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let as_str = r.read_str()?;
    let _s = r.read_str()?;
    let _h = r.read_str()?;
    let _p = r.read_option(|rd| rd.read_u16())?;
    let _pa = r.read_str()?;
    let q = r.read_option(|rd| rd.read_string())?;
    let f = r.read_option(|rd| rd.read_string())?;
    r.ensure_exhausted()?;
    if as_str != "https://example.com:8443/api/v1/items?page=2"
        || q.as_deref() != Some("page=2")
        || f.is_some()
    {
        return Err(format!(
            "[dotrs] 空参照解決結果が不正です: as_str={as_str}, frag={f:?}"
        ));
    }
    Ok(())
}

fn verify_decode_invalid_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_ok_env("csharp", orig)?;
    ensure_dotrs_three_error(resp, None)
}

fn verify_fp_win_drive(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o_out = expect_ok_env("csharp", orig)?;
    let w_out = expect_ok_env("dotrs-win", &resp.win)?;
    if o_out.payload != w_out.payload {
        return Err(String::from(
            "[dotrs-win] csharp と Windows ドライブパス往復が一致しません",
        ));
    }
    let _ = expect_err_env("dotrs-glibc", &resp.glibc)?;
    let _ = expect_err_env("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_fp_win_unc(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o_out = expect_ok_env("csharp", orig)?;
    let w_out = expect_ok_env("dotrs-win", &resp.win)?;
    if o_out.payload != w_out.payload {
        return Err(String::from(
            "[dotrs-win] csharp と Windows UNC パス往復が一致しません",
        ));
    }
    let _ = expect_err_env("dotrs-glibc", &resp.glibc)?;
    let _ = expect_err_env("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_fp_linux_posix(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_err_env("csharp", orig)?;
    let _ = expect_err_env("dotrs-win", &resp.win)?;
    let g_out = expect_ok_env("dotrs-glibc", &resp.glibc)?;
    let m_out = expect_ok_env("dotrs-musl", &resp.musl)?;
    if g_out.payload != m_out.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-glibc と POSIX パス往復が一致しません",
        ));
    }
    let mut r = PayloadReader::new(&g_out.payload);
    let uri_str = r.read_str()?;
    let restored = r.read_str()?;
    r.ensure_exhausted()?;
    if uri_str != "file:///tmp/dotrs_test/%E3%82%B5%E3%83%B3%E3%83%97%E3%83%AB%20file.txt"
        || restored != "/tmp/dotrs_test/サンプル file.txt"
    {
        return Err(format!(
            "Linux POSIX パス往復不一致: uri={uri_str}, restored={restored}"
        ));
    }
    Ok(())
}

fn verify_to_fp_unc(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o_out = expect_ok_env("csharp", orig)?;
    let w_out = expect_ok_env("dotrs-win", &resp.win)?;
    if o_out.payload != w_out.payload {
        return Err(String::from(
            "[dotrs-win] UNC 変換結果が csharp と一致しません",
        ));
    }
    let _ = expect_err_env("dotrs-glibc", &resp.glibc)?;
    let _ = expect_err_env("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_to_fp_localhost_posix(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    match orig {
        Ok(_) => {}
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }
    let _ = expect_err_env("dotrs-win", &resp.win)?;
    let g_out = expect_ok_env("dotrs-glibc", &resp.glibc)?;
    let m_out = expect_ok_env("dotrs-musl", &resp.musl)?;
    if g_out.payload != m_out.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-glibc と localhost パス変換が一致しません",
        ));
    }
    let mut r = PayloadReader::new(&g_out.payload);
    let path = r.read_str()?;
    r.ensure_exhausted()?;
    if path != "/tmp/test.txt" {
        return Err(format!("Linux localhost file URI 変換不一致: {path}"));
    }
    Ok(())
}

fn verify_uri_qp_ok(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let pairs = read_kv_pairs(&mut r)?;
    let encoded = r.read_str()?;
    r.ensure_exhausted()?;
    if pairs.len() != 3
        || pairs.first().map(|(k, v)| (k.as_str(), v.as_str())) != Some(("q", "Rust 標準"))
        || pairs.get(1).map(|(k, v)| (k.as_str(), v.as_str())) != Some(("tag", "a"))
        || pairs.get(2).map(|(k, v)| (k.as_str(), v.as_str())) != Some(("tag", "b"))
    {
        return Err(format!("Uri::query_params ペア不一致: {pairs:?}"));
    }
    if encoded != "q=Rust%20%E6%A8%99%E6%BA%96&tag=a&tag=b" {
        return Err(format!("Uri::query_params 再エンコード不一致: {encoded}"));
    }
    Ok(())
}

fn verify_uri_nul_byte_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_ok_env("csharp", orig)?;
    ensure_dotrs_three_error(resp, Some("InvalidCharacter"))
}
