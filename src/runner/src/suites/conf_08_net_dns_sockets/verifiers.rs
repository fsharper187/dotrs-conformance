use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

fn get_orig<'a>(resp: &'a FourEnvResponses) -> Result<&'a Result<RpcOutcome, String>, String> {
    resp.original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))
}

fn expect_ok<'a>(env: &str, res: &'a Result<RpcOutcome, String>) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok => Ok(o),
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.payload);
            Err(format!(
                "[{env}] Ok を期待しましたが {:?} でした: {detail}",
                o.status
            ))
        }
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn expect_err(env: &str, res: &Result<RpcOutcome, String>) -> Result<String, String> {
    match res {
        Ok(o) if o.status == RpcStatus::ExpectedError => {
            Ok(String::from_utf8_lossy(&o.payload).into_owned())
        }
        Ok(o) => Err(format!(
            "[{env}] ExpectedError を期待しましたが {:?} ({} bytes) でした",
            o.status,
            o.payload.len()
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn expect_ok_or_err<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok || o.status == RpcStatus::ExpectedError => Ok(o),
        Ok(o) => Err(format!("[{env}] 予期しないステータス {:?} です", o.status)),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn ensure_dotrs_3env_ok_same(resp: &FourEnvResponses) -> Result<&RpcOutcome, String> {
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    if w.payload != g.payload {
        return Err(String::from(
            "[dotrs-glibc] dotrs-win とペイロードが不一致です",
        ));
    }
    if w.payload != m.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-win とペイロードが不一致です",
        ));
    }
    Ok(w)
}

fn ensure_dotrs_3env_err_contains(resp: &FourEnvResponses, needle: &str) -> Result<(), String> {
    let w = expect_err("dotrs-win", &resp.win)?;
    let g = expect_err("dotrs-glibc", &resp.glibc)?;
    let m = expect_err("dotrs-musl", &resp.musl)?;
    for (env, msg) in [("dotrs-win", w), ("dotrs-glibc", g), ("dotrs-musl", m)] {
        if !needle.is_empty() && !msg.contains(needle) {
            return Err(format!(
                "[{env}] エラー詳細に '{needle}' が含まれません: {msg}"
            ));
        }
    }
    Ok(())
}

// --- System.Net 検証関数群 ---

pub(super) fn verify_dns_localhost(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let addrs = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        let has_loopback = addrs.iter().any(|s| s == "127.0.0.1" || s == "::1");
        if !has_loopback {
            return Err(format!(
                "[{env}] localhost 解決結果にループバックアドレスが含まれません: {addrs:?}"
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_dns_bracketed_v6(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    let _ = expect_ok_or_err("csharp", orig)?;

    let out = ensure_dotrs_3env_ok_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let addrs = r.read_string_array()?;
    r.ensure_exhausted()?;
    if addrs != [String::from("::1")] {
        return Err(format!(
            "[dotrs] [::1] の解決結果が期待値 [\"::1\"] と一致しません: {addrs:?}"
        ));
    }
    Ok(())
}

pub(super) fn verify_dns_empty_rejected(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    let _ = expect_ok_or_err("csharp", orig)?;
    ensure_dotrs_3env_err_contains(resp, "InvalidInput")
}

pub(super) fn verify_dotrs_dns_lookup_v4_8080(resp: &FourEnvResponses) -> Result<(), String> {
    verify_dotrs_lookup_exact(resp, "127.0.0.1:8080")
}

pub(super) fn verify_dotrs_dns_lookup_v6_443(resp: &FourEnvResponses) -> Result<(), String> {
    verify_dotrs_lookup_exact(resp, "[::1]:443")
}

fn verify_dotrs_lookup_exact(resp: &FourEnvResponses, expected: &str) -> Result<(), String> {
    let out = ensure_dotrs_3env_ok_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let addrs = r.read_string_array()?;
    r.ensure_exhausted()?;
    if addrs.len() != 1 || addrs.first().map(String::as_str) != Some(expected) {
        return Err(format!(
            "[dotrs] lookup_host 結果不正: actual={addrs:?}, expected=[\"{expected}\"]"
        ));
    }
    Ok(())
}

pub(super) fn verify_dotrs_dns_lookup_localhost_9090(
    resp: &FourEnvResponses,
) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let addrs = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        let has_loopback = addrs
            .iter()
            .any(|s| s == "127.0.0.1:9090" || s == "[::1]:9090");
        if !has_loopback {
            return Err(format!(
                "[{env}] localhost:9090 解決結果にループバックが含まれません: {addrs:?}"
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_dotrs_dns_lookup_invalid_input(resp: &FourEnvResponses) -> Result<(), String> {
    ensure_dotrs_3env_err_contains(resp, "InvalidInput")
}

pub(super) fn verify_ipnet_contains_v4_mapped_false(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    let o = expect_ok("csharp", orig)?;
    let mut r_orig = PayloadReader::new(&o.payload);
    let orig_val = r_orig.read_bool()?;
    r_orig.ensure_exhausted()?;
    if !orig_val {
        return Err(String::from(
            "[csharp] ::ffff:192.168.1.1 に対し true を期待しましたが false でした",
        ));
    }

    let out = ensure_dotrs_3env_ok_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let dotrs_val = r.read_bool()?;
    r.ensure_exhausted()?;
    if dotrs_val {
        return Err(String::from(
            "[dotrs] IPv4 射影 IPv6 アドレスに対し false を期待しましたが true でした",
        ));
    }
    Ok(())
}

pub(super) fn verify_ipnet_extended(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_ok_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let all_ok = r.read_bool()?;
    let v4_str = r.read_str()?;
    let v6_str = r.read_str()?;
    let errs = r.read_string_array()?;
    r.ensure_exhausted()?;

    if !all_ok || v4_str != "192.168.10.0/24" || v6_str != "2001:db8::/32" || errs.len() != 4 {
        return Err(format!(
            "[dotrs] IPNetwork.Extended 検証失敗: all_ok={all_ok}, v4={v4_str}, v6={v6_str}, errs={errs:?}"
        ));
    }
    if errs.iter().any(|m| m.is_empty()) {
        return Err(format!(
            "[dotrs] IpNetworkError Display 文字列が空です: {errs:?}"
        ));
    }
    Ok(())
}

pub(super) fn verify_ip_v4_mapped_canonical(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    let o = expect_ok("csharp", orig)?;
    let mut r_orig = PayloadReader::new(&o.payload);
    let _ = r_orig.read_bool()?;
    let _ = r_orig.read_bool()?;
    let _ = r_orig.read_bool()?;
    let _ = r_orig.read_bool()?;
    let orig_canon = r_orig.read_str()?;
    let _ = r_orig.read_bytes()?;
    r_orig.ensure_exhausted()?;
    if orig_canon != "127.0.0.1" {
        return Err(format!("[csharp] canonical 不一致: {orig_canon}"));
    }

    let out = ensure_dotrs_3env_ok_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let is_v4 = r.read_bool()?;
    let is_loopback = r.read_bool()?;
    let is_unspec = r.read_bool()?;
    let is_mcast = r.read_bool()?;
    let canon = r.read_str()?;
    let bytes = r.read_bytes()?;
    r.ensure_exhausted()?;

    if is_v4 || is_loopback || is_unspec || is_mcast || canon != "127.0.0.1" || bytes.len() != 16 {
        return Err(format!(
            "[dotrs] IPv4-mapped 検証失敗: is_v4={is_v4}, canon={canon}, len={}",
            bytes.len()
        ));
    }
    Ok(())
}

pub(super) fn verify_ip_short_rejected(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    let o = expect_ok("csharp", orig)?;
    let mut r = PayloadReader::new(&o.payload);
    let _ = r.read_bool()?;
    let _ = r.read_bool()?;
    let _ = r.read_bool()?;
    let _ = r.read_bool()?;
    let canon = r.read_str()?;
    let _ = r.read_bytes()?;
    r.ensure_exhausted()?;
    if canon != "1.2.0.3" {
        return Err(format!("[csharp] 省略 IPv4 正規化不一致: {canon}"));
    }
    ensure_dotrs_3env_err_contains(resp, "invalid IP address syntax")
}

pub(super) fn verify_socket_addr_strict_rejected(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    let o = expect_ok("csharp", orig)?;
    let mut r = PayloadReader::new(&o.payload);
    let _ = r.read_str()?;
    let port = r.read_u16()?;
    let _ = r.read_bool()?;
    let _ = r.read_str()?;
    r.ensure_exhausted()?;
    if port != 0 {
        return Err(format!("[csharp] 既定ポート不一致: {port}"));
    }
    ensure_dotrs_3env_err_contains(resp, "invalid socket address syntax")
}

pub(super) fn verify_dotrs_bool_true(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_ok_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let ok = r.read_bool()?;
    r.ensure_exhausted()?;
    if !ok {
        return Err(String::from(
            "[dotrs] 期待値 true に対し false が返されました",
        ));
    }
    Ok(())
}

pub(super) fn verify_dotrs_ip_mutators(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_ok_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let ok = r.read_bool()?;
    let sa = r.read_str()?;
    let sa4 = r.read_str()?;
    let sa6 = r.read_str()?;
    r.ensure_exhausted()?;

    if !ok || sa != "[::1]:8443" || sa4 != "127.0.0.1:8080" || sa6 != "[::1%3]:9443" {
        return Err(format!(
            "[dotrs] IpAddresses.MutatorsAndV6 失敗: ok={ok}, sa={sa}, sa4={sa4}, sa6={sa6}"
        ));
    }
    Ok(())
}

// --- System.Net.Sockets 検証関数群 ---

pub(super) fn verify_dotrs_incoming_echo_hello(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_ok_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let peer_ok = r.read_bool()?;
    let echoed = r.read_bytes()?;
    r.ensure_exhausted()?;
    if !peer_ok || echoed != b"INCOMING-HELLO" {
        return Err(format!(
            "[dotrs] Incoming エコー結果不一致: peer_ok={peer_ok}, len={}",
            echoed.len()
        ));
    }
    Ok(())
}

pub(super) fn verify_timeout_zero_rejected(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    let o = expect_ok("csharp", orig)?;
    let mut r_orig = PayloadReader::new(&o.payload);
    let orig_ok = r_orig.read_bool()?;
    r_orig.ensure_exhausted()?;
    if !orig_ok {
        return Err(String::from(
            "[csharp] ReceiveTimeout=0 が期待通り成功しませんでした",
        ));
    }
    ensure_dotrs_3env_err_contains(resp, "InvalidInput")
}

pub(super) fn verify_local_ip_for_loopback(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_ok_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let ip1 = r.read_str()?;
    let ip2 = r.read_str()?;
    r.ensure_exhausted()?;
    if ip1 != "127.0.0.1" || ip2 != "127.0.0.1" {
        return Err(format!(
            "[dotrs] local_ip_for(127.0.0.1) 不一致: ip1={ip1}, ip2={ip2}"
        ));
    }
    Ok(())
}

pub(super) fn verify_primary_local_ips(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let entries: Vec<(bool, bool, String)> = {
            let mut tmp = Vec::with_capacity(3);
            for _ in 0..3 {
                let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
                let valid = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
                let detail = r.read_string().map_err(|e| format!("[{env}] {e}"))?;
                tmp.push((ok, valid, detail));
            }
            tmp
        };
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

        for (idx, (ok, valid, detail)) in entries.iter().enumerate() {
            if !*valid || detail.is_empty() {
                return Err(format!(
                    "[{env}] primary_local_ip[{idx}] 検証不正: ok={ok}, valid={valid}, detail={detail}"
                ));
            }
        }
    }
    Ok(())
}
