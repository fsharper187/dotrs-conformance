use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter};

use super::{NS, ensure_dotrs_three_error, ensure_dotrs_three_ok, expect_ok_env, expect_orig};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    // UriBuilder::Modify (Exact & Error)
    reg.add(
        NS,
        "System.UriBuilder.Modify",
        "default_builder",
        CompareMode::Exact,
        "UriBuilder::new()",
        |w| write_builder_modify_args(w, None, None, None, None, None, None, None),
    );
    reg.add(
        NS,
        "System.UriBuilder.Modify",
        "parse_and_upgrade_scheme_port",
        CompareMode::Exact,
        "http://api.example.com/users -> https:8443",
        |w| {
            write_builder_modify_args(
                w,
                Some("http://api.example.com/users"),
                Some("https"),
                None,
                None,
                Some(Some(8443)),
                None,
                None,
            );
        },
    );
    reg.add(
        NS,
        "System.UriBuilder.Modify",
        "ipv6_auto_brackets",
        CompareMode::Exact,
        "host=2001:db8::1 (自動ブラケット補完)",
        |w| {
            write_builder_modify_args(
                w,
                None,
                Some("https"),
                None,
                Some("2001:db8::1"),
                Some(Some(8443)),
                None,
                None,
            );
        },
    );
    reg.add(
        NS,
        "System.UriBuilder.Modify",
        "userinfo_path_fragment_set",
        CompareMode::Exact,
        "user_info=alice:token, path=v2/health, fragment=#sec-1",
        |w| {
            write_builder_modify_args(
                w,
                None,
                None,
                Some(Some("alice:token")),
                Some("example.com"),
                None,
                Some("v2/health"),
                Some(Some("#sec-1")),
            );
        },
    );
    reg.add(
        NS,
        "System.UriBuilder.Modify",
        "clear_userinfo_port_fragment",
        CompareMode::Exact,
        "user_info=None, port=None, fragment=None",
        |w| {
            write_builder_modify_args(
                w,
                Some("https://alice:pw@example.com:8443/v1#top"),
                None,
                Some(None),
                None,
                Some(None),
                None,
                Some(None),
            );
        },
    );
    reg.add(
        NS,
        "System.UriBuilder.Modify",
        "invalid_host_crlf_error",
        CompareMode::Error,
        "host=example.com\\r\\n",
        |w| {
            write_builder_modify_args(
                w,
                None,
                Some("https"),
                None,
                Some("example.com\r\n"),
                None,
                None,
                None,
            );
        },
    );
    reg.add(
        NS,
        "System.UriBuilder.Modify",
        "invalid_scheme_error",
        CompareMode::Error,
        "scheme=1bad",
        |w| {
            write_builder_modify_args(w, None, Some("1bad"), None, None, None, None, None);
        },
    );

    // UriBuilder::DotrsOps (DotrsOnly)
    reg.add_with_verifier(
        NS,
        "System.UriBuilder.DotrsOps",
        "append_segments_and_query_ops",
        CompareMode::DotrsOnly,
        "from_uri + clear_path + append_path_segment + add/set_query_param",
        |w| {
            write_dotrs_ops_args(
                w,
                Some("https://example.com/old/path?tag=old&tag=dup&page=1"),
                true,
                None,
                None,
                None,
                None,
                true,
                &["api", "a/b", "", "日本語 パス"],
                None,
                None,
                &[("extra", "1+2")],
                &[("tag", "new+v1")],
                false,
                Some(Some("sec")),
            );
        },
        verify_dotrs_builder_ops_ok,
    );
    reg.add_with_verifier(
        NS,
        "System.UriBuilder.DotrsOps",
        "query_params_object_and_clear",
        CompareMode::DotrsOnly,
        "QueryParams 適用後に clear_query で解除",
        |w| {
            write_dotrs_ops_args(
                w,
                None,
                false,
                Some("https"),
                None,
                Some("example.com"),
                None,
                false,
                &["items"],
                None,
                Some(&[("q", "rust")]),
                &[],
                &[],
                true,
                None,
            );
        },
        verify_dotrs_builder_cleared,
    );
    reg.add_with_verifier(
        NS,
        "System.UriBuilder.DotrsOps",
        "empty_scheme_missing_scheme_error",
        CompareMode::DotrsOnly,
        "scheme=\"\" -> MissingScheme",
        |w| {
            write_dotrs_ops_args(
                w,
                None,
                false,
                Some(""),
                None,
                None,
                None,
                false,
                &[],
                None,
                None,
                &[],
                &[],
                false,
                None,
            );
        },
        |r| ensure_dotrs_three_error(r, Some("MissingScheme")),
    );
    reg.add_with_verifier(
        NS,
        "System.UriBuilder.DotrsOps",
        "host_slash_invalid_host_error",
        CompareMode::DotrsOnly,
        "host=\"a/b\" -> InvalidHost",
        |w| {
            write_dotrs_ops_args(
                w,
                None,
                false,
                None,
                None,
                Some("a/b"),
                None,
                false,
                &[],
                None,
                None,
                &[],
                &[],
                false,
                None,
            );
        },
        |r| ensure_dotrs_three_error(r, Some("InvalidHost")),
    );
    reg.add_with_verifier(
        NS,
        "System.UriBuilder.DotrsOps",
        "query_hash_invalid_char_error",
        CompareMode::DotrsOnly,
        "raw_query=\"a=1#frag\" -> InvalidCharacter",
        |w| {
            write_dotrs_ops_args(
                w,
                None,
                false,
                None,
                None,
                None,
                None,
                false,
                &[],
                Some(Some("a=1#frag")),
                None,
                &[],
                &[],
                false,
                None,
            );
        },
        |r| ensure_dotrs_three_error(r, Some("InvalidCharacter")),
    );

    // QueryParams::ParseCompare (Changed)
    reg.add_with_verifier(
        NS,
        "System.QueryParams.ParseCompare",
        "url_query_plus_literal_vs_form",
        CompareMode::Changed,
        "?msg=hello+world%21&flag (dotrs parse は '+' 保持、C# は空白化)",
        |w| {
            w.write_str("?msg=hello+world%21&flag");
            w.write_bool(false);
        },
        verify_qp_url_plus_changed,
    );
    reg.add_with_verifier(
        NS,
        "System.QueryParams.ParseCompare",
        "form_urlencoded_plus_space",
        CompareMode::Changed,
        "msg=hello+world%21&k=%E6%97%A5%E6%9C%AC%E8%AA%9E&plus=1%2B1 (form_urlencoded)",
        |w| {
            w.write_str("msg=hello+world%21&k=%E6%97%A5%E6%9C%AC%E8%AA%9E&plus=1%2B1");
            w.write_bool(true);
        },
        verify_qp_form_match,
    );

    // QueryParams::Operations (DotrsOnly)
    reg.add_with_verifier(
        NS,
        "System.QueryParams.Operations",
        "all_methods_and_errors",
        CompareMode::DotrsOnly,
        "QueryParams 全メソッド・順序保持・重複キー・エラー境界",
        |_| {},
        verify_all_flags_true,
    );
}

#[allow(clippy::too_many_arguments)]
fn write_builder_modify_args(
    w: &mut PayloadWriter,
    base_uri: Option<&str>,
    scheme: Option<&str>,
    user_info: Option<Option<&str>>,
    host: Option<&str>,
    port: Option<Option<u16>>,
    path: Option<&str>,
    fragment: Option<Option<&str>>,
) {
    w.write_option(base_uri.as_ref(), |wr, s| wr.write_str(s));
    w.write_option(scheme.as_ref(), |wr, s| wr.write_str(s));
    match user_info {
        Some(inner) => {
            w.write_bool(true);
            w.write_option(inner.as_ref(), |wr, s| wr.write_str(s));
        }
        None => w.write_bool(false),
    }
    w.write_option(host.as_ref(), |wr, s| wr.write_str(s));
    match port {
        Some(inner) => {
            w.write_bool(true);
            w.write_option(inner.as_ref(), |wr, p| wr.write_u16(*p));
        }
        None => w.write_bool(false),
    }
    w.write_option(path.as_ref(), |wr, s| wr.write_str(s));
    match fragment {
        Some(inner) => {
            w.write_bool(true);
            w.write_option(inner.as_ref(), |wr, s| wr.write_str(s));
        }
        None => w.write_bool(false),
    }
}

#[allow(clippy::too_many_arguments)]
fn write_dotrs_ops_args(
    w: &mut PayloadWriter,
    base_uri: Option<&str>,
    use_from_uri: bool,
    scheme: Option<&str>,
    user_info: Option<Option<&str>>,
    host: Option<&str>,
    port: Option<Option<u16>>,
    clear_path: bool,
    segments: &[&str],
    raw_query: Option<Option<&str>>,
    query_params_obj: Option<&[(&str, &str)]>,
    add_params: &[(&str, &str)],
    set_params: &[(&str, &str)],
    clear_query: bool,
    fragment: Option<Option<&str>>,
) {
    w.write_option(base_uri.as_ref(), |wr, s| wr.write_str(s));
    w.write_bool(use_from_uri);
    w.write_option(scheme.as_ref(), |wr, s| wr.write_str(s));
    match user_info {
        Some(inner) => {
            w.write_bool(true);
            w.write_option(inner.as_ref(), |wr, s| wr.write_str(s));
        }
        None => w.write_bool(false),
    }
    w.write_option(host.as_ref(), |wr, s| wr.write_str(s));
    match port {
        Some(inner) => {
            w.write_bool(true);
            w.write_option(inner.as_ref(), |wr, p| wr.write_u16(*p));
        }
        None => w.write_bool(false),
    }
    w.write_bool(clear_path);
    w.write_str_array(segments);
    match raw_query {
        Some(inner) => {
            w.write_bool(true);
            w.write_option(inner.as_ref(), |wr, s| wr.write_str(s));
        }
        None => w.write_bool(false),
    }
    match query_params_obj {
        Some(entries) => {
            w.write_bool(true);
            w.write_array(entries, |wr, (k, v)| {
                wr.write_str(k);
                wr.write_str(v);
            });
        }
        None => w.write_bool(false),
    }
    w.write_array(add_params, |wr, (k, v)| {
        wr.write_str(k);
        wr.write_str(v);
    });
    w.write_array(set_params, |wr, (k, v)| {
        wr.write_str(k);
        wr.write_str(v);
    });
    w.write_bool(clear_query);
    match fragment {
        Some(inner) => {
            w.write_bool(true);
            w.write_option(inner.as_ref(), |wr, s| wr.write_str(s));
        }
        None => w.write_bool(false),
    }
}

pub fn read_kv_pairs(r: &mut PayloadReader<'_>) -> Result<Vec<(String, String)>, String> {
    r.read_array(|rd| {
        let k = rd.read_string()?;
        let v = rd.read_string()?;
        Ok((k, v))
    })
}

fn verify_dotrs_builder_ops_ok(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let as_str = r.read_str()?;
    let host_header = r.read_str()?;
    let path = r.read_str()?;
    let query = r.read_option(|rd| rd.read_string())?;
    let pairs = read_kv_pairs(&mut r)?;
    let frag = r.read_option(|rd| rd.read_string())?;
    r.ensure_exhausted()?;
    if path != "/api/a%2Fb/%E6%97%A5%E6%9C%AC%E8%AA%9E%20%E3%83%91%E3%82%B9"
        || host_header != "example.com"
        || query.as_deref() != Some("tag=new%2Bv1&page=1&extra=1%2B2")
        || frag.as_deref() != Some("sec")
        || pairs.len() != 3
    {
        return Err(format!(
            "UriBuilder::DotrsOps 期待値不一致: as_str={as_str}, path={path}, query={query:?}, pairs={pairs:?}"
        ));
    }
    Ok(())
}

fn verify_dotrs_builder_cleared(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let as_str = r.read_str()?;
    let _hh = r.read_str()?;
    let path = r.read_str()?;
    let query = r.read_option(|rd| rd.read_string())?;
    let pairs = read_kv_pairs(&mut r)?;
    let _frag = r.read_option(|rd| rd.read_string())?;
    r.ensure_exhausted()?;
    if as_str != "https://example.com/items"
        || path != "/items"
        || query.is_some()
        || !pairs.is_empty()
    {
        return Err(format!(
            "clear_query 期待値不一致: as_str={as_str}, query={query:?}"
        ));
    }
    Ok(())
}

fn verify_qp_url_plus_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let o_pairs = read_kv_pairs(&mut ro)?;
    let _o_enc = ro.read_str()?;
    ro.ensure_exhausted()?;
    if o_pairs.first().map(|(k, v)| (k.as_str(), v.as_str())) != Some(("msg", "hello world!")) {
        return Err(format!(
            "[csharp] HttpUtility.ParseQueryString 期待値不一致: {o_pairs:?}"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let d_pairs = read_kv_pairs(&mut r)?;
    let _d_enc = r.read_str()?;
    r.ensure_exhausted()?;
    if d_pairs.len() != 2
        || d_pairs.first().map(|(k, v)| (k.as_str(), v.as_str())) != Some(("msg", "hello+world!"))
        || d_pairs.get(1).map(|(k, v)| (k.as_str(), v.as_str())) != Some(("flag", ""))
    {
        return Err(format!(
            "[dotrs] QueryParams::parse 期待値不一致: {d_pairs:?}"
        ));
    }
    Ok(())
}

fn verify_qp_form_match(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let orig_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&orig_out.payload);
    let o_pairs = read_kv_pairs(&mut ro)?;
    let _o_enc = ro.read_str()?;
    ro.ensure_exhausted()?;

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let d_pairs = read_kv_pairs(&mut r)?;
    let _d_enc = r.read_str()?;
    r.ensure_exhausted()?;

    if o_pairs != d_pairs
        || d_pairs.first().map(|(k, v)| (k.as_str(), v.as_str())) != Some(("msg", "hello world!"))
        || d_pairs.get(1).map(|(k, v)| (k.as_str(), v.as_str())) != Some(("k", "日本語"))
        || d_pairs.get(2).map(|(k, v)| (k.as_str(), v.as_str())) != Some(("plus", "1+1"))
    {
        return Err(format!(
            "form_urlencoded ペア不一致: csharp={o_pairs:?}, dotrs={d_pairs:?}"
        ));
    }
    Ok(())
}

fn verify_all_flags_true(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let flags = r.read_array(|rd| rd.read_bool())?;
    r.ensure_exhausted()?;
    for (idx, &ok) in flags.iter().enumerate() {
        if !ok {
            return Err(format!(
                "QueryParams::Operations チェック #{idx} が false でした"
            ));
        }
    }
    Ok(())
}
