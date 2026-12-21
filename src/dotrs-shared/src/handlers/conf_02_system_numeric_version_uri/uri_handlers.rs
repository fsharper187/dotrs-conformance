use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::{QueryParams, Uri, UriBuilder, UriError};

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Uri.ParseComponents", handle_uri_parse_components);
    reg.register(
        "System.Uri.ParseDotrsDetails",
        handle_uri_parse_dotrs_details,
    );
    reg.register("System.Uri.Resolve", handle_uri_resolve);
    reg.register("System.Uri.EncodeComponent", handle_uri_encode_component);
    reg.register("System.Uri.DecodeComponent", handle_uri_decode_component);
    reg.register(
        "System.Uri.FilePathRoundTrip",
        handle_uri_file_path_roundtrip,
    );
    reg.register(
        "System.Uri.ParseErrorVariant",
        handle_uri_parse_error_variant,
    );
    reg.register(
        "System.Uri.QueryParamsFromUri",
        handle_uri_query_params_from_uri,
    );

    reg.register("System.UriBuilder.Modify", handle_uri_builder_modify);
    reg.register("System.UriBuilder.DotrsOps", handle_uri_builder_dotrs_ops);

    reg.register(
        "System.QueryParams.ParseCompare",
        handle_query_params_parse_compare,
    );
    reg.register(
        "System.QueryParams.Operations",
        handle_query_params_operations,
    );
}

fn uri_err_name(err: UriError) -> &'static str {
    match err {
        UriError::Empty => "Empty",
        UriError::MissingScheme => "MissingScheme",
        UriError::InvalidScheme => "InvalidScheme",
        UriError::EmptyHost => "EmptyHost",
        UriError::InvalidHost => "InvalidHost",
        UriError::InvalidPort => "InvalidPort",
        UriError::InvalidCharacter => "InvalidCharacter",
        UriError::InvalidPercentEncoding => "InvalidPercentEncoding",
        UriError::InvalidUtf8 => "InvalidUtf8",
        UriError::InvalidFilePath => "InvalidFilePath",
    }
}

fn write_uri_common_fields(w: &mut PayloadWriter, uri: &Uri) {
    w.write_str(uri.scheme());
    w.write_str(uri.host());
    let port_or_def = uri.port_or_default();
    w.write_option(port_or_def.as_ref(), |wr, p| wr.write_u16(*p));
    w.write_str(uri.path());
    let query = uri.query();
    w.write_option(query.as_ref(), |wr, q| wr.write_str(q));
    w.write_str(uri.path_and_query());
    let fragment = uri.fragment();
    w.write_option(fragment.as_ref(), |wr, f| wr.write_str(f));
    let user_info = uri.user_info();
    w.write_option(user_info.as_ref(), |wr, ui| wr.write_str(ui));
    w.write_bool(uri.is_http());
    w.write_bool(uri.is_https());
    w.write_bool(uri.is_file());
    w.write_bool(uri.is_ws());
    w.write_bool(uri.is_wss());
}

fn handle_uri_parse_components(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match Uri::parse(input) {
        Ok(uri) => RpcOutcome::ok_with(|w| write_uri_common_fields(w, &uri)),
        Err(e) => RpcOutcome::expected_error(uri_err_name(e)),
    }
}

fn handle_uri_parse_dotrs_details(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match Uri::parse(input) {
        Ok(uri) => {
            let port = uri.port();
            RpcOutcome::ok_with(|w| {
                w.write_str(uri.as_str());
                w.write_str(uri.authority());
                w.write_option(port.as_ref(), |wr, p| wr.write_u16(*p));
                w.write_str(uri.host_header());
            })
        }
        Err(e) => RpcOutcome::expected_error(uri_err_name(e)),
    }
}

fn handle_uri_resolve(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let base_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ref_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let base_uri = match Uri::parse(base_str) {
        Ok(u) => u,
        Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
    };
    let resolved = match base_uri.resolve(ref_str) {
        Ok(u) => u,
        Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
    };

    RpcOutcome::ok_with(|w| {
        w.write_str(resolved.as_str());
        w.write_str(resolved.scheme());
        w.write_str(resolved.host());
        let port_or_def = resolved.port_or_default();
        w.write_option(port_or_def.as_ref(), |wr, p| wr.write_u16(*p));
        w.write_str(resolved.path());
        let q = resolved.query();
        w.write_option(q.as_ref(), |wr, s| wr.write_str(s));
        let f = resolved.fragment();
        w.write_option(f.as_ref(), |wr, s| wr.write_str(s));
    })
}

fn handle_uri_encode_component(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let encoded = Uri::encode_component(input);
    RpcOutcome::ok_with(|w| w.write_str(&encoded))
}

fn handle_uri_decode_component(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match Uri::decode_component(input) {
        Ok(decoded) => RpcOutcome::ok_with(|w| w.write_str(&decoded)),
        Err(e) => RpcOutcome::expected_error(uri_err_name(e)),
    }
}

fn handle_uri_file_path_roundtrip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match mode {
        0 => match Uri::from_file_path(input) {
            Ok(uri) => RpcOutcome::ok_with(|w| w.write_str(uri.as_str())),
            Err(e) => RpcOutcome::expected_error(uri_err_name(e)),
        },
        1 => {
            let uri = match Uri::parse(input) {
                Ok(u) => u,
                Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
            };
            match uri.to_file_path() {
                Ok(path_buf) => RpcOutcome::ok_with(|w| w.write_str(path_buf.as_str())),
                Err(e) => RpcOutcome::expected_error(uri_err_name(e)),
            }
        }
        2 => {
            let uri = match Uri::from_file_path(input) {
                Ok(u) => u,
                Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
            };
            let restored = match uri.to_file_path() {
                Ok(p) => p,
                Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
            };
            RpcOutcome::ok_with(|w| {
                w.write_str(uri.as_str());
                w.write_str(restored.as_str());
            })
        }
        _ => RpcOutcome::fatal(&format!("不正な FilePath mode です: {mode}")),
    }
}

fn handle_uri_parse_error_variant(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let from_str = input.parse::<Uri>();
    match Uri::parse(input) {
        Ok(uri) => {
            if from_str.as_ref() != Ok(&uri) {
                return RpcOutcome::fatal("Uri::parse と FromStr が不一致です");
            }
            RpcOutcome::ok_with(|w| w.write_str(uri.as_str()))
        }
        Err(e) => {
            if from_str != Err(e) {
                return RpcOutcome::fatal("Uri::parse エラーと FromStr が不一致です");
            }
            RpcOutcome::expected_error(uri_err_name(e))
        }
    }
}

fn handle_uri_query_params_from_uri(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let uri = match Uri::parse(input) {
        Ok(u) => u,
        Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
    };
    let params = match uri.query_params() {
        Ok(p) => p,
        Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
    };
    let pairs: Vec<(String, String)> = params.iter().cloned().collect();
    RpcOutcome::ok_with(|w| {
        w.write_array(&pairs, |wr, (k, v)| {
            wr.write_str(k);
            wr.write_str(v);
        });
        w.write_str(&params.to_encoded_string());
    })
}

fn handle_uri_builder_modify(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let base_uri = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let scheme = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_user_info_patch = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let user_info_val = if has_user_info_patch {
        match reader.read_option(|r| r.read_string()) {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        }
    } else {
        None
    };
    let host = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_port_patch = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let port_val = if has_port_patch {
        match reader.read_option(|r| r.read_u16()) {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        }
    } else {
        None
    };
    let path = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_fragment_patch = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let fragment_val = if has_fragment_patch {
        match reader.read_option(|r| r.read_string()) {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        }
    } else {
        None
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut builder = match base_uri.as_deref() {
        Some(raw) => match UriBuilder::parse(raw) {
            Ok(b) => b,
            Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
        },
        None => UriBuilder::new(),
    };

    if let Some(s) = scheme.as_deref() {
        let _ = builder.scheme(s);
    }
    if has_user_info_patch {
        let _ = builder.user_info(user_info_val.as_deref());
    }
    if let Some(h) = host.as_deref() {
        let _ = builder.host(h);
    }
    if has_port_patch {
        let _ = builder.port(port_val);
    }
    if let Some(p) = path.as_deref() {
        let _ = builder.path(p);
    }
    if has_fragment_patch {
        let _ = builder.fragment(fragment_val.as_deref());
    }

    let built = match builder.build() {
        Ok(u) => u,
        Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
    };

    RpcOutcome::ok_with(|w| {
        w.write_str(built.as_str());
        w.write_str(built.scheme());
        w.write_str(built.host());
        let port_or_def = built.port_or_default();
        w.write_option(port_or_def.as_ref(), |wr, p| wr.write_u16(*p));
        w.write_str(built.path());
        let frag = built.fragment();
        w.write_option(frag.as_ref(), |wr, f| wr.write_str(f));
        let ui = built.user_info();
        w.write_option(ui.as_ref(), |wr, u| wr.write_str(u));
    })
}

fn read_kv_array(reader: &mut PayloadReader<'_>) -> Result<Vec<(String, String)>, String> {
    reader.read_array(|r| {
        let k = r.read_string()?;
        let v = r.read_string()?;
        Ok((k, v))
    })
}

fn handle_uri_builder_dotrs_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let base_uri = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_from_uri = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let scheme = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_user_info_patch = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let user_info_val = if has_user_info_patch {
        match reader.read_option(|r| r.read_string()) {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        }
    } else {
        None
    };
    let host = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_port_patch = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let port_val = if has_port_patch {
        match reader.read_option(|r| r.read_u16()) {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        }
    } else {
        None
    };
    let clear_path = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let segments = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_raw_query_patch = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let raw_query_val = if has_raw_query_patch {
        match reader.read_option(|r| r.read_string()) {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        }
    } else {
        None
    };
    let query_params_obj = match reader.read_option(read_kv_array) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let add_params = match read_kv_array(reader) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let set_params = match read_kv_array(reader) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let clear_query = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_fragment_patch = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let fragment_val = if has_fragment_patch {
        match reader.read_option(|r| r.read_string()) {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        }
    } else {
        None
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut builder = match base_uri.as_deref() {
        Some(raw) if use_from_uri => match Uri::parse(raw) {
            Ok(u) => UriBuilder::from_uri(&u),
            Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
        },
        Some(raw) => match UriBuilder::parse(raw) {
            Ok(b) => b,
            Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
        },
        None => UriBuilder::default(),
    };

    if let Some(s) = scheme.as_deref() {
        let _ = builder.scheme(s);
    }
    if has_user_info_patch {
        let _ = builder.user_info(user_info_val.as_deref());
    }
    if let Some(h) = host.as_deref() {
        let _ = builder.host(h);
    }
    if has_port_patch {
        let _ = builder.port(port_val);
    }
    if clear_path {
        let _ = builder.clear_path_segments();
    }
    for seg in &segments {
        let _ = builder.append_path_segment(seg);
    }
    if has_raw_query_patch {
        let _ = builder.raw_query(raw_query_val.as_deref());
    }
    if let Some(entries) = query_params_obj {
        let mut qp = QueryParams::with_capacity(entries.len());
        for (k, v) in entries {
            let _ = qp.append(&k, &v);
        }
        let _ = builder.query_params(&qp);
    }
    for (k, v) in &add_params {
        let _ = builder.add_query_param(k, v);
    }
    for (k, v) in &set_params {
        let _ = builder.set_query_param(k, v);
    }
    if clear_query {
        let _ = builder.clear_query();
    }
    if has_fragment_patch {
        let _ = builder.fragment(fragment_val.as_deref());
    }

    let built = match builder.build() {
        Ok(u) => u,
        Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
    };
    let decoded = match built.query_params() {
        Ok(p) => p,
        Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
    };
    let pairs: Vec<(String, String)> = decoded.iter().cloned().collect();

    RpcOutcome::ok_with(|w| {
        w.write_str(built.as_str());
        w.write_str(built.host_header());
        w.write_str(built.path());
        let q = built.query();
        w.write_option(q.as_ref(), |wr, s| wr.write_str(s));
        w.write_array(&pairs, |wr, (k, v)| {
            wr.write_str(k);
            wr.write_str(v);
        });
        let f = built.fragment();
        w.write_option(f.as_ref(), |wr, s| wr.write_str(s));
    })
}

fn handle_query_params_parse_compare(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_form = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let parsed = if is_form {
        QueryParams::parse_form_urlencoded(raw)
    } else {
        QueryParams::parse(raw)
    };
    let qp = match parsed {
        Ok(p) => p,
        Err(e) => return RpcOutcome::expected_error(uri_err_name(e)),
    };
    let pairs: Vec<(String, String)> = qp.iter().cloned().collect();
    RpcOutcome::ok_with(|w| {
        w.write_array(&pairs, |wr, (k, v)| {
            wr.write_str(k);
            wr.write_str(v);
        });
        w.write_str(&qp.to_encoded_string());
    })
}

fn handle_query_params_operations(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let empty = QueryParams::new();
    let check_empty = empty.is_empty() && empty.len() == 0 && empty.to_encoded_string().is_empty();

    let mut qp = QueryParams::with_capacity(4);
    let _ = qp
        .append("tag", "rust")
        .append("q", "a+b & c=1")
        .append("tag", "no_std")
        .append("空", "値");

    let check_append = qp.len() == 4
        && !qp.is_empty()
        && qp.contains("tag")
        && !qp.contains("missing")
        && qp.get("tag") == Some("rust")
        && qp.get_all("tag") == alloc::vec!["rust", "no_std"];

    let iter_order: Vec<(String, String)> = (&qp).into_iter().cloned().collect();
    let check_iter_order = iter_order.len() == 4
        && iter_order.first().map(|(k, v)| (k.as_str(), v.as_str())) == Some(("tag", "rust"))
        && iter_order.get(2).map(|(k, v)| (k.as_str(), v.as_str())) == Some(("tag", "no_std"));

    let encoded = qp.to_encoded_string();
    let check_display = format!("{qp}") == encoded
        && encoded == "tag=rust&q=a%2Bb%20%26%20c%3D1&tag=no_std&%E7%A9%BA=%E5%80%A4";

    let roundtrip = QueryParams::parse(&encoded)
        .map(|parsed| parsed == qp)
        .unwrap_or(false);

    let _ = qp.set("tag", "latest");
    let check_set = qp.len() == 3
        && qp.get_all("tag") == alloc::vec!["latest"]
        && qp.iter().next().map(|(k, v)| (k.as_str(), v.as_str())) == Some(("tag", "latest"));

    let removed_existing = qp.remove("tag");
    let removed_missing = qp.remove("tag");
    let check_remove = removed_existing && !removed_missing && !qp.contains("tag") && qp.len() == 2;

    qp.clear();
    let check_clear = qp.is_empty() && qp.len() == 0;

    let check_bad_pct = matches!(
        QueryParams::parse("a=%ZZ"),
        Err(UriError::InvalidPercentEncoding)
    );
    let check_bad_utf8 = matches!(QueryParams::parse("a=%FF%FE"), Err(UriError::InvalidUtf8));
    let check_skip_empty = QueryParams::parse("a=1&&flag&b=2")
        .map(|p| p.len() == 3 && p.get("flag") == Some("") && p.get("b") == Some("2"))
        .unwrap_or(false);

    let flags = [
        check_empty,
        check_append,
        check_iter_order,
        check_display,
        roundtrip,
        check_set,
        check_remove,
        check_clear,
        check_bad_pct,
        check_bad_utf8,
        check_skip_empty,
    ];
    RpcOutcome::ok_with(|w| {
        w.write_array(&flags, |wr, b| wr.write_bool(*b));
    })
}
