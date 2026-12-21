use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::Net::Http::{HttpContent, HttpError, HttpHeaders, HttpVersion};
use dotrs::System::Text::Json::JsonValue;
use dotrs::impl_json_struct;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

#[derive(Clone, Debug)]
struct JsonDto {
    name: String,
    count: i32,
    active: bool,
}

impl_json_struct!(JsonDto {
    name: String,
    count: i32,
    active: bool,
});

#[derive(Clone, Debug)]
struct FloatDto {
    val: f64,
}

impl_json_struct!(FloatDto { val: f64 });

/// `conf-10` 前半1（HttpHeaders, HttpContent）を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        handle_headers_ops_and_query,
    );
    reg.register(
        "System.Net.Http.HttpHeaders.BasicAndBearerAuth",
        handle_headers_basic_and_bearer_auth,
    );
    reg.register(
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        handle_headers_dotrs_features,
    );

    reg.register(
        "System.Net.Http.HttpContent.FactoryAndRead",
        handle_content_factory_and_read,
    );
    reg.register(
        "System.Net.Http.HttpContent.FormUrlEncoded",
        handle_content_form_url_encoded,
    );
    reg.register(
        "System.Net.Http.HttpContent.WithContentType",
        handle_content_with_content_type,
    );
    reg.register(
        "System.Net.Http.HttpContent.JsonRoundTrip",
        handle_content_json_round_trip,
    );
    reg.register(
        "System.Net.Http.HttpContent.DotrsFeatures",
        handle_content_dotrs_features,
    );
}

fn err_http(e: HttpError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{e}"))
}

fn handle_headers_ops_and_query(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ops = match reader.read_array(|r| {
        let op = r.read_u8()?;
        let name = r.read_string()?;
        let val = r.read_string()?;
        Ok((op, name, val))
    }) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let query_name = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut headers = HttpHeaders::new();
    for (op, name, val) in &ops {
        let res = match *op {
            0 => headers.try_add(name, val),
            1 => headers.set(name, val),
            2 => {
                let _ = headers.remove(name);
                Ok(())
            }
            3 => {
                headers.clear();
                Ok(())
            }
            _ => return RpcOutcome::expected_error("未知のヘッダー操作コードです"),
        };
        if let Err(e) = res {
            return err_http(e);
        }
    }

    let contains = headers.contains(&query_name);
    let first_val = headers.get(&query_name).map(ToString::to_string);
    let all_vals: Vec<String> = headers
        .get_all(&query_name)
        .map(ToString::to_string)
        .collect();

    RpcOutcome::ok_with(|w| {
        w.write_bool(contains);
        w.write_option(first_val.as_ref(), |pw, s| pw.write_str(s));
        w.write_string_array(&all_vals);
    })
}

fn handle_headers_basic_and_bearer_auth(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut headers = HttpHeaders::new();
    let res = match mode {
        0 => headers.set_basic_auth(&a, &b),
        1 => headers.set_bearer_auth(&a),
        _ => return RpcOutcome::expected_error("未知の認証モードです"),
    };
    if let Err(e) = res {
        return err_http(e);
    }

    let auth = headers.get("Authorization").map(ToString::to_string);
    RpcOutcome::ok_with(|w| {
        w.write_option(auth.as_ref(), |pw, s| pw.write_str(s));
    })
}

fn handle_headers_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match scenario {
        0 => {
            let mut h = HttpHeaders::with_capacity(4);
            let empty_init = h.is_empty();
            if let Err(e) = h.try_add("X-A", "1") {
                return err_http(e);
            }
            if let Err(e) = h.try_add("X-B", "2") {
                return err_http(e);
            }
            if let Err(e) = h.try_add("x-a", "3") {
                return err_http(e);
            }
            if let Err(e) = h.try_add("X-Utf8", "日本語\tOK") {
                return err_http(e);
            }
            if let Err(e) = h.set("x-a", "replaced") {
                return err_http(e);
            }
            let len_after_set = h.len();
            let mut hv = h.get_all("X-A");
            let hv_clone_count = hv.clone().count();
            let hv_first = hv.next().unwrap_or("").to_string();
            let mut pairs = Vec::new();
            for (k, v) in h.iter() {
                pairs.push(format!("{k}={v}"));
            }
            h.clear();
            let empty_after_clear = h.is_empty();

            RpcOutcome::ok_with(|w| {
                w.write_bool(empty_init);
                w.write_u32(u32::try_from(len_after_set).unwrap_or(u32::MAX));
                w.write_u32(u32::try_from(hv_clone_count).unwrap_or(u32::MAX));
                w.write_str(&hv_first);
                w.write_string_array(&pairs);
                w.write_bool(empty_after_clear);
            })
        }
        1 => {
            let mut h = HttpHeaders::new();
            if let Err(e) = h.set("Content-Type", "application/json") {
                return err_http(e);
            }
            if let Err(e) = h.try_add("Content-Length", "128") {
                return err_http(e);
            }
            if let Err(e) = h.try_add("content-length", "128, 128") {
                return err_http(e);
            }
            if let Err(e) = h.set("Transfer-Encoding", "gzip, CHUNKED") {
                return err_http(e);
            }
            if let Err(e) = h.set_proxy_basic_auth("puser", "ppass") {
                return err_http(e);
            }

            let ct = h.content_type().unwrap_or("").to_string();
            let cl = match h.content_length() {
                Ok(v) => v.unwrap_or(0),
                Err(e) => return err_http(e),
            };
            let chunked = h.is_chunked();
            let ka11 = h.keep_alive(HttpVersion::HTTP_11);
            let ka10 = h.keep_alive(HttpVersion::HTTP_10);

            if let Err(e) = h.set("Connection", "close") {
                return err_http(e);
            }
            let ka11_close = h.keep_alive(HttpVersion::HTTP_11);
            if let Err(e) = h.set("Connection", "keep-alive") {
                return err_http(e);
            }
            let ka10_explicit = h.keep_alive(HttpVersion::HTTP_10);
            let proxy_auth = h.get("Proxy-Authorization").unwrap_or("").to_string();

            RpcOutcome::ok_with(|w| {
                w.write_str(&ct);
                w.write_u64(cl);
                w.write_bool(chunked);
                w.write_bool(ka11);
                w.write_bool(ka10);
                w.write_bool(ka11_close);
                w.write_bool(ka10_explicit);
                w.write_str(&proxy_auth);
            })
        }
        2 => {
            let mut h = HttpHeaders::new();
            if let Err(e) = h.set("Content-Length", "10, 20") {
                return err_http(e);
            }
            match h.content_length() {
                Ok(_) => RpcOutcome::fatal("矛盾する Content-Length が許容されました"),
                Err(e) => err_http(e),
            }
        }
        3 => {
            let mut h = HttpHeaders::new();
            if let Err(e) = h.set("Content-Length", "abc") {
                return err_http(e);
            }
            match h.content_length() {
                Ok(_) => RpcOutcome::fatal("数値でない Content-Length が許容されました"),
                Err(e) => err_http(e),
            }
        }
        4 => {
            let mut h = HttpHeaders::new();
            match h.set_basic_auth("a:b", "p") {
                Ok(()) => RpcOutcome::fatal("コロン入りユーザー名が許容されました"),
                Err(e) => err_http(e),
            }
        }
        5 => {
            let mut h = HttpHeaders::new();
            match h.set_bearer_auth("") {
                Ok(()) => RpcOutcome::fatal("空の Bearer トークンが許容されました"),
                Err(e) => err_http(e),
            }
        }
        _ => RpcOutcome::fatal("未知の HttpHeaders シナリオです"),
    }
}

fn handle_content_factory_and_read(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let content = match kind {
        0 => HttpContent::empty(),
        1 => HttpContent::bytes(data.to_vec()),
        2 => match core::str::from_utf8(data) {
            Ok(s) => HttpContent::text(s),
            Err(_) => return RpcOutcome::expected_error("不正な UTF-8 テキストです"),
        },
        3 => match core::str::from_utf8(data) {
            Ok(s) => HttpContent::json(s),
            Err(_) => return RpcOutcome::expected_error("不正な UTF-8 JSON テキストです"),
        },
        _ => return RpcOutcome::expected_error("未知の HttpContent 種別です"),
    };

    let ct = content.content_type().map(ToString::to_string);
    let len = u64::try_from(content.content_length()).unwrap_or(u64::MAX);
    let is_empty = content.is_empty();
    let raw = content.into_bytes();

    RpcOutcome::ok_with(|w| {
        w.write_option(ct.as_ref(), |pw, s| pw.write_str(s));
        w.write_u64(len);
        w.write_bool(is_empty);
        w.write_bytes(&raw);
    })
}

fn handle_content_form_url_encoded(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pairs = match reader.read_array(|r| {
        let k = r.read_string()?;
        let v = r.read_string()?;
        Ok((k, v))
    }) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let refs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let content = HttpContent::form_url_encoded(&refs);
    let ct = content.content_type().map(ToString::to_string);
    let raw = content.into_bytes();

    RpcOutcome::ok_with(|w| {
        w.write_option(ct.as_ref(), |pw, s| pw.write_str(s));
        w.write_bytes(&raw);
    })
}

fn handle_content_with_content_type(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ct_in = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let content = match HttpContent::bytes(data.to_vec()).with_content_type(ct_in) {
        Ok(c) => c,
        Err(e) => return err_http(e),
    };
    let ct = content.content_type().map(ToString::to_string);
    let raw = content.as_bytes().to_vec();

    RpcOutcome::ok_with(|w| {
        w.write_option(ct.as_ref(), |pw, s| pw.write_str(s));
        w.write_bytes(&raw);
    })
}

fn handle_content_json_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text_or_name = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let count = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let active = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match mode {
        0 => {
            let val = match JsonValue::parse(&text_or_name) {
                Ok(v) => v,
                Err(e) => return err_http(HttpError::Json(e)),
            };
            let content = HttpContent::json_value(&val);
            let parsed = match content.parse_json() {
                Ok(v) => v,
                Err(e) => return err_http(e),
            };
            let out_name = parsed
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let out_count = parsed.get("count").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let out_active = parsed
                .get("active")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let ct = content.content_type().map(ToString::to_string);

            RpcOutcome::ok_with(|w| {
                w.write_option(ct.as_ref(), |pw, s| pw.write_str(s));
                w.write_str(&out_name);
                w.write_i32(out_count);
                w.write_bool(out_active);
            })
        }
        1 => {
            let dto = JsonDto {
                name: text_or_name,
                count,
                active,
            };
            let content = match HttpContent::from_json(&dto) {
                Ok(c) => c,
                Err(e) => return err_http(e),
            };
            let decoded: JsonDto = match content.deserialize_json() {
                Ok(d) => d,
                Err(e) => return err_http(e),
            };
            let ct = content.content_type().map(ToString::to_string);

            RpcOutcome::ok_with(|w| {
                w.write_option(ct.as_ref(), |pw, s| pw.write_str(s));
                w.write_str(&decoded.name);
                w.write_i32(decoded.count);
                w.write_bool(decoded.active);
            })
        }
        2 => {
            let content = HttpContent::json(text_or_name);
            match content.parse_json() {
                Ok(_) => RpcOutcome::fatal("不正な JSON が解析成功しました"),
                Err(e) => err_http(e),
            }
        }
        3 => {
            let bad = FloatDto { val: f64::NAN };
            match HttpContent::from_json(&bad) {
                Ok(_) => RpcOutcome::fatal("NaN がシリアライズされました"),
                Err(e) => err_http(e),
            }
        }
        _ => RpcOutcome::expected_error("未知の JSON モードです"),
    }
}

fn handle_content_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match mode {
        0 => {
            let c = HttpContent::text("こんにちは dotrs🚀");
            let borrowed = match c.as_str() {
                Ok(s) => s.to_string(),
                Err(e) => return err_http(e),
            };
            let owned = match c.into_string() {
                Ok(s) => s,
                Err(e) => return err_http(e),
            };
            RpcOutcome::ok_with(|w| {
                w.write_str(&borrowed);
                w.write_str(&owned);
            })
        }
        1 => {
            let c = HttpContent::bytes([0xFFu8, 0xFEu8, 0x80u8]);
            match c.as_str() {
                Ok(_) => RpcOutcome::fatal("不正 UTF-8 が成功しました"),
                Err(e) => err_http(e),
            }
        }
        2 => {
            let c =
                HttpContent::bytes(b"msg=hello+world%21&lang=%E6%97%A5%E6%9C%AC%E8%AA%9E".to_vec());
            let qp = match c.parse_form_urlencoded() {
                Ok(p) => p,
                Err(e) => return err_http(e),
            };
            let msg = qp.get("msg").unwrap_or("").to_string();
            let lang = qp.get("lang").unwrap_or("").to_string();
            RpcOutcome::ok_with(|w| {
                w.write_str(&msg);
                w.write_str(&lang);
            })
        }
        3 => {
            let c = HttpContent::bytes(b"bad=%ZZ".to_vec());
            match c.parse_form_urlencoded() {
                Ok(_) => RpcOutcome::fatal("不正パーセントエンコードが成功しました"),
                Err(e) => err_http(e),
            }
        }
        _ => RpcOutcome::fatal("未知の HttpContent シナリオです"),
    }
}
