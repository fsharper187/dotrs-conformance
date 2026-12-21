use alloc::format;
use dotrs::System::Xml::{
    XDocument, XmlConvert, XmlEncoding, XmlNodeType, XmlReader, XmlWriter, XmlWriterSettings,
};

use crate::handlers::conf_20_xml_core::common::{
    write_current_node, write_xnode_list, xml_err_outcome,
};
use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 05 (XmlConvertAndEncoding): XmlConvert 型変換・名前変換・文字コード双方向突合ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Xml.Convert.NameOps", handle_name_ops);
    reg.register("Xml.Convert.XsdScalar", handle_xsd_scalar);
    reg.register("Xml.Encoding.Produce", handle_encoding_produce);
    reg.register("Xml.Encoding.Consume", handle_encoding_consume);
}

fn handle_name_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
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

    match op {
        0 => {
            let s = XmlConvert::encode_name(input);
            RpcOutcome::ok_with(|w| w.write_str(&s))
        }
        1 => {
            let s = XmlConvert::encode_local_name(input);
            RpcOutcome::ok_with(|w| w.write_str(&s))
        }
        2 => {
            let s = XmlConvert::decode_name(input);
            RpcOutcome::ok_with(|w| w.write_str(&s))
        }
        3 => match XmlConvert::verify_name(input) {
            Ok(s) => RpcOutcome::ok_with(|w| w.write_str(s)),
            Err(e) => xml_err_outcome(&e),
        },
        4 => match XmlConvert::verify_nc_name(input) {
            Ok(s) => RpcOutcome::ok_with(|w| w.write_str(s)),
            Err(e) => xml_err_outcome(&e),
        },
        5 => match XmlConvert::verify_xml_chars(input) {
            Ok(s) => RpcOutcome::ok_with(|w| w.write_str(s)),
            Err(e) => xml_err_outcome(&e),
        },
        other => RpcOutcome::fatal(&format!("未知の NameOps op: {other}")),
    }
}

fn handle_xsd_scalar(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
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

    match kind {
        0 => match XmlConvert::to_boolean(input) {
            Ok(v) => RpcOutcome::ok_with(|w| {
                w.write_bool(v);
                w.write_str(XmlConvert::format_boolean(v));
            }),
            Err(e) => xml_err_outcome(&e),
        },
        1 => match XmlConvert::to_i32(input) {
            Ok(v) => RpcOutcome::ok_with(|w| {
                w.write_i32(v);
                w.write_str(&XmlConvert::format_i32(v));
            }),
            Err(e) => xml_err_outcome(&e),
        },
        2 => match XmlConvert::to_i64(input) {
            Ok(v) => RpcOutcome::ok_with(|w| {
                w.write_i64(v);
                w.write_str(&XmlConvert::format_i64(v));
            }),
            Err(e) => xml_err_outcome(&e),
        },
        3 => match XmlConvert::to_u64(input) {
            Ok(v) => RpcOutcome::ok_with(|w| {
                w.write_u64(v);
                w.write_str(&XmlConvert::format_u64(v));
            }),
            Err(e) => xml_err_outcome(&e),
        },
        4 => match XmlConvert::to_f32(input) {
            Ok(v) => {
                let bits = if v.is_nan() {
                    0x7FC0_0000u32
                } else {
                    v.to_bits()
                };
                RpcOutcome::ok_with(|w| {
                    w.write_u32(bits);
                    w.write_str(&XmlConvert::format_f32(v));
                })
            }
            Err(e) => xml_err_outcome(&e),
        },
        5 => match XmlConvert::to_f64(input) {
            Ok(v) => {
                let bits = if v.is_nan() {
                    0x7FF8_0000_0000_0000u64
                } else {
                    v.to_bits()
                };
                RpcOutcome::ok_with(|w| {
                    w.write_u64(bits);
                    w.write_str(&XmlConvert::format_f64(v));
                })
            }
            Err(e) => xml_err_outcome(&e),
        },
        6 => match XmlConvert::to_utc_date_time(input) {
            Ok(dt) => RpcOutcome::ok_with(|w| w.write_i64(dt.unix_millis())),
            Err(e) => xml_err_outcome(&e),
        },
        7 => match XmlConvert::to_offset_date_time(input) {
            Ok(odt) => RpcOutcome::ok_with(|w| {
                w.write_i64(odt.unix_millis());
                w.write_u16(odt.offset_minutes() as u16);
            }),
            Err(e) => xml_err_outcome(&e),
        },
        8 => match XmlConvert::to_date_only(input) {
            Ok(d) => RpcOutcome::ok_with(|w| {
                w.write_i32(d.year());
                w.write_u8(d.month());
                w.write_u8(d.day());
            }),
            Err(e) => xml_err_outcome(&e),
        },
        9 => match XmlConvert::to_time_only(input) {
            Ok(t) => RpcOutcome::ok_with(|w| {
                w.write_u8(t.hour());
                w.write_u8(t.minute());
                w.write_u8(t.second());
                w.write_u16(t.millisecond());
            }),
            Err(e) => xml_err_outcome(&e),
        },
        10 => match XmlConvert::to_time_span(input) {
            Ok(ts) => {
                let nanos = ts.total_nanos();
                let ms = (nanos / 1_000_000) as i64;
                RpcOutcome::ok_with(|w| w.write_i64(ms))
            }
            Err(e) => xml_err_outcome(&e),
        },
        other => RpcOutcome::fatal(&format!("未知の XsdScalar kind: {other}")),
    }
}

fn handle_encoding_produce(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let elem_name = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let attr_name = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let attr_val = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let body_text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let (enc, write_utf8_bom) = match enc_id {
        0 => (XmlEncoding::Utf8, false),
        1 => (XmlEncoding::Utf8Bom, true),
        2 => (XmlEncoding::Utf16Le, false),
        3 => (XmlEncoding::Utf16LeBom, false),
        4 => (XmlEncoding::Utf16Be, false),
        5 => (XmlEncoding::Utf16BeBom, false),
        6 => (XmlEncoding::ShiftJis, false),
        7 => (XmlEncoding::EucJp, false),
        8 => (XmlEncoding::Iso2022Jp, false),
        9 => (XmlEncoding::Latin1, false),
        other => return RpcOutcome::fatal(&format!("未知の Encoding ID: {other}")),
    };

    let settings = XmlWriterSettings::new()
        .with_indent(false)
        .with_omit_xml_declaration(false)
        .with_encoding(enc)
        .with_write_utf8_bom(write_utf8_bom)
        .with_check_characters(true);

    let mut xw = match XmlWriter::create_for_string(settings) {
        Ok(w) => w,
        Err(e) => return xml_err_outcome(&e),
    };
    if let Err(e) = xw.write_start_document() {
        return xml_err_outcome(&e);
    }
    if let Err(e) = xw.write_start_element(elem_name) {
        return xml_err_outcome(&e);
    }
    if let Err(e) = xw.write_attribute_string(attr_name, attr_val) {
        return xml_err_outcome(&e);
    }
    if let Err(e) = xw.write_string(body_text) {
        return xml_err_outcome(&e);
    }
    if let Err(e) = xw.write_end_element() {
        return xml_err_outcome(&e);
    }
    if let Err(e) = xw.write_end_document() {
        return xml_err_outcome(&e);
    }
    match xw.into_bytes() {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => xml_err_outcome(&e),
    }
}

fn handle_encoding_consume(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let xml_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut xr = match XmlReader::create_from_bytes(xml_bytes) {
        Ok(r) => r,
        Err(e) => return xml_err_outcome(&e),
    };
    let mut w = PayloadWriter::new();
    loop {
        match xr.read() {
            Ok(true) => {
                if xr.node_type() == XmlNodeType::XmlDeclaration {
                    continue;
                }
                write_current_node(&mut w, &xr);
            }
            Ok(false) => break,
            Err(e) => return xml_err_outcome(&e),
        }
    }
    let doc = match XDocument::load_bytes(xml_bytes) {
        Ok(d) => d,
        Err(e) => return xml_err_outcome(&e),
    };
    write_xnode_list(&mut w, doc.nodes());
    RpcOutcome::ok(w.into_vec())
}
