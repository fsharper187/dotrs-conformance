use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Xml::{
    ConformanceLevel, DtdPolicy, XDocument, XmlQuota, XmlReader, XmlReaderSettings, XmlWriter,
    XmlWriterSettings,
};

use crate::handlers::conf_20_xml_core::common::{
    write_all_nodes, write_xdoc_tree, xml_err_outcome,
};
use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

struct WriterCommand {
    kind: u8,
    s1: String,
    s2: String,
    s3: String,
    s4: String,
    b1: bool,
}

/// Suite 03 (XmlWriterInterop): 双方向クロス生成・読込検証ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Xml.Writer.Produce", handle_produce);
    reg.register("Xml.Writer.ConsumeVerify", handle_consume_verify);
}

fn handle_produce(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let indent = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let indent_chars = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let new_line_chars = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let omit_decl = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let conformance_raw = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let op_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mut ops = Vec::with_capacity(op_count as usize);
    for _ in 0..op_count {
        let kind = match reader.read_u8() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let s1 = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let s2 = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let s3 = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let s4 = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let b1 = match reader.read_bool() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        ops.push(WriterCommand {
            kind,
            s1,
            s2,
            s3,
            s4,
            b1,
        });
    }
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let level = match conformance_raw {
        0 => ConformanceLevel::Document,
        1 => ConformanceLevel::Fragment,
        other => return RpcOutcome::fatal(&format!("未知の ConformanceLevel: {other}")),
    };

    let settings = XmlWriterSettings::new()
        .with_indent(indent)
        .with_indent_chars(indent_chars)
        .with_new_line_chars(new_line_chars)
        .with_omit_xml_declaration(omit_decl)
        .with_conformance_level(level)
        .with_check_characters(true);

    let mut xw = match XmlWriter::create_for_string(settings) {
        Ok(w) => w,
        Err(e) => return xml_err_outcome(&e),
    };

    for cmd in &ops {
        let res = match cmd.kind {
            0 => xw.write_start_document(),
            1 => xw.write_start_document_standalone(cmd.b1),
            2 => xw.write_end_document(),
            3 => xw.write_start_element(&cmd.s1),
            4 => {
                let pfx = if cmd.s1.is_empty() {
                    None
                } else {
                    Some(cmd.s1.as_str())
                };
                xw.write_start_element_ns(pfx, &cmd.s2, &cmd.s3)
            }
            5 => xw.write_end_element(),
            6 => xw.write_full_end_element(),
            7 => xw.write_attribute_string(&cmd.s1, &cmd.s2),
            8 => {
                let pfx = if cmd.s1.is_empty() {
                    None
                } else {
                    Some(cmd.s1.as_str())
                };
                xw.write_attribute_string_ns(pfx, &cmd.s2, &cmd.s3, &cmd.s4)
            }
            9 => xw.write_element_string(&cmd.s1, &cmd.s2),
            10 => xw.write_string(&cmd.s1),
            11 => xw.write_cdata(&cmd.s1),
            12 => xw.write_comment(&cmd.s1),
            13 => xw.write_processing_instruction(&cmd.s1, &cmd.s2),
            other => return RpcOutcome::fatal(&format!("未知の WriterCommand kind: {other}")),
        };
        if let Err(e) = res {
            return xml_err_outcome(&e);
        }
    }

    match xw.into_bytes() {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => xml_err_outcome(&e),
    }
}

fn handle_consume_verify(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ignore_whitespace = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let verify_xdoc = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let conformance_raw = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let xml_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let level = match conformance_raw {
        0 => ConformanceLevel::Document,
        1 => ConformanceLevel::Fragment,
        other => return RpcOutcome::fatal(&format!("未知の ConformanceLevel: {other}")),
    };
    let mut quota = XmlQuota::new();
    quota.max_characters_from_entities = 1_048_576;
    quota.max_characters_in_document = 67_108_864;
    let settings = XmlReaderSettings::new()
        .with_conformance_level(level)
        .with_dtd_policy(DtdPolicy::Prohibit)
        .with_check_characters(true)
        .with_ignore_whitespace(ignore_whitespace)
        .with_ignore_comments(false)
        .with_ignore_processing_instructions(false)
        .with_quota(quota);

    let mut xr = match XmlReader::create_from_bytes_with_settings(xml_bytes, settings.clone()) {
        Ok(r) => r,
        Err(e) => return xml_err_outcome(&e),
    };
    let mut w = PayloadWriter::new();
    if let Err(e) = write_all_nodes(&mut w, &mut xr) {
        return xml_err_outcome(&e);
    }
    if verify_xdoc && conformance_raw == 0 {
        w.write_bool(true);
        let doc = match XDocument::load_bytes_with_settings(xml_bytes, &settings) {
            Ok(d) => d,
            Err(e) => return xml_err_outcome(&e),
        };
        write_xdoc_tree(&mut w, &doc);
    } else {
        w.write_bool(false);
    }
    RpcOutcome::ok(w.into_vec())
}
