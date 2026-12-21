use dotrs::System::Xml::XmlReader;

use crate::handlers::conf_20_xml_core::common::{
    build_reader_settings, map_node_type, read_reader_options, write_all_nodes,
    write_reader_state_summary, xml_err_outcome,
};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 01 (XmlReader): Pull 型ストリーミング解析およびナビゲーション API ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Xml.Reader.ReadAllNodes", handle_read_all_nodes);
    reg.register("Xml.Reader.NavigateOps", handle_navigate_ops);
}

fn handle_read_all_nodes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let opts = match read_reader_options(reader) {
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
    let settings = match build_reader_settings(opts) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mut xr = match XmlReader::create_from_bytes_with_settings(xml_bytes, settings) {
        Ok(r) => r,
        Err(e) => return xml_err_outcome(&e),
    };
    let mut writer = crate::protocol::PayloadWriter::new();
    match write_all_nodes(&mut writer, &mut xr) {
        Ok(()) => RpcOutcome::ok(writer.into_vec()),
        Err(e) => xml_err_outcome(&e),
    }
}

fn handle_navigate_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let opts = match read_reader_options(reader) {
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
    let settings = match build_reader_settings(opts) {
        Ok(s) => s,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mut xr = match XmlReader::create_from_bytes_with_settings(xml_bytes, settings) {
        Ok(r) => r,
        Err(e) => return xml_err_outcome(&e),
    };

    match op {
        0 => match xr.move_to_content() {
            Ok(nt) => RpcOutcome::ok_with(|w| {
                w.write_u8(map_node_type(nt));
                write_reader_state_summary(w, &xr);
            }),
            Err(e) => xml_err_outcome(&e),
        },
        1 | 2 | 3 | 4 => {
            if let Err(e) = xr.move_to_content() {
                return xml_err_outcome(&e);
            }
            match xr.read_element_content_as_string() {
                Ok(content) => RpcOutcome::ok_with(|w| {
                    w.write_str(&content);
                    write_reader_state_summary(w, &xr);
                }),
                Err(e) => xml_err_outcome(&e),
            }
        }
        5 => {
            if let Err(e) = xr.move_to_content() {
                return xml_err_outcome(&e);
            }
            match xr.read() {
                Ok(true) => {}
                Ok(false) => {
                    return RpcOutcome::expected_error("ルート子要素へ到達できませんでした");
                }
                Err(e) => return xml_err_outcome(&e),
            }
            if let Err(e) = xr.move_to_content() {
                return xml_err_outcome(&e);
            }
            if let Err(e) = xr.skip() {
                return xml_err_outcome(&e);
            }
            if let Err(e) = xr.move_to_content() {
                return xml_err_outcome(&e);
            }
            if let Err(e) = xr.skip() {
                return xml_err_outcome(&e);
            }
            if let Err(e) = xr.move_to_content() {
                return xml_err_outcome(&e);
            }
            let target_name = alloc::string::String::from(xr.name());
            match xr.read_element_content_as_string() {
                Ok(target_content) => RpcOutcome::ok_with(|w| {
                    w.write_str(&target_name);
                    w.write_str(&target_content);
                    write_reader_state_summary(w, &xr);
                }),
                Err(e) => xml_err_outcome(&e),
            }
        }
        other => RpcOutcome::fatal(&alloc::format!("未知の NavigateOps op: {other}")),
    }
}
