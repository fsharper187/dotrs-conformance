use dotrs::System::Xml::XmlReader;

use crate::handlers::conf_20_xml_core::common::{
    build_reader_settings, read_reader_options, write_all_nodes, xml_err_outcome,
};
use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 06 (SecurityAndErrors): DTD / XXE / Billion Laughs / 不正 XML 遮断ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Xml.Security.ParseAndDrain", handle_parse_and_drain);
}

fn handle_parse_and_drain(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    let mut writer = PayloadWriter::new();
    match write_all_nodes(&mut writer, &mut xr) {
        Ok(()) => RpcOutcome::ok(writer.into_vec()),
        Err(e) => xml_err_outcome(&e),
    }
}
