use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Xml::{SaveOptions, XDocument, XElement, XName, XNamespace, XmlNamespaceMap};

use crate::handlers::conf_20_xml_core::common::{to_u32_clamped, write_xdoc_tree, xml_err_outcome};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 04 (XDocument): ツリーモデル・クエリ・編集・整形・XPath 突合ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Xml.XDoc.ClarkName", handle_clark_name);
    reg.register("Xml.XDoc.Query", handle_query);
    reg.register("Xml.XDoc.Mutate", handle_mutate);
    reg.register("Xml.XDoc.FormatProduce", handle_format_produce);
    reg.register("Xml.XDoc.ReparseVerify", handle_reparse_verify);
    reg.register("Xml.XDoc.XPath", handle_xpath);
}

fn handle_clark_name(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    match XName::parse(raw) {
        Ok(xn) => {
            let formatted = alloc::format!("{xn}");
            RpcOutcome::ok_with(|w| {
                w.write_str(xn.namespace_name());
                w.write_str(xn.local_name());
                w.write_str(&formatted);
            })
        }
        Err(e) => xml_err_outcome(&e),
    }
}

fn handle_query(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let xml_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let arg1 = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let arg2 = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let doc = match XDocument::load_bytes(xml_bytes) {
        Ok(d) => d,
        Err(e) => return xml_err_outcome(&e),
    };
    let Some(root) = doc.root() else {
        return RpcOutcome::expected_error("ルート要素が存在しません");
    };
    let target: &XElement = if arg2.is_empty() {
        root
    } else {
        let name = match XName::parse(arg2) {
            Ok(n) => n,
            Err(e) => return xml_err_outcome(&e),
        };
        let list = root.descendants_named(&name);
        match list.first().copied() {
            Some(e) => e,
            None => return RpcOutcome::expected_error(&alloc::format!("対象要素なし: {arg2}")),
        }
    };

    match op {
        0 => {
            let val = root.value();
            RpcOutcome::ok_with(|w| w.write_str(&val))
        }
        1 => {
            let list: Vec<String> = root
                .elements()
                .map(|e| alloc::format!("{}", e.name()))
                .collect();
            RpcOutcome::ok_with(|w| w.write_string_array(&list))
        }
        2 => {
            let name = match XName::parse(arg1) {
                Ok(n) => n,
                Err(e) => return xml_err_outcome(&e),
            };
            let list: Vec<String> = root.elements_named(&name).map(XElement::value).collect();
            RpcOutcome::ok_with(|w| w.write_string_array(&list))
        }
        3 => {
            let list: Vec<String> = root
                .descendants()
                .into_iter()
                .map(|e| alloc::format!("{}", e.name()))
                .collect();
            RpcOutcome::ok_with(|w| w.write_string_array(&list))
        }
        4 => {
            let name = match XName::parse(arg1) {
                Ok(n) => n,
                Err(e) => return xml_err_outcome(&e),
            };
            let list: Vec<String> = root
                .descendants_named(&name)
                .into_iter()
                .map(XElement::value)
                .collect();
            RpcOutcome::ok_with(|w| w.write_string_array(&list))
        }
        5 => {
            let name = match XName::parse(arg1) {
                Ok(n) => n,
                Err(e) => return xml_err_outcome(&e),
            };
            let attr_val = root.attribute_value(&name);
            RpcOutcome::ok_with(|w| w.write_option(attr_val, |pw, s| pw.write_str(s)))
        }
        6 => {
            let ns = target.get_default_namespace();
            RpcOutcome::ok_with(|w| w.write_str(ns.as_str()))
        }
        7 => {
            let ns = target.get_namespace_of_prefix(arg1);
            RpcOutcome::ok_with(|w| {
                w.write_option(ns.as_ref().map(XNamespace::as_str), |pw, s| pw.write_str(s))
            })
        }
        8 => {
            let ns = XNamespace::new(arg1);
            let pfx = target.get_prefix_of_namespace(&ns);
            RpcOutcome::ok_with(|w| w.write_option(pfx, |pw, s| pw.write_str(s)))
        }
        other => RpcOutcome::fatal(&alloc::format!("未知の Query op: {other}")),
    }
}

fn handle_mutate(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let xml_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let arg1 = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let arg2 = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_arg2 = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut doc = match XDocument::load_bytes(xml_bytes) {
        Ok(d) => d,
        Err(e) => return xml_err_outcome(&e),
    };
    let Some(root) = doc.root_mut() else {
        return RpcOutcome::expected_error("ルート要素が存在しません");
    };

    match op {
        0 => root.set_value(arg1),
        1 => root.set_value(""),
        2 | 3 => {
            let name = match XName::parse(arg1) {
                Ok(n) => n,
                Err(e) => return xml_err_outcome(&e),
            };
            root.set_attribute_value(name, if has_arg2 { Some(arg2) } else { None });
        }
        4 => {
            let name = match XName::parse(arg1) {
                Ok(n) => n,
                Err(e) => return xml_err_outcome(&e),
            };
            root.set_attribute_value(name, None);
        }
        5 => {
            let name = match XName::parse(arg1) {
                Ok(n) => n,
                Err(e) => return xml_err_outcome(&e),
            };
            root.add_element(XElement::with_value(name, arg2));
        }
        6 => root.remove_nodes(),
        other => return RpcOutcome::fatal(&alloc::format!("未知の Mutate op: {other}")),
    }

    RpcOutcome::ok_with(|w| write_xdoc_tree(w, &doc))
}

fn handle_format_produce(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let save_opt_raw = match reader.read_u8() {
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

    let doc = match XDocument::load_bytes(xml_bytes) {
        Ok(d) => d,
        Err(e) => return xml_err_outcome(&e),
    };
    let opt = if save_opt_raw == 1 {
        SaveOptions::DisableFormatting
    } else {
        SaveOptions::None
    };
    match doc.to_xml_string_with_options(opt) {
        Ok(text) => RpcOutcome::ok_with(|w| w.write_bytes(text.as_bytes())),
        Err(e) => xml_err_outcome(&e),
    }
}

fn handle_reparse_verify(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let xml_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let doc = match XDocument::load_bytes(xml_bytes) {
        Ok(d) => d,
        Err(e) => return xml_err_outcome(&e),
    };
    RpcOutcome::ok_with(|w| write_xdoc_tree(w, &doc))
}

fn handle_xpath(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let xml_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let expr = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ns_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mut ns_map = XmlNamespaceMap::new();
    for _ in 0..ns_count {
        let pfx = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let uri = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        ns_map.add_namespace(pfx, uri);
    }
    let is_value_mode = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let doc = match XDocument::load_bytes(xml_bytes) {
        Ok(d) => d,
        Err(e) => return xml_err_outcome(&e),
    };

    if is_value_mode {
        match dotrs::System::Xml::select_values_with_ns(&doc, expr, &ns_map) {
            Ok(vals) => RpcOutcome::ok_with(|w| w.write_string_array(&vals)),
            Err(e) => xml_err_outcome(&e),
        }
    } else {
        match doc.xpath_elements_with_ns(expr, &ns_map) {
            Ok(elems) => RpcOutcome::ok_with(|w| {
                w.write_u32(to_u32_clamped(elems.len()));
                for e in elems {
                    w.write_str(e.name().namespace_name());
                    w.write_str(e.name().local_name());
                    w.write_str(&e.value());
                }
            }),
            Err(e) => xml_err_outcome(&e),
        }
    }
}
