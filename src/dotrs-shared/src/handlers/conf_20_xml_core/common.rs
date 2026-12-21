use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Xml::{
    ConformanceLevel, DtdPolicy, XDocument, XElement, XNode, XmlError, XmlNodeType, XmlQuota,
    XmlReader, XmlReaderSettings, XmlSpace,
};

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};

/// RPC 経由の共通 XML 読み込み設定です。
#[derive(Clone, Copy, Debug)]
pub struct RpcReaderOptions {
    pub conformance_level: u8,
    pub dtd_policy: u8,
    pub check_characters: bool,
    pub ignore_whitespace: bool,
    pub ignore_comments: bool,
    pub ignore_processing_instructions: bool,
    pub max_chars_from_entities: u64,
    pub max_chars_in_document: u64,
}

/// 64bit FNV-1a ハッシュ値を計算します。
pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash = 14_695_981_039_346_656_037u64;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(1_099_511_628_211u64);
    }
    hash
}

/// `XmlError` をエラー種別プレフィックス付きの `ExpectedError` へ変換します。
pub fn xml_err_outcome(err: &XmlError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{:?}: {}", err.kind(), err.message()))
}

/// `usize` を `u32` に安全変換します。
pub fn to_u32_clamped(val: usize) -> u32 {
    match u32::try_from(val) {
        Ok(v) => v,
        Err(_) => u32::MAX,
    }
}

/// `RpcReaderOptions` をリーダーから読み取ります。
pub fn read_reader_options(
    reader: &mut PayloadReader<'_>,
) -> Result<RpcReaderOptions, alloc::string::String> {
    Ok(RpcReaderOptions {
        conformance_level: reader.read_u8()?,
        dtd_policy: reader.read_u8()?,
        check_characters: reader.read_bool()?,
        ignore_whitespace: reader.read_bool()?,
        ignore_comments: reader.read_bool()?,
        ignore_processing_instructions: reader.read_bool()?,
        max_chars_from_entities: reader.read_u64()?,
        max_chars_in_document: reader.read_u64()?,
    })
}

/// `RpcReaderOptions` を `XmlReaderSettings` へ変換します。
pub fn build_reader_settings(
    opts: RpcReaderOptions,
) -> Result<XmlReaderSettings, alloc::string::String> {
    let level = match opts.conformance_level {
        0 => ConformanceLevel::Document,
        1 => ConformanceLevel::Fragment,
        2 => ConformanceLevel::Auto,
        other => return Err(format!("未知の ConformanceLevel: {other}")),
    };
    let dtd = match opts.dtd_policy {
        0 => DtdPolicy::Prohibit,
        1 => DtdPolicy::Ignore,
        2 => DtdPolicy::AllowInternalEntities,
        other => return Err(format!("未知の DtdPolicy: {other}")),
    };
    let mut quota = XmlQuota::new();
    quota.max_characters_from_entities = opts.max_chars_from_entities as usize;
    quota.max_characters_in_document = opts.max_chars_in_document as usize;
    Ok(XmlReaderSettings::new()
        .with_conformance_level(level)
        .with_dtd_policy(dtd)
        .with_check_characters(opts.check_characters)
        .with_ignore_whitespace(opts.ignore_whitespace)
        .with_ignore_comments(opts.ignore_comments)
        .with_ignore_processing_instructions(opts.ignore_processing_instructions)
        .with_quota(quota))
}

/// `XmlNodeType` を共通 `u8` コードへ変換します。
pub const fn map_node_type(nt: XmlNodeType) -> u8 {
    match nt {
        XmlNodeType::None => 0,
        XmlNodeType::Element => 1,
        XmlNodeType::Attribute => 2,
        XmlNodeType::Text => 3,
        XmlNodeType::CDATA => 4,
        XmlNodeType::ProcessingInstruction => 7,
        XmlNodeType::Comment => 8,
        XmlNodeType::DocumentType => 10,
        XmlNodeType::Whitespace => 13,
        XmlNodeType::SignificantWhitespace => 14,
        XmlNodeType::EndElement => 15,
        XmlNodeType::XmlDeclaration => 17,
    }
}

/// `XmlSpace` を共通 `u8` コードへ変換します。
pub const fn map_xml_space(space: XmlSpace) -> u8 {
    match space {
        XmlSpace::None => 0,
        XmlSpace::Default => 1,
        XmlSpace::Preserve => 2,
    }
}

/// 現在の `XmlReader` ノードを決定論的レコードとして書き込みます。
pub fn write_current_node(writer: &mut PayloadWriter, reader: &XmlReader) {
    writer.write_u8(map_node_type(reader.node_type()));
    writer.write_str(reader.prefix());
    writer.write_str(reader.local_name());
    writer.write_str(reader.namespace_uri());
    writer.write_str(reader.value());
    writer.write_u32(to_u32_clamped(reader.depth()));
    writer.write_bool(reader.is_empty_element());
    let attrs = reader.attributes();
    writer.write_u32(to_u32_clamped(attrs.len()));
    for a in attrs {
        writer.write_str(&a.prefix);
        writer.write_str(&a.local_name);
        writer.write_str(&a.namespace_uri);
        writer.write_str(&a.value);
    }
    writer.write_u8(map_xml_space(reader.xml_space()));
    writer.write_str(reader.xml_lang());
}

/// `XmlReader` の全ノードを走査し、件数＋直列化バイト列を書き込みます。
pub fn write_all_nodes(writer: &mut PayloadWriter, reader: &mut XmlReader) -> Result<(), XmlError> {
    let mut count = 0u32;
    let mut temp = PayloadWriter::new();
    while reader.read()? {
        write_current_node(&mut temp, reader);
        count = count.saturating_add(1);
    }
    writer.write_u32(count);
    writer.write_bytes(temp.as_bytes());
    Ok(())
}

/// `XmlReader` の現在位置サマリを書き込みます。
pub fn write_reader_state_summary(writer: &mut PayloadWriter, reader: &XmlReader) {
    writer.write_u8(map_node_type(reader.node_type()));
    writer.write_str(reader.name());
    writer.write_str(reader.value());
    writer.write_u32(to_u32_clamped(reader.depth()));
    writer.write_bool(reader.is_empty_element());
}

/// `XDocument` 論理ツリーを決定論的バイナリ表現へ直列化します（非再帰）。
pub fn write_xdoc_tree(writer: &mut PayloadWriter, doc: &XDocument) {
    if let Some(decl) = doc.declaration() {
        writer.write_bool(true);
        writer.write_str(&decl.version);
        let enc_opt = decl.encoding.as_deref().filter(|s| !s.is_empty());
        writer.write_option(enc_opt, |w, s| w.write_str(s));
        let sa_opt = decl.standalone.as_deref().filter(|s| !s.is_empty());
        writer.write_option(sa_opt, |w, s| w.write_str(s));
    } else {
        writer.write_bool(false);
    }
    write_xnode_list(writer, doc.nodes());
}

/// `XNode` スライスを再帰なしで直列化します。
pub fn write_xnode_list(writer: &mut PayloadWriter, nodes: &[XNode]) {
    enum Task<'a> {
        Node(&'a XNode),
        NodeList(&'a [XNode]),
    }

    let mut stack: Vec<Task<'_>> = Vec::new();
    stack.push(Task::NodeList(nodes));

    while let Some(task) = stack.pop() {
        match task {
            Task::NodeList(slice) => {
                writer.write_u32(to_u32_clamped(slice.len()));
                for item in slice.iter().rev() {
                    stack.push(Task::Node(item));
                }
            }
            Task::Node(node) => match node {
                XNode::Element(elem) => {
                    writer.write_u8(1);
                    write_element_header(writer, elem);
                    stack.push(Task::NodeList(elem.nodes()));
                }
                XNode::Text(t) => {
                    writer.write_u8(2);
                    writer.write_str(t);
                }
                XNode::CData(c) => {
                    writer.write_u8(3);
                    writer.write_str(c);
                }
                XNode::Comment(cm) => {
                    writer.write_u8(4);
                    writer.write_str(cm);
                }
                XNode::ProcessingInstruction { target, data } => {
                    writer.write_u8(5);
                    writer.write_str(target);
                    writer.write_str(data);
                }
                XNode::DocumentType(dt) => {
                    writer.write_u8(6);
                    writer.write_str(&dt.name);
                    writer.write_option(dt.public_id.as_deref(), |w, s| w.write_str(s));
                    writer.write_option(dt.system_id.as_deref(), |w, s| w.write_str(s));
                    writer.write_option(dt.internal_subset.as_deref(), |w, s| w.write_str(s));
                }
            },
        }
    }
}

fn write_element_header(writer: &mut PayloadWriter, elem: &XElement) {
    writer.write_str(elem.name().namespace_name());
    writer.write_str(elem.name().local_name());
    let data_attrs: Vec<_> = elem
        .attributes()
        .iter()
        .filter(|a| !a.is_namespace_declaration())
        .collect();
    writer.write_u32(to_u32_clamped(data_attrs.len()));
    for attr in data_attrs {
        writer.write_str(attr.name().namespace_name());
        writer.write_str(attr.name().local_name());
        writer.write_str(attr.value());
    }
}
