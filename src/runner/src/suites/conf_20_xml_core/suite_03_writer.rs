use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::PayloadWriter;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry, VerifyFn};
use crate::suites::conf_20_xml_core::verify_changed_strict_rejection;

#[derive(Clone)]
struct WriterSpec {
    indent: bool,
    indent_chars: &'static str,
    new_line_chars: &'static str,
    omit_decl: bool,
    conformance: u8,
    ignore_ws_on_consume: bool,
    verify_xdoc: bool,
    ops: Vec<WOp>,
}

#[derive(Clone)]
struct WOp {
    kind: u8,
    s1: &'static str,
    s2: &'static str,
    s3: &'static str,
    s4: &'static str,
    b1: bool,
}

impl WOp {
    fn start_doc() -> Self {
        Self::new(0, "", "", "", "", false)
    }
    fn start_doc_sa(sa: bool) -> Self {
        Self::new(1, "", "", "", "", sa)
    }
    fn end_doc() -> Self {
        Self::new(2, "", "", "", "", false)
    }
    fn start_elem(name: &'static str) -> Self {
        Self::new(3, name, "", "", "", false)
    }
    fn start_elem_ns(pfx: &'static str, loc: &'static str, ns: &'static str) -> Self {
        Self::new(4, pfx, loc, ns, "", false)
    }
    fn end_elem() -> Self {
        Self::new(5, "", "", "", "", false)
    }
    fn full_end_elem() -> Self {
        Self::new(6, "", "", "", "", false)
    }
    fn attr(name: &'static str, val: &'static str) -> Self {
        Self::new(7, name, val, "", "", false)
    }
    fn attr_ns(pfx: &'static str, loc: &'static str, ns: &'static str, val: &'static str) -> Self {
        Self::new(8, pfx, loc, ns, val, false)
    }
    fn elem_str(name: &'static str, val: &'static str) -> Self {
        Self::new(9, name, val, "", "", false)
    }
    fn text(s: &'static str) -> Self {
        Self::new(10, s, "", "", "", false)
    }
    fn cdata(s: &'static str) -> Self {
        Self::new(11, s, "", "", "", false)
    }
    fn comment(s: &'static str) -> Self {
        Self::new(12, s, "", "", "", false)
    }
    fn pi(target: &'static str, data: &'static str) -> Self {
        Self::new(13, target, data, "", "", false)
    }
    fn new(
        kind: u8,
        s1: &'static str,
        s2: &'static str,
        s3: &'static str,
        s4: &'static str,
        b1: bool,
    ) -> Self {
        Self {
            kind,
            s1,
            s2,
            s3,
            s4,
            b1,
        }
    }
}

fn doc_spec(ops: Vec<WOp>) -> WriterSpec {
    WriterSpec {
        indent: false,
        indent_chars: "  ",
        new_line_chars: "\n",
        omit_decl: false,
        conformance: 0,
        ignore_ws_on_consume: false,
        verify_xdoc: true,
        ops,
    }
}

fn write_spec(w: &mut PayloadWriter, spec: &WriterSpec) {
    w.write_bool(spec.indent);
    w.write_str(spec.indent_chars);
    w.write_str(spec.new_line_chars);
    w.write_bool(spec.omit_decl);
    w.write_u8(spec.conformance);
    let cnt = match u32::try_from(spec.ops.len()) {
        Ok(v) => v,
        Err(_) => u32::MAX,
    };
    w.write_u32(cnt);
    for op in &spec.ops {
        w.write_u8(op.kind);
        w.write_str(op.s1);
        w.write_str(op.s2);
        w.write_str(op.s3);
        w.write_str(op.s4);
        w.write_bool(op.b1);
    }
}

/// Suite 03 (XmlWriterInterop): 双方向クロス生成・読込検証（計 41 ケース）です。
pub fn register(reg: &mut SuiteRegistry) {
    let mut deep_ops = vec![WOp::start_doc()];
    for _ in 0..32 {
        deep_ops.push(WOp::start_elem("n"));
    }
    deep_ops.push(WOp::text("leaf"));
    for _ in 0..32 {
        deep_ops.push(WOp::end_elem());
    }
    deep_ops.push(WOp::end_doc());

    let scenarios: Vec<(&'static str, &'static str, WriterSpec)> = vec![
        (
            "text_escape_specials_and_lone_cr",
            "テキスト & < > \" ' 単独\\r の往復完全復元",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::start_elem("root"),
                WOp::text("a&b<c>d\"e'f\rg\r\nh\ni"),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "attr_escape_specials_and_ws",
            "属性値 & < > \" ' \\t \\n \\r の往復完全復元",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::start_elem("root"),
                WOp::attr("v", "a&b<c>d\"e'f\tg\nh\ri\r\nj"),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "ns_default_and_prefixed",
            "デフォルト名前空間と接頭辞付き子要素",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::start_elem_ns("", "root", "urn:def"),
                WOp::attr("plain", "1"),
                WOp::start_elem_ns("p", "child", "urn:p"),
                WOp::text("ok"),
                WOp::end_elem(),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "ns_default_override_and_undeclare",
            "デフォルト名前空間の上書きと解除",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::start_elem_ns("", "root", "urn:1"),
                WOp::start_elem_ns("", "sub", "urn:2"),
                WOp::start_elem_ns("", "bare", ""),
                WOp::text("none"),
                WOp::end_elem(),
                WOp::end_elem(),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "ns_prefixed_attr_and_xml_lang",
            "名前空間付き属性と xml:lang",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::start_elem("root"),
                WOp::attr_ns("k", "id", "urn:k", "42"),
                WOp::attr_ns("xml", "lang", "http://www.w3.org/XML/1998/namespace", "ja"),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "empty_end_vs_full_end_distinction",
            "WriteEndElement vs WriteFullEndElement 区別維持",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::start_elem("root"),
                WOp::start_elem("short"),
                WOp::end_elem(),
                WOp::start_elem("full"),
                WOp::full_end_elem(),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "empty_with_attr_short_and_full",
            "属性付き空要素の短縮/明示終了区別",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::start_elem("root"),
                WOp::start_elem("s"),
                WOp::attr("a", "1"),
                WOp::end_elem(),
                WOp::start_elem("f"),
                WOp::attr("b", "2"),
                WOp::full_end_elem(),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "indent_two_spaces_lf",
            "インデント有効（2 空白・LF）生成と再読込",
            WriterSpec {
                indent: true,
                indent_chars: "  ",
                new_line_chars: "\n",
                omit_decl: false,
                conformance: 0,
                ignore_ws_on_consume: true,
                verify_xdoc: true,
                ops: vec![
                    WOp::start_doc(),
                    WOp::start_elem("root"),
                    WOp::elem_str("a", "1"),
                    WOp::start_elem("b"),
                    WOp::elem_str("c", "2"),
                    WOp::end_elem(),
                    WOp::end_elem(),
                    WOp::end_doc(),
                ],
            },
        ),
        (
            "indent_tab_crlf",
            "インデント有効（TAB・CRLF）生成と再読込",
            WriterSpec {
                indent: true,
                indent_chars: "\t",
                new_line_chars: "\r\n",
                omit_decl: false,
                conformance: 0,
                ignore_ws_on_consume: true,
                verify_xdoc: true,
                ops: vec![
                    WOp::start_doc(),
                    WOp::start_elem("root"),
                    WOp::elem_str("x", "val"),
                    WOp::end_elem(),
                    WOp::end_doc(),
                ],
            },
        ),
        (
            "omit_xml_decl_true",
            "OmitXmlDeclaration=true",
            WriterSpec {
                indent: false,
                indent_chars: "  ",
                new_line_chars: "\n",
                omit_decl: true,
                conformance: 0,
                ignore_ws_on_consume: false,
                verify_xdoc: true,
                ops: vec![
                    WOp::start_doc(),
                    WOp::start_elem("root"),
                    WOp::text("ok"),
                    WOp::end_elem(),
                    WOp::end_doc(),
                ],
            },
        ),
        (
            "standalone_yes_decl",
            "XML 宣言 standalone=yes",
            doc_spec(vec![
                WOp::start_doc_sa(true),
                WOp::start_elem("root"),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "standalone_no_decl",
            "XML 宣言 standalone=no",
            doc_spec(vec![
                WOp::start_doc_sa(false),
                WOp::start_elem("root"),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "cdata_and_comment_and_pi",
            "CDATA / コメント / PI の双方向往復",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::comment(" header "),
                WOp::pi("app", "mode=\"1\""),
                WOp::start_elem("root"),
                WOp::cdata("<raw>&\"'\nline2"),
                WOp::comment("inner"),
                WOp::pi("flag", ""),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "japanese_and_emoji_roundtrip",
            "日本語要素名・属性値・本文・絵文字の往復",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::start_elem("注文"),
                WOp::attr("メモ", "確認🚀①"),
                WOp::text("東京都港区🎉"),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "mixed_content_text_elem_cdata",
            "混在コンテンツ（Text/Element/CDATA）",
            doc_spec(vec![
                WOp::start_doc(),
                WOp::start_elem("p"),
                WOp::text("before "),
                WOp::elem_str("b", "bold"),
                WOp::text(" "),
                WOp::cdata("raw<x>"),
                WOp::text(" after"),
                WOp::end_elem(),
                WOp::end_doc(),
            ]),
        ),
        (
            "fragment_multiple_roots",
            "Fragment: 複数要素とコメント・テキスト",
            WriterSpec {
                indent: false,
                indent_chars: "  ",
                new_line_chars: "\n",
                omit_decl: true,
                conformance: 1,
                ignore_ws_on_consume: false,
                verify_xdoc: false,
                ops: vec![
                    WOp::start_elem("a"),
                    WOp::text("1"),
                    WOp::end_elem(),
                    WOp::comment("sep"),
                    WOp::start_elem("b"),
                    WOp::attr("k", "v"),
                    WOp::end_elem(),
                ],
            },
        ),
        (
            "deep_nested_32_indented",
            "深さ 32 ネスト＋インデント",
            WriterSpec {
                indent: true,
                indent_chars: "  ",
                new_line_chars: "\n",
                omit_decl: false,
                conformance: 0,
                ignore_ws_on_consume: true,
                verify_xdoc: true,
                ops: deep_ops,
            },
        ),
    ];

    for (name, desc, spec) in scenarios {
        let spec_a = spec.clone();
        reg.add_xml_cross_orig_to_dotrs(
            "System.Xml",
            "Xml.Writer.ConsumeVerify",
            format!("dir_a_orig_to_dotrs_{name}"),
            format!("方向A (.NET生成->dotrs読込): {desc}"),
            "Xml.Writer.Produce",
            |w| write_spec(w, &spec_a),
            |w| {
                w.write_bool(spec_a.ignore_ws_on_consume);
                w.write_bool(spec_a.verify_xdoc);
                w.write_u8(spec_a.conformance);
            },
        );

        let spec_b = spec;
        reg.add_xml_cross_dotrs_to_orig(
            "System.Xml",
            "Xml.Writer.ConsumeVerify",
            format!("dir_b_dotrs_to_orig_{name}"),
            format!("方向B (dotrs生成->.NET読込): {desc}"),
            "Xml.Writer.Produce",
            |w| write_spec(w, &spec_b),
            |w| {
                w.write_bool(spec_b.ignore_ws_on_consume);
                w.write_bool(spec_b.verify_xdoc);
                w.write_u8(spec_b.conformance);
            },
        );
    }

    // ライタ側エラー拒否一致（1 ケース）
    let ctrl_err_spec = doc_spec(vec![
        WOp::start_elem("r"),
        WOp::text("a\u{0001}b"),
        WOp::end_elem(),
    ]);
    reg.add(
        "System.Xml",
        "Xml.Writer.Produce",
        "err_writer_invalid_ctrl_char",
        CompareMode::Error,
        "非許容制御文字 U+0001 の書き出し拒否",
        |w| write_spec(w, &ctrl_err_spec),
    );

    // 不正トークン混入・暗黙データ改変の厳格拒否（意図的仕様差: Changed 6 ケース）
    let changed_specs: Vec<(&'static str, &'static str, WriterSpec, VerifyFn)> = vec![
        (
            "err_writer_cdata_end_seq",
            "CDATA 本文への ]]> 混入拒否（.NET 11 は Ok / dotrs-xml は InvalidCData 拒否）",
            doc_spec(vec![
                WOp::start_elem("r"),
                WOp::cdata("bad]]>text"),
                WOp::end_elem(),
            ]),
            verify_writer_invalid_cdata,
        ),
        (
            "err_writer_comment_double_dash",
            "コメント本文への -- 混入拒否（.NET 11 は Ok / dotrs-xml は InvalidComment 拒否）",
            doc_spec(vec![
                WOp::start_elem("r"),
                WOp::comment("bad--comment"),
                WOp::end_elem(),
            ]),
            verify_writer_invalid_comment,
        ),
        (
            "err_writer_comment_trailing_dash",
            "コメント末尾の - 拒否（.NET 11 は Ok / dotrs-xml は InvalidComment 拒否）",
            doc_spec(vec![
                WOp::start_elem("r"),
                WOp::comment("trailing-"),
                WOp::end_elem(),
            ]),
            verify_writer_invalid_comment,
        ),
        (
            "err_writer_pi_target_xml_lower",
            "予約 PI ターゲット xml 拒否（.NET 11 は Ok / dotrs-xml は InvalidProcessingInstruction 拒否）",
            doc_spec(vec![WOp::pi("xml", "version=\"1.0\"")]),
            verify_writer_invalid_pi,
        ),
        (
            "err_writer_pi_target_xml_upper",
            "予約 PI ターゲット XML 拒否（.NET 11 は Ok / dotrs-xml は InvalidProcessingInstruction 拒否）",
            doc_spec(vec![WOp::pi("XML", "version=\"1.0\"")]),
            verify_writer_invalid_pi,
        ),
        (
            "err_writer_pi_data_close_seq",
            "PI データへの ?> 混入拒否（.NET 11 は Ok / dotrs-xml は InvalidProcessingInstruction 拒否）",
            doc_spec(vec![WOp::pi("app", "bad?>data")]),
            verify_writer_invalid_pi,
        ),
    ];

    for (name, desc, spec, verifier) in changed_specs {
        reg.add_with_verifier(
            "System.Xml",
            "Xml.Writer.Produce",
            name,
            CompareMode::Changed,
            desc,
            |w| write_spec(w, &spec),
            verifier,
        );
    }
}

fn verify_writer_invalid_cdata(resp: &FourEnvResponses) -> Result<(), String> {
    verify_changed_strict_rejection(resp, "InvalidCData:")
}

fn verify_writer_invalid_comment(resp: &FourEnvResponses) -> Result<(), String> {
    verify_changed_strict_rejection(resp, "InvalidComment:")
}

fn verify_writer_invalid_pi(resp: &FourEnvResponses) -> Result<(), String> {
    verify_changed_strict_rejection(resp, "InvalidProcessingInstruction:")
}
