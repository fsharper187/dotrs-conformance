use alloc::format;
use alloc::string::String;

use crate::engine::{CompareMode, SuiteRegistry};
use crate::suites::conf_20_xml_core::{ReaderOptsArg, write_reader_opts};

/// Suite 01 (XmlReader): Pull 型ストリーミング解析およびナビゲーション API 検証（計 50 ケース）です。
pub fn register(reg: &mut SuiteRegistry) {
    let doc_std = ReaderOptsArg::document();
    let frag_std = ReaderOptsArg::fragment();

    let read_cases: [(&str, &str, ReaderOptsArg, &str); 44] = [
        (
            "basic_single_root",
            "<root>hello</root>",
            doc_std,
            "単一ルート要素と本文",
        ),
        (
            "basic_empty_self_closing",
            "<a/>",
            doc_std,
            "空要素 <a/> (IsEmptyElement=true)",
        ),
        (
            "basic_empty_full_close",
            "<a></a>",
            doc_std,
            "明示終了 <a></a> (EndElement あり)",
        ),
        (
            "basic_empty_mixed_siblings",
            "<r><a/><b></b><c x=\"1\"/><d y=\"2\"></d></r>",
            doc_std,
            "空要素と明示終了タグの兄弟混在",
        ),
        (
            "basic_xml_decl_version_only",
            "<?xml version=\"1.0\"?><r/>",
            doc_std,
            "version のみの XML 宣言",
        ),
        (
            "basic_xml_decl_utf8_standalone_yes",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><r/>",
            doc_std,
            "encoding/standalone=yes 付き XML 宣言",
        ),
        (
            "basic_xml_decl_standalone_no",
            "<?xml version='1.0' encoding='utf-8' standalone='no'?><r/>",
            doc_std,
            "単一引用符 XML 宣言 standalone=no",
        ),
        (
            "basic_attributes_single_and_double",
            "<r a=\"1\" b='two' c=\"\" d=''/>",
            doc_std,
            "二重/単一引用符・空属性",
        ),
        (
            "basic_nested_mixed_content",
            "<doc>before<e k=\"v\">mid<![CDATA[<raw>&]]>end</e><!--cm--><?pi arg?>after</doc>",
            doc_std,
            "混在コンテンツ（Text/Element/CDATA/Comment/PI）",
        ),
        (
            "newline_text_crlf",
            "<r>a\r\nb\r\nc</r>",
            doc_std,
            "Text 内 CRLF 正規化",
        ),
        (
            "newline_text_lone_cr",
            "<r>a\rb\rc</r>",
            doc_std,
            "Text 内単独 CR 正規化",
        ),
        (
            "newline_text_cr_cr_lf",
            "<r>a\r\r\nb</r>",
            doc_std,
            "Text 内 CR+CR+LF 正規化",
        ),
        (
            "newline_text_lf_cr",
            "<r>a\n\rb</r>",
            doc_std,
            "Text 内 LF+CR 正規化",
        ),
        (
            "newline_text_lf_only",
            "<r>a\nb\nc</r>",
            doc_std,
            "Text 内 LF 維持",
        ),
        (
            "newline_cdata_mixed",
            "<r><![CDATA[1\r\n2\r3\r\r\n4\n5]]></r>",
            doc_std,
            "CDATA 内改行正規化",
        ),
        (
            "newline_comment_mixed",
            "<r><!--1\r\n2\r3\r\r\n4\n5--></r>",
            doc_std,
            "Comment 内改行正規化",
        ),
        (
            "newline_pi_mixed",
            "<r><?t 1\r\n2\r3\r\r\n4\n5?></r>",
            doc_std,
            "PI 内改行正規化",
        ),
        (
            "attr_norm_raw_ws",
            "<r a=\"x\ty\rz\nw\r\nv\"/>",
            doc_std,
            "属性値 生の \\t/\\r/\\n/\\r\\n -> 半角空白",
        ),
        (
            "attr_norm_hex_refs",
            "<r a=\"x&#x9;y&#xD;z&#xA;w\"/>",
            doc_std,
            "属性値 16 進参照 &#x9;/&#xD;/&#xA; 保持",
        ),
        (
            "attr_norm_dec_refs",
            "<r a=\"x&#9;y&#13;z&#10;w\"/>",
            doc_std,
            "属性値 10 進参照 &#9;/&#13;/&#10; 保持",
        ),
        (
            "attr_norm_mixed_raw_and_refs",
            "<r a=\"\t&#x9;\r\n&#xD;&#xA;\n&#10;\"/>",
            doc_std,
            "属性値 生空白と数値参照の混在",
        ),
        (
            "entity_std5_text",
            "<r>&lt;&gt;&amp;&apos;&quot;</r>",
            doc_std,
            "標準 5 実体（本文）",
        ),
        (
            "entity_std5_attr",
            "<r a=\"&lt;&gt;&amp;&apos;&quot;\"/>",
            doc_std,
            "標準 5 実体（属性値）",
        ),
        (
            "charref_ascii_dec_and_hex",
            "<r a=\"&#65;&#x42;\">&#65;&#x42;&#x7a;</r>",
            doc_std,
            "ASCII 10 進/16 進数値文字参照",
        ),
        (
            "charref_japanese_kanji_kana",
            "<r a=\"&#x3042;&#12354;\">&#x3042;&#12354;&#x6F22;&#23383;</r>",
            doc_std,
            "日本語 10 進/16 進数値文字参照",
        ),
        (
            "charref_surrogate_emoji_text",
            "<r>&#x1F680;-&#128640;-&#x1F389;</r>",
            doc_std,
            "BMP 外サロゲートペア絵文字（本文）",
        ),
        (
            "charref_surrogate_emoji_attr",
            "<r e=\"&#x1F680;&#128640;\"/>",
            doc_std,
            "BMP 外サロゲートペア絵文字（属性値）",
        ),
        (
            "ws_ignore_false_preserve_off",
            "<r>\n  <a/>\n  \t \n</r>",
            doc_std,
            "IgnoreWhitespace=false (Whitespace 出力)",
        ),
        (
            "ws_ignore_true_preserve_off",
            "<r>\n  <a/>\n  \t \n</r>",
            doc_std.with_ignore_ws(true),
            "IgnoreWhitespace=true (Whitespace 除外)",
        ),
        (
            "ws_xml_space_nested_ignore_false",
            "<r xml:space=\"preserve\">  <d xml:space=\"default\">  <p xml:space=\"preserve\">  </p>  </d>  </r>",
            doc_std,
            "xml:space ネスト切替 (IgnoreWhitespace=false)",
        ),
        (
            "ws_xml_space_nested_ignore_true",
            "<r xml:space=\"preserve\">  <d xml:space=\"default\">  <p xml:space=\"preserve\">  </p>  </d>  </r>",
            doc_std.with_ignore_ws(true),
            "xml:space ネスト切替 (IgnoreWhitespace=true)",
        ),
        (
            "ws_prolog_epilog_ignore_false",
            "<?xml version=\"1.0\"?>\n<!--c-->\n<r/>\n",
            doc_std,
            "プロローグ/エピローグ空白 (IgnoreWhitespace=false)",
        ),
        (
            "ws_prolog_epilog_ignore_true",
            "<?xml version=\"1.0\"?>\n<!--c-->\n<r/>\n",
            doc_std.with_ignore_ws(true),
            "プロローグ/エピローグ空白 (IgnoreWhitespace=true)",
        ),
        (
            "xml_lang_inherit_override_restore",
            "<r xml:lang=\"ja\"><a/><b xml:lang=\"en-US\"><c/></b><d/></r>",
            doc_std,
            "xml:lang スコープ継承・上書き・復帰",
        ),
        (
            "xml_lang_empty_reset",
            "<r xml:lang=\"ja\"><a xml:lang=\"\"><b/></a><c/></r>",
            doc_std,
            "xml:lang 空文字によるスコープ解除",
        ),
        (
            "ignore_comments_false",
            "<!--p--><r><!--in-->t</r><!--e-->",
            doc_std,
            "IgnoreComments=false",
        ),
        (
            "ignore_comments_true",
            "<!--p--><r><!--in-->t</r><!--e-->",
            doc_std.with_ignore_comments(true),
            "IgnoreComments=true",
        ),
        (
            "ignore_pi_false",
            "<?p1 a?><r><?p2 b?>t</r><?p3?>",
            doc_std,
            "IgnoreProcessingInstructions=false",
        ),
        (
            "ignore_pi_true",
            "<?p1 a?><r><?p2 b?>t</r><?p3?>",
            doc_std.with_ignore_pis(true),
            "IgnoreProcessingInstructions=true",
        ),
        (
            "fragment_multiple_roots",
            "<a/><b attr=\"1\">x</b><c></c>",
            frag_std,
            "Fragment: 複数ルート要素",
        ),
        (
            "fragment_top_level_text_and_mixed",
            "lead<a>mid</a><!--c--><?pi d?>tail",
            frag_std,
            "Fragment: トップレベルテキスト・コメント・PI 混在",
        ),
        (
            "fragment_only_text",
            "plain text &amp; &#x3042;",
            frag_std,
            "Fragment: テキストのみ",
        ),
        ("fragment_empty", "", frag_std, "Fragment: 空入力"),
        (
            "fragment_xml_decl_and_roots",
            "<?xml version=\"1.0\"?><x/><y/>",
            frag_std,
            "Fragment: 先頭 XML 宣言＋複数ルート",
        ),
    ];

    for (name, xml, opts, desc) in read_cases {
        let bytes = xml.as_bytes().to_vec();
        reg.add(
            "System.Xml",
            "Xml.Reader.ReadAllNodes",
            name,
            CompareMode::Exact,
            desc,
            |w| {
                write_reader_opts(w, opts);
                w.write_bytes(&bytes);
            },
        );
    }

    // 深いネスト 3 ケース（深さ 64, 96, 128）
    let deep64 = make_deep_xml(64, false);
    let deep96 = make_deep_xml(96, false);
    let deep128 = make_deep_xml(128, true);
    for (name, xml, desc) in [
        ("deep_nest_64", deep64, "深さ 64 ネスト要素"),
        ("deep_nest_96", deep96, "深さ 96 ネスト要素"),
        (
            "deep_nest_128_empty_leaf",
            deep128,
            "深さ 128 ネスト＋空葉要素",
        ),
    ] {
        let bytes = xml.into_bytes();
        reg.add(
            "System.Xml",
            "Xml.Reader.ReadAllNodes",
            name,
            CompareMode::Exact,
            desc,
            |w| {
                write_reader_opts(w, doc_std);
                w.write_bytes(&bytes);
            },
        );
    }

    // ナビゲーション API（op 0..=5）
    let nav_cases: [(u8, &str, &str, CompareMode, &str); 6] = [
        (
            0,
            "nav_move_to_content",
            "<?xml version=\"1.0\"?>\n<!--c-->\n<?pi x?>\n  <root id=\"1\">ok</root>",
            CompareMode::Exact,
            "MoveToContent で宣言・コメント・PI・空白スキップ",
        ),
        (
            1,
            "nav_read_elem_content_simple",
            "<root>hello &amp; world</root>",
            CompareMode::Exact,
            "ReadElementContentAsString 単純テキスト",
        ),
        (
            2,
            "nav_read_elem_content_empty",
            "<root/>",
            CompareMode::Exact,
            "ReadElementContentAsString 空要素",
        ),
        (
            3,
            "nav_read_elem_content_mixed_cdata_comment",
            "<root>A<![CDATA[B]]>C<!--cm--><?pi x?>D</root>",
            CompareMode::Exact,
            "ReadElementContentAsString CDATA/コメント/PI 混在",
        ),
        (
            4,
            "nav_read_elem_content_child_elem_err",
            "<root>A<child/>B</root>",
            CompareMode::Error,
            "ReadElementContentAsString 子要素混入エラー",
        ),
        (
            5,
            "nav_skip_nested_and_empty",
            "<root><skip1><a><b>deep</b></a></skip1><empty/><target>found!</target></root>",
            CompareMode::Exact,
            "Skip で深い部分木と空要素を読み飛ばし",
        ),
    ];

    for (op, name, xml, mode, desc) in nav_cases {
        let bytes = xml.as_bytes().to_vec();
        reg.add(
            "System.Xml",
            "Xml.Reader.NavigateOps",
            name,
            mode,
            desc,
            |w| {
                w.write_u8(op);
                write_reader_opts(w, doc_std);
                w.write_bytes(&bytes);
            },
        );
    }
}

fn make_deep_xml(depth: usize, empty_leaf: bool) -> String {
    let mut s = String::new();
    for i in 0..depth {
        s.push_str(&format!("<n{i}>"));
    }
    if empty_leaf {
        s.push_str("<leaf/>");
    } else {
        s.push_str("ok");
    }
    for i in (0..depth).rev() {
        s.push_str(&format!("</n{i}>"));
    }
    s
}
