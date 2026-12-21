use alloc::string::String;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};
use crate::suites::conf_20_xml_core::{
    ReaderOptsArg, verify_changed_strict_rejection, write_reader_opts,
};

/// Suite 02 (Namespaces): Namespaces in XML 1.0 正常解決・異常拒否突合（計 34 ケース）です。
pub fn register(reg: &mut SuiteRegistry) {
    let doc = ReaderOptsArg::document();
    let frag = ReaderOptsArg::fragment();

    let ok_cases: [(&str, &str, ReaderOptsArg, &str); 16] = [
        (
            "ns_default_elem_not_attr",
            "<r xmlns=\"urn:def\" a=\"1\" b=\"2\"><c d=\"3\"/></r>",
            doc,
            "デフォルト名前空間は要素に適用され、接頭辞なし属性には非適用",
        ),
        (
            "ns_default_nested_override",
            "<r xmlns=\"urn:1\"><c xmlns=\"urn:2\"><d/></c><e/></r>",
            doc,
            "ネストした子要素でのデフォルト名前空間上書きと復帰",
        ),
        (
            "ns_default_undeclare_empty_xmlns",
            "<r xmlns=\"urn:1\"><c xmlns=\"\" a=\"1\"><d/></c></r>",
            doc,
            "xmlns=\"\" によるデフォルト名前空間の解除",
        ),
        (
            "ns_default_undeclare_and_restore_sibling",
            "<r xmlns=\"urn:1\"><c xmlns=\"\"><d/></c><e/></r>",
            doc,
            "デフォルト名前空間解除後の兄弟要素での復帰",
        ),
        (
            "ns_prefixed_elem_and_attr",
            "<p:r xmlns:p=\"urn:p\" p:a=\"1\" b=\"2\"><p:c/></p:r>",
            doc,
            "接頭辞付き要素および属性の名前空間解決",
        ),
        (
            "ns_multiple_prefixes_same_uri",
            "<a:r xmlns:a=\"urn:same\" xmlns:b=\"urn:same\"><a:x/><b:y/></a:r>",
            doc,
            "同一 URI への複数接頭辞束縛",
        ),
        (
            "ns_prefix_rebind_nested_and_restore",
            "<p:r xmlns:p=\"urn:1\"><p:c xmlns:p=\"urn:2\" p:k=\"v2\"/><p:d p:k=\"v1\"/></p:r>",
            doc,
            "同一接頭辞の再束縛とスコープ終了後の復帰",
        ),
        (
            "ns_forward_decl_same_start_tag",
            "<p:r p:a=\"1\" xmlns:p=\"urn:forward\"/>",
            doc,
            "同一開始タグ内での後方 xmlns:p 宣言",
        ),
        (
            "ns_default_and_prefixed_mixed",
            "<r xmlns=\"urn:def\" xmlns:p=\"urn:p\" a=\"1\" p:a=\"2\"><c/><p:c/></r>",
            doc,
            "デフォルト名前空間と接頭辞付き要素・属性の混在",
        ),
        (
            "ns_xml_space_and_lang_no_decl",
            "<r xml:space=\"preserve\" xml:lang=\"ja\"><c/></r>",
            doc,
            "予約 xml:space / xml:lang の暗黙名前空間解決",
        ),
        (
            "ns_explicit_xml_prefix_binding",
            "<r xmlns:xml=\"http://www.w3.org/XML/1998/namespace\" xml:lang=\"en\"/>",
            doc,
            "明示的な xmlns:xml 予約 URI 束縛の受理",
        ),
        (
            "ns_same_local_attr_diff_ns_allowed",
            "<r xmlns:a=\"urn:a\" a:k=\"1\" k=\"2\"/>",
            doc,
            "同一ローカル名属性でも名前空間あり/なしなら受理",
        ),
        (
            "ns_same_local_attr_two_uris_allowed",
            "<r xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" a:k=\"1\" b:k=\"2\"/>",
            doc,
            "同一ローカル名属性でも別 URI なら受理",
        ),
        (
            "ns_deep_scope_stack_push_pop",
            "<r xmlns:p=\"urn:0\"><p:a xmlns:p=\"urn:1\"><p:b xmlns:p=\"urn:2\"><p:c/></p:b><p:d/></p:a><p:e/></r>",
            doc,
            "多段スコープのプッシュ/ポップ復帰",
        ),
        (
            "ns_fragment_independent_scopes",
            "<p:a xmlns:p=\"urn:1\"/><p:b xmlns:p=\"urn:2\"/>",
            frag,
            "Fragment: 独立した兄弟ルート名前空間スコープ",
        ),
        (
            "ns_unicode_prefix_and_local",
            "<接:要 xmlns:接=\"urn:jp\" 接:属=\"値\"/>",
            doc,
            "日本語接頭辞・ローカル名・属性の名前空間解決",
        ),
    ];

    for (name, xml, opts, desc) in ok_cases {
        let bytes = xml.as_bytes().to_vec();
        reg.add(
            "System.Xml",
            "Xml.Namespaces.ReadAllNodes",
            name,
            CompareMode::Exact,
            desc,
            |w| {
                write_reader_opts(w, opts);
                w.write_bytes(&bytes);
            },
        );
    }

    let err_cases: [(&str, &str, &str); 17] = [
        (
            "err_undeclared_root_prefix",
            "<u:r/>",
            "未宣言接頭辞（ルート要素）",
        ),
        (
            "err_undeclared_child_prefix",
            "<r><u:c/></r>",
            "未宣言接頭辞（子要素）",
        ),
        (
            "err_undeclared_attr_prefix",
            "<r u:a=\"1\"/>",
            "未宣言接頭辞（属性）",
        ),
        (
            "err_prefix_out_of_scope_sibling",
            "<r><a xmlns:p=\"urn:1\"><p:x/></a><p:y/></r>",
            "スコープ外の接頭辞参照",
        ),
        (
            "err_prefix_empty_undeclare",
            "<r xmlns:p=\"urn:1\"><c xmlns:p=\"\"/></r>",
            "XML 1.0 で禁止された xmlns:p=\"\" 接頭辞解除",
        ),
        (
            "err_xml_prefix_wrong_uri",
            "<r xmlns:xml=\"http://example.com/wrong\"/>",
            "xml 接頭辞の不正 URI 束縛",
        ),
        (
            "err_other_prefix_bound_to_xml_uri",
            "<r xmlns:x=\"http://www.w3.org/XML/1998/namespace\"/>",
            "別接頭辞への xml URI 束縛",
        ),
        (
            "err_default_ns_bound_to_xml_uri",
            "<r xmlns=\"http://www.w3.org/XML/1998/namespace\"/>",
            "デフォルト名前空間への xml URI 束縛",
        ),
        (
            "err_xmlns_prefix_declared",
            "<r xmlns:xmlns=\"http://www.w3.org/2000/xmlns/\"/>",
            "xmlns 接頭辞の明示宣言",
        ),
        (
            "err_other_prefix_bound_to_xmlns_uri",
            "<r xmlns:x=\"http://www.w3.org/2000/xmlns/\"/>",
            "別接頭辞への xmlns URI 束縛",
        ),
        (
            "err_default_ns_bound_to_xmlns_uri",
            "<r xmlns=\"http://www.w3.org/2000/xmlns/\"/>",
            "デフォルト名前空間への xmlns URI 束縛",
        ),
        (
            "err_qname_double_colon_elem",
            "<a:b:c/>",
            "非 NCName 要素 (a:b:c)",
        ),
        (
            "err_qname_leading_colon_elem",
            "<:a/>",
            "非 NCName 要素 (:a)",
        ),
        (
            "err_qname_trailing_colon_elem",
            "<a:/>",
            "非 NCName 要素 (a:)",
        ),
        (
            "err_qname_double_colon_attr",
            "<r a:b:c=\"1\"/>",
            "非 NCName 属性 (a:b:c)",
        ),
        (
            "err_pi_target_colon",
            "<?a:b data?><r/>",
            "コロン付き PI ターゲット",
        ),
        (
            "err_duplicate_expanded_attr_diff_prefix",
            "<r xmlns:a=\"urn:same\" xmlns:b=\"urn:same\" a:x=\"1\" b:x=\"2\"/>",
            "異なる接頭辞が同一 URI を指す展開属性名 (ns, local) 重複",
        ),
    ];

    for (name, xml, desc) in err_cases {
        let bytes = xml.as_bytes().to_vec();
        reg.add(
            "System.Xml",
            "Xml.Namespaces.ReadAllNodes",
            name,
            CompareMode::Error,
            desc,
            |w| {
                write_reader_opts(w, doc);
                w.write_bytes(&bytes);
            },
        );
    }

    // W3C Namespaces in XML 1.0 §3 厳格準拠（意図的仕様差: Changed）
    let xmlns_elem_bytes = b"<xmlns:r/>".to_vec();
    reg.add_with_verifier(
        "System.Xml",
        "Xml.Namespaces.ReadAllNodes",
        "err_xmlns_prefix_on_element",
        CompareMode::Changed,
        "要素接頭辞 xmlns 使用（W3C Namespaces in XML 1.0 §3 禁止: .NET 11 は Ok 受理 / dotrs-xml は InvalidNamespace 拒否）",
        |w| {
            write_reader_opts(w, doc);
            w.write_bytes(&xmlns_elem_bytes);
        },
        verify_xmlns_element_prefix_strict,
    );
}

fn verify_xmlns_element_prefix_strict(resp: &FourEnvResponses) -> Result<(), String> {
    verify_changed_strict_rejection(resp, "InvalidNamespace:")
}
