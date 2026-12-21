use alloc::format;

use crate::engine::{CompareMode, SuiteRegistry};

/// Suite 04 (XDocument): ツリーモデル・クエリ・編集・整形双方向・XPath 突合（計 46 ケース）です。
pub fn register(reg: &mut SuiteRegistry) {
    // 1. Clark 記法 (9 ケース)
    for (name, raw, mode, desc) in [
        (
            "clark_simple_local",
            "item",
            CompareMode::Exact,
            "ローカル名のみ",
        ),
        (
            "clark_http_ns",
            "{http://example.com/ns}item",
            CompareMode::Exact,
            "HTTP 名前空間付き Clark 記法",
        ),
        (
            "clark_empty_braces",
            "{}item",
            CompareMode::Error,
            "空名前空間波括弧 {}item 拒否",
        ),
        (
            "clark_xml_ns",
            "{http://www.w3.org/XML/1998/namespace}lang",
            CompareMode::Exact,
            "予約 xml 名前空間 Clark 記法",
        ),
        (
            "clark_unicode_local",
            "{urn:jp}注文明細",
            CompareMode::Exact,
            "日本語ローカル名 Clark 記法",
        ),
        ("err_clark_empty", "", CompareMode::Error, "空 XName 拒否"),
        (
            "err_clark_unclosed_brace",
            "{urn:a",
            CompareMode::Error,
            "閉じ波括弧欠落拒否",
        ),
        (
            "err_clark_empty_local",
            "{urn:a}",
            CompareMode::Error,
            "ローカル名空拒否",
        ),
        (
            "err_clark_colon_in_local",
            "a:b",
            CompareMode::Error,
            "非 NCName コロン含有拒否",
        ),
    ] {
        reg.add("System.Xml", "Xml.XDoc.ClarkName", name, mode, desc, |w| {
            w.write_str(raw)
        });
    }

    // 2. クエリ・Value・名前空間照会 (10 ケース)
    let sample_query_xml = "<root xmlns=\"urn:def\" xmlns:p=\"urn:p\" id=\"r1\" p:tag=\"t1\"><!--cm1-->A<child>B<![CDATA[C]]>D<!--cm2--><?pi x?></child><p:item>P1</p:item><child>E</child><?pi2 y?></root>";
    let plain_query_xml =
        "<root id=\"r1\" lang=\"ja\"><a attr=\"1\">v1</a><b>v2<c>v3</c></b><a>v4</a></root>";
    let ns_query_xml = "<r xmlns=\"urn:d\" xmlns:p=\"urn:p\" xmlns:q=\"urn:q\"><sub xmlns=\"\" xmlns:k=\"urn:k\"/></r>";

    for (name, op, xml, arg1, arg2, desc) in [
        (
            "query_value_mixed_excludes_comment_pi",
            0u8,
            sample_query_xml,
            "",
            "",
            "XElement.Value: Text/CDATA 連結（Comment/PI 除外）",
        ),
        (
            "query_elements_all",
            1,
            plain_query_xml,
            "",
            "",
            "Elements() 全直下子要素",
        ),
        (
            "query_elements_named_plain",
            2,
            plain_query_xml,
            "a",
            "",
            "Elements(name) 一致要素値",
        ),
        (
            "query_elements_named_ns",
            2,
            sample_query_xml,
            "{urn:p}item",
            "",
            "Elements({ns}name) 名前空間付き一致要素値",
        ),
        (
            "query_descendants_all",
            3,
            plain_query_xml,
            "",
            "",
            "Descendants() 全子孫要素名",
        ),
        (
            "query_descendants_named_ns",
            4,
            sample_query_xml,
            "{urn:def}child",
            "",
            "Descendants({ns}name) 値一覧",
        ),
        (
            "query_attribute_hit_and_ns",
            5,
            sample_query_xml,
            "{urn:p}tag",
            "",
            "Attribute({ns}name) 取得",
        ),
        (
            "query_get_default_namespace_root",
            6,
            ns_query_xml,
            "",
            "",
            "GetDefaultNamespace (ルート要素)",
        ),
        (
            "query_get_namespace_of_prefix",
            7,
            ns_query_xml,
            "k",
            "sub",
            "GetNamespaceOfPrefix (子要素)",
        ),
        (
            "query_get_prefix_of_namespace",
            8,
            ns_query_xml,
            "urn:q",
            "",
            "GetPrefixOfNamespace (ルート要素)",
        ),
    ] {
        let bytes = xml.as_bytes().to_vec();
        reg.add(
            "System.Xml",
            "Xml.XDoc.Query",
            name,
            CompareMode::Exact,
            desc,
            |w| {
                w.write_u8(op);
                w.write_bytes(&bytes);
                w.write_str(arg1);
                w.write_str(arg2);
            },
        );
    }

    // 3. 編集操作 (7 ケース)
    let mutate_base = "<root a=\"old\" b=\"keep\"><c>x</c></root>";
    for (name, op, arg1, arg2, has_arg2, desc) in [
        (
            "mutate_set_value_replace",
            0u8,
            "new & <text>",
            "",
            false,
            "SetValue テキスト置換",
        ),
        (
            "mutate_set_value_empty",
            1,
            "",
            "",
            false,
            "SetValue 空文字列クリア",
        ),
        (
            "mutate_set_attr_update",
            2,
            "a",
            "updated",
            true,
            "SetAttributeValue 既存更新",
        ),
        (
            "mutate_set_attr_add",
            3,
            "d",
            "added",
            true,
            "SetAttributeValue 新規追加",
        ),
        (
            "mutate_set_attr_remove",
            4,
            "a",
            "",
            false,
            "SetAttributeValue 削除",
        ),
        (
            "mutate_add_child_elem",
            5,
            "item",
            "val",
            true,
            "Add 子要素追加",
        ),
        (
            "mutate_remove_nodes",
            6,
            "",
            "",
            false,
            "RemoveNodes 全子ノード削除",
        ),
    ] {
        let bytes = mutate_base.as_bytes().to_vec();
        reg.add(
            "System.Xml",
            "Xml.XDoc.Mutate",
            name,
            CompareMode::Exact,
            desc,
            |w| {
                w.write_u8(op);
                w.write_bytes(&bytes);
                w.write_str(arg1);
                w.write_str(arg2);
                w.write_bool(has_arg2);
            },
        );
    }

    // 4. SaveOptions 双方向再パース一致 (4 シナリオ × 2 方向 = 8 ケース)
    for (name, save_opt, xml, desc) in [
        (
            "format_none_basic_nested",
            0u8,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root id=\"1\"><a>one</a><b><c>two</c></b></root>",
            "SaveOptions::None 基本ネスト整形",
        ),
        (
            "format_disable_basic_nested",
            1,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root id=\"1\"><a>one</a><b><c>two</c></b></root>",
            "SaveOptions::DisableFormatting コンパクト出力",
        ),
        (
            "format_none_dedup_xmlns",
            0,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root xmlns=\"urn:d\" xmlns:p=\"urn:p\"><child xmlns=\"urn:d\" xmlns:p=\"urn:p\"><p:leaf>ok</p:leaf></child></root>",
            "SaveOptions::None 重複 xmlns 抑制",
        ),
        (
            "format_disable_ns_mixed",
            1,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root xmlns:a=\"urn:a\"><a:item k=\"v\">&lt;ok&gt;</a:item></root>",
            "SaveOptions::DisableFormatting 名前空間・属性・本文",
        ),
    ] {
        let bytes = xml.as_bytes().to_vec();
        let bytes_b = bytes.clone();
        reg.add_xml_cross_orig_to_dotrs(
            "System.Xml",
            "Xml.XDoc.ReparseVerify",
            format!("dir_a_orig_to_dotrs_{name}"),
            format!("方向A (.NET出力->dotrs再パース): {desc}"),
            "Xml.XDoc.FormatProduce",
            |w| {
                w.write_u8(save_opt);
                w.write_bytes(&bytes);
            },
            |_| {},
        );
        reg.add_xml_cross_dotrs_to_orig(
            "System.Xml",
            "Xml.XDoc.ReparseVerify",
            format!("dir_b_dotrs_to_orig_{name}"),
            format!("方向B (dotrs出力->.NET再パース): {desc}"),
            "Xml.XDoc.FormatProduce",
            |w| {
                w.write_u8(save_opt);
                w.write_bytes(&bytes_b);
            },
            |_| {},
        );
    }

    // 5. XPath サブセット評価 (12 ケース)
    let xpath_xml = "<root><a><b>deep</b></a><item id=\"k1\" flag=\"yes\"><name>alpha</name></item><item id=\"k2\"><name>beta</name></item><other id=\"o1\">end</other></root>";
    let xpath_ns_xml = "<x:root xmlns:x=\"urn:ns\"><x:item x:id=\"1\">one</x:item><x:item x:id=\"2\">two</x:item></x:root>";

    let empty_ns: &[(&str, &str)] = &[];
    let x_ns: &[(&str, &str)] = &[("x", "urn:ns")];

    for (name, xml, expr, ns, is_val, mode, desc) in [
        (
            "xpath_abs_path",
            xpath_xml,
            "/root/a/b",
            empty_ns,
            false,
            CompareMode::Exact,
            "絶対パス /root/a/b",
        ),
        (
            "xpath_descendant_all",
            xpath_xml,
            "//item",
            empty_ns,
            false,
            CompareMode::Exact,
            "子孫軸 //item",
        ),
        (
            "xpath_wildcard_children",
            xpath_xml,
            "/root/*",
            empty_ns,
            false,
            CompareMode::Exact,
            "ワイルドカード /root/*",
        ),
        (
            "xpath_attr_select",
            xpath_xml,
            "/root/item/@id",
            empty_ns,
            true,
            CompareMode::Exact,
            "属性選択 /root/item/@id",
        ),
        (
            "xpath_positional_1",
            xpath_xml,
            "/root/item[1]",
            empty_ns,
            false,
            CompareMode::Exact,
            "位置述語 [1]",
        ),
        (
            "xpath_positional_2",
            xpath_xml,
            "/root/item[2]",
            empty_ns,
            false,
            CompareMode::Exact,
            "位置述語 [2]",
        ),
        (
            "xpath_attr_eq_predicate",
            xpath_xml,
            "//item[@id='k2']",
            empty_ns,
            false,
            CompareMode::Exact,
            "属性一致述語 [@id='k2']",
        ),
        (
            "xpath_attr_exists_predicate",
            xpath_xml,
            "//item[@flag]",
            empty_ns,
            false,
            CompareMode::Exact,
            "属性存在述語 [@flag]",
        ),
        (
            "xpath_child_eq_predicate",
            xpath_xml,
            "//item[name='beta']",
            empty_ns,
            false,
            CompareMode::Exact,
            "子要素一致述語 [name='beta']",
        ),
        (
            "xpath_ns_prefixed_path",
            xpath_ns_xml,
            "/x:root/x:item",
            x_ns,
            false,
            CompareMode::Exact,
            "名前空間接頭辞付き /x:root/x:item",
        ),
        (
            "err_xpath_empty",
            xpath_xml,
            "",
            empty_ns,
            false,
            CompareMode::Error,
            "空 XPath 式拒否",
        ),
        (
            "err_xpath_unclosed_bracket",
            xpath_xml,
            "/root/item[1",
            empty_ns,
            false,
            CompareMode::Error,
            "未閉じ述語括弧拒否",
        ),
    ] {
        let bytes = xml.as_bytes().to_vec();
        let ns_vec: alloc::vec::Vec<(&'static str, &'static str)> = ns.to_vec();
        reg.add("System.Xml", "Xml.XDoc.XPath", name, mode, desc, |w| {
            w.write_bytes(&bytes);
            w.write_str(expr);
            let cnt = match u32::try_from(ns_vec.len()) {
                Ok(v) => v,
                Err(_) => u32::MAX,
            };
            w.write_u32(cnt);
            for (p, u) in &ns_vec {
                w.write_str(p);
                w.write_str(u);
            }
            w.write_bool(is_val);
        });
    }
}
