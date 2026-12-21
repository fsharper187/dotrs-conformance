use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::RpcStatus;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};
use crate::suites::conf_20_xml_core::{ReaderOptsArg, write_reader_opts};

/// Suite 06 (SecurityAndErrors): DTD / XXE / Billion Laughs / 不正 XML 遮断検証（計 58 ケース）です。
pub fn register(reg: &mut SuiteRegistry) {
    let prohibit = ReaderOptsArg::document().with_dtd(0, 4096);
    let ignore = ReaderOptsArg::document().with_dtd(1, 4096);
    let parse_4k = ReaderOptsArg::document().with_dtd(2, 4096);

    let billion_laughs_text = "<!DOCTYPE lolz [\
<!ENTITY lol \"lol\">\
<!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\
<!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\">\
<!ENTITY lol4 \"&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;\">\
<!ENTITY lol5 \"&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;\">\
]><lolz>&lol5;</lolz>";

    let billion_laughs_attr = "<!DOCTYPE lolz [\
<!ENTITY lol \"lol\">\
<!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\
<!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\">\
<!ENTITY lol4 \"&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;\">\
<!ENTITY lol5 \"&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;\">\
]><lolz a=\"&lol5;\"/>";

    let cases: [(&str, ReaderOptsArg, &[u8], CompareMode, &str); 53] = [
        // DTD Prohibit (3)
        (
            "dtd_prohibit_bare_doctype",
            prohibit,
            b"<!DOCTYPE root><root/>",
            CompareMode::Error,
            "Prohibit: 単純 DOCTYPE 拒否",
        ),
        (
            "dtd_prohibit_internal_subset",
            prohibit,
            b"<!DOCTYPE root [<!ENTITY a \"x\">]><root>&a;</root>",
            CompareMode::Error,
            "Prohibit: 内部サブセット付き DOCTYPE 拒否",
        ),
        (
            "dtd_prohibit_external_system",
            prohibit,
            b"<!DOCTYPE root SYSTEM \"http://127.0.0.1:9/x.dtd\"><root/>",
            CompareMode::Error,
            "Prohibit: 外部 SYSTEM DOCTYPE 拒否",
        ),
        // DTD Ignore (3)
        (
            "dtd_ignore_internal_subset_ok",
            ignore,
            b"<!DOCTYPE root [<!ENTITY foo \"bar\">]><root>safe</root>",
            CompareMode::Exact,
            "Ignore: 内部サブセット付き DOCTYPE を安全に読み飛ばし",
        ),
        (
            "dtd_ignore_undefined_entity_text_err",
            ignore,
            b"<!DOCTYPE root [<!ENTITY foo \"bar\">]><root>&foo;</root>",
            CompareMode::Error,
            "Ignore: 本文での未定義実体 &foo; 参照拒否",
        ),
        (
            "dtd_ignore_undefined_entity_attr_err",
            ignore,
            b"<!DOCTYPE root [<!ENTITY foo \"bar\">]><root a=\"&foo;\"/>",
            CompareMode::Error,
            "Ignore: 属性値での未定義実体 &foo; 参照拒否",
        ),
        // DTD Parse / AllowInternalEntities + 防御 (11)
        (
            "dtd_parse_single_entity_text",
            parse_4k,
            b"<!DOCTYPE r [<!ENTITY g \"hello\">]><r>&g;</r>",
            CompareMode::Exact,
            "内部一般実体 1 段展開（本文）",
        ),
        (
            "dtd_parse_single_entity_attr",
            parse_4k,
            b"<!DOCTYPE r [<!ENTITY g \"hello\">]><r a=\"&g;\"/>",
            CompareMode::Exact,
            "内部一般実体 1 段展開（属性値）",
        ),
        (
            "dtd_parse_nested_3_levels",
            parse_4k,
            b"<!DOCTYPE r [<!ENTITY a \"A\"><!ENTITY b \"[&a;]\"><!ENTITY c \"(&b;-&a;)\">]><r>&c;</r>",
            CompareMode::Exact,
            "内部一般実体 3 段ネスト展開",
        ),
        (
            "dtd_parse_with_char_ref",
            parse_4k,
            b"<!DOCTYPE r [<!ENTITY sym \"&#x3042;&amp;ok\">]><r>&sym;</r>",
            CompareMode::Exact,
            "文字参照と標準実体を含む内部一般実体",
        ),
        (
            "dtd_parse_first_decl_wins",
            parse_4k,
            b"<!DOCTYPE r [<!ENTITY x \"first\"><!ENTITY x \"second\">]><r>&x;</r>",
            CompareMode::Exact,
            "同名内部実体宣言は先勝ち規則",
        ),
        (
            "dtd_err_self_cycle_text",
            parse_4k,
            b"<!DOCTYPE r [<!ENTITY a \"&a;\">]><r>&a;</r>",
            CompareMode::Error,
            "自己循環実体遮断（本文）",
        ),
        (
            "dtd_err_self_cycle_attr",
            parse_4k,
            b"<!DOCTYPE r [<!ENTITY a \"&a;\">]><r x=\"&a;\"/>",
            CompareMode::Error,
            "自己循環実体遮断（属性値）",
        ),
        (
            "dtd_err_mutual_cycle_2",
            parse_4k,
            b"<!DOCTYPE r [<!ENTITY a \"&b;\"><!ENTITY b \"&a;\">]><r>&a;</r>",
            CompareMode::Error,
            "2 段相互循環実体遮断",
        ),
        (
            "dtd_err_mutual_cycle_3",
            parse_4k,
            b"<!DOCTYPE r [<!ENTITY a \"&b;\"><!ENTITY b \"&c;\"><!ENTITY c \"&a;\">]><r>&a;</r>",
            CompareMode::Error,
            "3 段相互循環実体遮断",
        ),
        (
            "dtd_err_billion_laughs_text",
            parse_4k,
            billion_laughs_text.as_bytes(),
            CompareMode::Error,
            "Billion Laughs 指数展開遮断（本文・上限4096）",
        ),
        (
            "dtd_err_billion_laughs_attr",
            parse_4k,
            billion_laughs_attr.as_bytes(),
            CompareMode::Error,
            "Billion Laughs 指数展開遮断（属性・上限4096）",
        ),
        // 非許容制御文字・数値文字参照違反 (15)
        ("char_err_raw_nul", prohibit, b"<r>a\x00b</r>", CompareMode::Error, "生 NUL (0x00) 拒否"),
        ("char_err_raw_01", prohibit, b"<r>a\x01b</r>", CompareMode::Error, "生 C0 0x01 拒否"),
        ("char_err_raw_08", prohibit, b"<r>a\x08b</r>", CompareMode::Error, "生 C0 0x08 拒否"),
        ("char_err_raw_0b", prohibit, b"<r>a\x0Bb</r>", CompareMode::Error, "生 C0 0x0B 拒否"),
        ("char_err_raw_0c", prohibit, b"<r>a\x0Cb</r>", CompareMode::Error, "生 C0 0x0C 拒否"),
        ("char_err_raw_1f", prohibit, b"<r>a\x1Fb</r>", CompareMode::Error, "生 C0 0x1F 拒否"),
        ("charref_err_dec_zero", prohibit, b"<r>&#0;</r>", CompareMode::Error, "数値参照 &#0; 拒否"),
        ("charref_err_hex_zero", prohibit, b"<r>&#x0;</r>", CompareMode::Error, "数値参照 &#x0; 拒否"),
        ("charref_err_hex_01", prohibit, b"<r>&#x1;</r>", CompareMode::Error, "数値参照 &#x1; 拒否"),
        ("charref_err_upper_X", prohibit, b"<r>&#X41;</r>", CompareMode::Error, "大文字 &#X41; 拒否"),
        ("charref_err_surrogate_hi", prohibit, b"<r>&#xD800;</r>", CompareMode::Error, "孤立上位サロゲート &#xD800; 拒否"),
        ("charref_err_surrogate_lo", prohibit, b"<r>&#xDFFF;</r>", CompareMode::Error, "孤立下位サロゲート &#xDFFF; 拒否"),
        ("charref_err_nonchar_fffe", prohibit, b"<r>&#xFFFE;</r>", CompareMode::Error, "非文字 &#xFFFE; 拒否"),
        ("charref_err_nonchar_ffff", prohibit, b"<r>&#xFFFF;</r>", CompareMode::Error, "非文字 &#xFFFF; 拒否"),
        ("charref_err_above_unicode", prohibit, b"<r>&#x110000;</r>", CompareMode::Error, "Unicode 上限超 &#x110000; 拒否"),
        // ウェルフォームド違反 (21)
        ("wf_err_tag_case_mismatch", prohibit, b"<Tag></tag>", CompareMode::Error, "大文字小文字タグ不一致"),
        ("wf_err_tag_crossed", prohibit, b"<a><b></a></b>", CompareMode::Error, "交差タグ"),
        ("wf_err_unclosed_root", prohibit, b"<root>", CompareMode::Error, "未閉じルート要素"),
        ("wf_err_unclosed_child", prohibit, b"<root><a></root>", CompareMode::Error, "未閉じ子要素"),
        ("wf_err_empty_input", prohibit, b"", CompareMode::Error, "空入力（Document）"),
        ("wf_err_whitespace_only", prohibit, b"   \n\t ", CompareMode::Error, "空白のみ入力"),
        ("wf_err_comment_only_no_root", prohibit, b"<!--c-->", CompareMode::Error, "ルート要素欠落"),
        ("wf_err_multiple_roots", prohibit, b"<a/><b/>", CompareMode::Error, "複数ルート要素"),
        ("wf_err_text_after_root", prohibit, b"<a/>extra", CompareMode::Error, "ルート終了後の非空白テキスト"),
        ("wf_err_text_before_root", prohibit, b"lead<a/>", CompareMode::Error, "ルート開始前の非空白テキスト"),
        ("wf_err_xml_decl_not_at_start", prohibit, b" <?xml version=\"1.0\"?><r/>", CompareMode::Error, "先頭空白後の XML 宣言"),
        ("wf_err_pi_target_xml_lower", prohibit, b"<r><?xml x?></r>", CompareMode::Error, "不正 PI ターゲット xml"),
        ("wf_err_pi_target_xml_upper", prohibit, b"<r><?XML x?></r>", CompareMode::Error, "不正 PI ターゲット XML"),
        ("wf_err_comment_double_dash", prohibit, b"<r><!--a--b--></r>", CompareMode::Error, "コメント内 -- 拒否"),
        ("wf_err_comment_triple_dash_end", prohibit, b"<r><!--abc---></r>", CompareMode::Error, "コメント末尾 ---> 拒否"),
        ("wf_err_text_cdata_end_seq", prohibit, b"<r>a]]>b</r>", CompareMode::Error, "通常テキスト内 ]]> 拒否"),
        ("wf_err_duplicate_attr", prohibit, b"<r a=\"1\" a=\"2\"/>", CompareMode::Error, "重複属性名拒否"),
        ("wf_err_unclosed_attr_quote", prohibit, b"<r a=\"1/>", CompareMode::Error, "属性引用符閉じ忘れ"),
        ("wf_err_unquoted_attr", prohibit, b"<r a=1/>", CompareMode::Error, "引用符なし属性値"),
        ("wf_err_lt_in_attr", prohibit, b"<r a=\"x<y\"/>", CompareMode::Error, "属性値内生 < 拒否"),
        ("wf_err_no_space_between_attrs", prohibit, b"<r a=\"1\"b=\"2\"/>", CompareMode::Error, "属性間空白欠落"),
    ];

    for (name, opts, xml_bytes, mode, desc) in cases {
        let data = xml_bytes.to_vec();
        reg.add(
            "System.Xml",
            "Xml.Security.ParseAndDrain",
            name,
            mode,
            desc,
            |w| {
                write_reader_opts(w, opts);
                w.write_bytes(&data);
            },
        );
    }

    // 初期設計書 (dotrs-xml/architecture.md §4-2) のゼロトラスト XXE 遮断方針に基づく意図的仕様差 (5 件)
    let xxe_changed: [(&str, &[u8], &str); 5] = [
        (
            "dtd_err_xxe_doctype_system",
            b"<!DOCTYPE root SYSTEM \"http://127.0.0.1:9/x.dtd\"><root/>",
            "XXE 外部 SYSTEM DTD（.NET XmlResolver=null は Ok 黙殺 / dotrs-xml は ExternalEntityProhibited 即拒否）",
        ),
        (
            "dtd_err_xxe_doctype_public",
            b"<!DOCTYPE root PUBLIC \"-//X//Y//EN\" \"http://127.0.0.1:9/x.dtd\"><root/>",
            "XXE 外部 PUBLIC DTD（.NET XmlResolver=null は Ok 黙殺 / dotrs-xml は ExternalEntityProhibited 即拒否）",
        ),
        (
            "dtd_err_xxe_entity_system_ref",
            b"<!DOCTYPE root [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><root>&xxe;</root>",
            "XXE 外部 SYSTEM 実体参照（.NET XmlResolver=null は Ok 黙殺 / dotrs-xml は ExternalEntityProhibited 即拒否）",
        ),
        (
            "dtd_err_xxe_entity_public_ref",
            b"<!DOCTYPE root [<!ENTITY xxe PUBLIC \"-//X//Y\" \"http://127.0.0.1:9/s\">]><root>&xxe;</root>",
            "XXE 外部 PUBLIC 実体参照（.NET XmlResolver=null は Ok 黙殺 / dotrs-xml は ExternalEntityProhibited 即拒否）",
        ),
        (
            "dtd_err_xxe_param_entity",
            b"<!DOCTYPE root [<!ENTITY % pe SYSTEM \"http://127.0.0.1:9/p.dtd\">%pe;]><root/>",
            "XXE パラメータ実体宣言（.NET XmlResolver=null は Ok 黙殺 / dotrs-xml は ExternalEntityProhibited 即拒否）",
        ),
    ];

    for (name, xml_bytes, desc) in xxe_changed {
        let data = xml_bytes.to_vec();
        reg.add_with_verifier(
            "System.Xml",
            "Xml.Security.ParseAndDrain",
            name,
            CompareMode::Changed,
            desc,
            |w| {
                write_reader_opts(w, parse_4k);
                w.write_bytes(&data);
            },
            verify_xxe_zero_trust_strict,
        );
    }
}

/// `.NET 11` (`DtdProcessing.Parse` + `XmlResolver = null`) が `Status=0 (Ok)` で黙殺する一方、
/// `dotrs-xml` 3 環境すべてが初期設計方針通り `Status=1 (ExpectedError)` かつ
/// `ExternalEntityProhibited:`（3 環境完全一致）で即時遮断することを厳密検証します。
fn verify_xxe_zero_trust_strict(resp: &FourEnvResponses) -> Result<(), String> {
    let orig_res = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] Original 応答が欠落しています"))?;
    let orig_out = orig_res.as_ref().map_err(|e| format!("[csharp] {e}"))?;
    if orig_out.status != RpcStatus::Ok {
        let detail = String::from_utf8_lossy(&orig_out.payload);
        return Err(format!(
            "[csharp] XmlResolver=null 時の Ok (黙殺) を期待しましたが {:?} でした: {detail}",
            orig_out.status
        ));
    }

    let mut base_payload: Option<&[u8]> = None;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] ExpectedError (1) を期待しましたが {:?} ({}B) でした",
                out.status,
                out.payload.len()
            ));
        }
        let msg = core::str::from_utf8(&out.payload)
            .map_err(|_| format!("[{env}] エラーペイロードが有効な UTF-8 ではありません"))?;
        if !msg.starts_with("ExternalEntityProhibited:") {
            return Err(format!(
                "[{env}] ExternalEntityProhibited: ではありません: {msg}"
            ));
        }
        if let Some(base) = base_payload {
            if out.payload.as_slice() != base {
                return Err(format!(
                    "[{env}] dotrs 3 環境間でエラーメッセージが不一致です"
                ));
            }
        } else {
            base_payload = Some(out.payload.as_slice());
        }
    }
    Ok(())
}
