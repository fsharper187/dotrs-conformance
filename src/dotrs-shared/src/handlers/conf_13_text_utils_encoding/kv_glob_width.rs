use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::IO::IoErrorKind;
use dotrs::System::Text::{
    AmbiguousWidth, KeyValueDocument, KeyValueError, KeyValueFormat, KeyValueText, WidthTargets,
    char_width, char_width_cjk, char_width_with, display_width, display_width_cjk,
    display_width_with, fullwidth_katakana_to_halfwidth, glob_match, glob_match_ignore_ascii_case,
    halfwidth_katakana_to_fullwidth, hiragana_to_katakana, katakana_to_hiragana, path_glob_match,
    path_glob_match_ignore_ascii_case, to_fullwidth, to_fullwidth_with, to_halfwidth,
    to_halfwidth_with, truncate_by_width,
};

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

pub(crate) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Text.KeyValueDocument.ParseAndInspect",
        handle_kv_parse_and_inspect,
    );
    reg.register(
        "System.Text.KeyValueDocument.ParseErrorDetail",
        handle_kv_parse_error_detail,
    );
    reg.register(
        "System.Text.KeyValueDocument.EditRoundTrip",
        handle_kv_edit_roundtrip,
    );
    reg.register("System.Text.KeyValueText.Helpers", handle_kv_text_helpers);

    reg.register("System.Text.GlobMatch.GlobMatch", handle_glob_match);
    reg.register(
        "System.Text.GlobMatch.PathGlobMatch",
        handle_path_glob_match,
    );

    reg.register("System.Text.DisplayWidth.CharWidth", handle_char_width);
    reg.register("System.Text.DisplayWidth.StringWidth", handle_string_width);
    reg.register(
        "System.Text.DisplayWidth.TruncateByWidth",
        handle_truncate_by_width,
    );

    reg.register(
        "System.Text.WidthAndKanaConvert.Convert",
        handle_width_kana_convert,
    );
    reg.register(
        "System.Text.WidthAndKanaConvert.WidthTargetsOps",
        handle_width_targets_ops,
    );
}

fn id_to_kv_format(id: u8) -> Result<KeyValueFormat, String> {
    match id {
        0 => Ok(KeyValueFormat::Ini),
        1 => Ok(KeyValueFormat::DotEnv),
        2 => Ok(KeyValueFormat::Properties),
        _ => Err(format!("未知の KeyValueFormat ID です: {id}")),
    }
}

const fn kv_format_to_id(fmt: KeyValueFormat) -> u8 {
    match fmt {
        KeyValueFormat::Ini => 0,
        KeyValueFormat::DotEnv => 1,
        KeyValueFormat::Properties => 2,
    }
}

fn write_kv_pairs(w: &mut PayloadWriter, pairs: &[(String, String)]) {
    w.write_array(pairs, |pw, (k, v)| {
        pw.write_str(k);
        pw.write_str(v);
    });
}

fn handle_kv_parse_and_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let format_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_default_parse = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let query_section = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let query_key = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let fmt = match id_to_kv_format(format_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let doc = match if use_default_parse {
        KeyValueDocument::parse(&text)
    } else {
        KeyValueDocument::parse_with_format(&text, fmt)
    } {
        Ok(d) => d,
        Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
    };

    let actual_fmt = kv_format_to_id(doc.format());
    let sections = doc.sections();
    let sec_ref = query_section.as_deref();

    let entries: Vec<(String, String)> = doc
        .entries(sec_ref)
        .into_iter()
        .map(|(k, v)| (String::from(k), String::from(v)))
        .collect();

    let got_val: Option<String> = match sec_ref {
        Some(sec) => doc.get_in_section(sec, &query_key).map(String::from),
        None => doc.get(&query_key).map(String::from),
    };

    let try_res = match sec_ref {
        Some(sec) => doc.try_get_in_section(sec, &query_key),
        None => doc.try_get(&query_key),
    };
    let (try_ok, try_val_or_not_found) = match try_res {
        Ok(v) => (true, String::from(v)),
        Err(err) => (
            false,
            if err.kind() == IoErrorKind::NotFound {
                String::from("NotFound")
            } else {
                String::from("OtherIoError")
            },
        ),
    };

    let dict = doc.to_dictionary(sec_ref);
    let mut dict_pairs: Vec<(String, String)> =
        dict.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    dict_pairs.sort_by(|a, b| a.0.cmp(&b.0));

    let ordered_dict = doc.to_ordered_dictionary(sec_ref);
    let ordered_pairs: Vec<(String, String)> = ordered_dict
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let serialized = doc.to_text();
    let displayed = format!("{doc}");

    RpcOutcome::ok_with(|w| {
        w.write_u8(actual_fmt);
        w.write_str_array(&sections);
        write_kv_pairs(w, &entries);
        w.write_option(got_val.as_ref(), |pw, s| pw.write_str(s));
        w.write_bool(try_ok);
        w.write_str(&try_val_or_not_found);
        write_kv_pairs(w, &dict_pairs);
        write_kv_pairs(w, &ordered_pairs);
        w.write_str(&serialized);
        w.write_str(&displayed);
    })
}

fn handle_kv_parse_error_detail(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let format_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let fmt = match id_to_kv_format(format_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    match KeyValueDocument::parse_with_format(&text, fmt) {
        Ok(_) => RpcOutcome::expected_error("構文エラーを期待しましたが解析に成功しました"),
        Err(err) => {
            let line_u32 = u32::try_from(err.line()).unwrap_or(u32::MAX);
            let msg = err.message();
            let disp = format!("{err}");
            let sample_custom = KeyValueError::new(0, "カスタム静的メッセージ");
            let sample_disp = format!("{sample_custom}");
            RpcOutcome::ok_with(|w| {
                w.write_u32(line_u32);
                w.write_str(msg);
                w.write_str(&disp);
                w.write_str(&sample_disp);
            })
        }
    }
}

struct KvEditOp {
    op_kind: u8,
    section: Option<String>,
    key: String,
    value: String,
}

fn handle_kv_edit_roundtrip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let format_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ops = match reader.read_array(|r| {
        let op_kind = r.read_u8()?;
        let section = r.read_option(|rr| rr.read_string())?;
        let key = r.read_string()?;
        let value = r.read_string()?;
        Ok(KvEditOp {
            op_kind,
            section,
            key,
            value,
        })
    }) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let fmt = match id_to_kv_format(format_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let mut doc = if text.is_empty() {
        KeyValueDocument::new(fmt)
    } else {
        match KeyValueDocument::parse_with_format(&text, fmt) {
            Ok(d) => d,
            Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
        }
    };

    let mut removed_values: Vec<Option<String>> = Vec::new();
    for op in &ops {
        match op.op_kind {
            0 => match op.section.as_deref() {
                Some(sec) => doc.set_in_section(sec, &op.key, &op.value),
                None => doc.set(&op.key, &op.value),
            },
            1 => {
                let removed = match op.section.as_deref() {
                    Some(sec) => doc.remove_in_section(sec, &op.key),
                    None => doc.remove(&op.key),
                };
                removed_values.push(removed);
            }
            _ => return RpcOutcome::fatal("未知の KvEditOp 種別です"),
        }
    }

    let out_text = doc.to_text();
    let sections = doc.sections();
    let default_doc = KeyValueDocument::default();
    let default_fmt = kv_format_to_id(default_doc.format());

    RpcOutcome::ok_with(|w| {
        w.write_str(&out_text);
        w.write_str_array(&sections);
        w.write_array(&removed_values, |pw, opt| {
            pw.write_option(opt.as_ref(), |ppw, s| ppw.write_str(s));
        });
        w.write_u8(default_fmt);
    })
}

fn handle_kv_text_helpers(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let format_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let query_key = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let fmt = match id_to_kv_format(format_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    match mode {
        0 => {
            let res = match fmt {
                KeyValueFormat::Ini => KeyValueText::parse_ini(&text),
                KeyValueFormat::DotEnv => KeyValueText::parse_dotenv(&text),
                KeyValueFormat::Properties => KeyValueText::parse_properties(&text),
            };
            let doc = match res {
                Ok(d) => d,
                Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
            };
            let got = doc.get(&query_key).map(String::from);
            let out_text = doc.to_text();
            RpcOutcome::ok_with(|w| {
                w.write_option(got.as_ref(), |pw, s| pw.write_str(s));
                w.write_str(&out_text);
            })
        }
        1 => {
            let dict = match KeyValueText::parse_to_dictionary(&text, fmt) {
                Ok(d) => d,
                Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
            };
            let mut pairs: Vec<(String, String)> =
                dict.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            RpcOutcome::ok_with(|w| write_kv_pairs(w, &pairs))
        }
        _ => RpcOutcome::fatal("未知の KeyValueText mode です"),
    }
}

fn handle_glob_match(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ignore_case = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let matched = if ignore_case {
        glob_match_ignore_ascii_case(pattern, text)
    } else {
        glob_match(pattern, text)
    };
    RpcOutcome::ok_with(|w| w.write_bool(matched))
}

fn handle_path_glob_match(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ignore_case = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let path = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let matched = if ignore_case {
        path_glob_match_ignore_ascii_case(pattern, path)
    } else {
        path_glob_match(pattern, path)
    };
    RpcOutcome::ok_with(|w| w.write_bool(matched))
}

fn handle_char_width(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let code_point = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let Some(ch) = char::from_u32(code_point) else {
        return RpcOutcome::expected_error("不正な Unicode スカラー値です");
    };
    let width = match mode {
        0 => char_width(ch),
        1 => char_width_cjk(ch),
        2 => char_width_with(ch, AmbiguousWidth::Narrow),
        3 => char_width_with(ch, AmbiguousWidth::Wide),
        _ => return RpcOutcome::fatal("未知の CharWidth mode です"),
    };
    let width_u32 = u32::try_from(width).unwrap_or(u32::MAX);
    RpcOutcome::ok_with(|w| w.write_u32(width_u32))
}

fn handle_string_width(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let width = match mode {
        0 => display_width(text),
        1 => display_width_cjk(text),
        2 => display_width_with(text, AmbiguousWidth::Narrow),
        3 => display_width_with(text, AmbiguousWidth::Wide),
        _ => return RpcOutcome::fatal("未知の StringWidth mode です"),
    };
    let width_u32 = u32::try_from(width).unwrap_or(u32::MAX);
    RpcOutcome::ok_with(|w| w.write_u32(width_u32))
}

fn handle_truncate_by_width(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_columns = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ambiguous_wide = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let amb = if ambiguous_wide {
        AmbiguousWidth::Wide
    } else {
        AmbiguousWidth::Narrow
    };
    let sliced = truncate_by_width(text, max_columns, amb);
    RpcOutcome::ok_with(|w| w.write_str(sliced))
}

fn targets_from_bits(bits: u32) -> WidthTargets {
    let mut t = WidthTargets::NONE;
    if (bits & 1) != 0 {
        t |= WidthTargets::UPPER_ALPHA;
    }
    if (bits & 2) != 0 {
        t |= WidthTargets::LOWER_ALPHA;
    }
    if (bits & 4) != 0 {
        t |= WidthTargets::DIGITS;
    }
    if (bits & 8) != 0 {
        t |= WidthTargets::ASCII_SYMBOLS;
    }
    if (bits & 16) != 0 {
        t |= WidthTargets::CURRENCY_SYMBOLS;
    }
    if (bits & 32) != 0 {
        t |= WidthTargets::SPACE;
    }
    if (bits & 64) != 0 {
        t |= WidthTargets::KATAKANA;
    }
    t
}

fn handle_width_kana_convert(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let targets_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let targets = targets_from_bits(targets_bits);
    let out = match op {
        0 => to_fullwidth(text),
        1 => to_fullwidth_with(text, targets),
        2 => to_halfwidth(text),
        3 => to_halfwidth_with(text, targets),
        4 => halfwidth_katakana_to_fullwidth(text),
        5 => fullwidth_katakana_to_halfwidth(text),
        6 => hiragana_to_katakana(text),
        7 => katakana_to_hiragana(text),
        _ => return RpcOutcome::fatal("未知の WidthAndKanaConvert op です"),
    };
    RpcOutcome::ok_with(|w| w.write_str(&out))
}

fn handle_width_targets_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut mut_t = WidthTargets::ALPHA;
    mut_t |= WidthTargets::DIGITS;
    let is_alnum = mut_t == WidthTargets::ALPHANUMERIC;
    mut_t &= WidthTargets::UPPER_ALPHA | WidthTargets::DIGITS;
    let is_upper_digits = mut_t == WidthTargets::UPPER_ALPHA.union(WidthTargets::DIGITS);
    mut_t ^= WidthTargets::DIGITS;
    let is_upper_only = mut_t == WidthTargets::UPPER_ALPHA;
    mut_t -= WidthTargets::UPPER_ALPHA;
    let is_empty_after_sub = mut_t.is_empty();

    let ascii_no_space = WidthTargets::ASCII.without(WidthTargets::SPACE);
    let inter =
        WidthTargets::ASCII.intersection(WidthTargets::ALPHANUMERIC | WidthTargets::KATAKANA);
    let contains_alpha = WidthTargets::ALL.contains(WidthTargets::ALPHA);
    let not_contains_kana = !WidthTargets::ASCII.contains(WidthTargets::KATAKANA);
    let sym_bits = WidthTargets::SYMBOLS.bits();
    let all_bits = WidthTargets::ALL.bits();
    let default_empty = WidthTargets::default().is_empty();

    RpcOutcome::ok_with(|w| {
        w.write_bool(is_alnum);
        w.write_bool(is_upper_digits);
        w.write_bool(is_upper_only);
        w.write_bool(is_empty_after_sub);
        w.write_u32(ascii_no_space.bits());
        w.write_u32(inter.bits());
        w.write_bool(contains_alpha);
        w.write_bool(not_contains_kana);
        w.write_u32(sym_bits);
        w.write_u32(all_bits);
        w.write_bool(default_empty);
    })
}
