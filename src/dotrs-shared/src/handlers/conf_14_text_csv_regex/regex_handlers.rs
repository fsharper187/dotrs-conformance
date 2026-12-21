use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Text::RegularExpressions::{Regex, RegexError, RegexErrorKind, RegexOptions};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Text.RegularExpressions.Regex.Compile",
        handle_regex_compile,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.IsMatch",
        handle_regex_is_match,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.IsMatchTimeoutDiff",
        handle_regex_is_match_timeout_diff,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.Count",
        handle_regex_count,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.EnumerateMatches",
        handle_regex_enumerate_matches,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.MatchFirst",
        handle_regex_match_first,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.MatchesAll",
        handle_regex_matches_all,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.GroupLookup",
        handle_regex_group_lookup,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.Replace",
        handle_regex_replace,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.ReplaceWith",
        handle_regex_replace_with,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.Split",
        handle_regex_split,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.Escape",
        handle_regex_escape,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.Unescape",
        handle_regex_unescape,
    );
    reg.register(
        "System.Text.RegularExpressions.Regex.DotrsExtras",
        handle_regex_dotrs_extras,
    );
}

const fn regex_error_kind_name(kind: RegexErrorKind) -> &'static str {
    match kind {
        RegexErrorKind::EmptyGroupName => "EmptyGroupName",
        RegexErrorKind::InvalidGroupName => "InvalidGroupName",
        RegexErrorKind::DuplicateGroupName => "DuplicateGroupName",
        RegexErrorKind::UnclosedParenthesis => "UnclosedParenthesis",
        RegexErrorKind::UnmatchedClosingParenthesis => "UnmatchedClosingParenthesis",
        RegexErrorKind::UnclosedCharClass => "UnclosedCharClass",
        RegexErrorKind::InvalidCharRange => "InvalidCharRange",
        RegexErrorKind::InvalidEscape => "InvalidEscape",
        RegexErrorKind::InvalidHexEscape => "InvalidHexEscape",
        RegexErrorKind::InvalidQuantifier => "InvalidQuantifier",
        RegexErrorKind::QuantifierTargetMissing => "QuantifierTargetMissing",
        RegexErrorKind::NestingTooDeep => "NestingTooDeep",
        RegexErrorKind::PatternTooLarge => "PatternTooLarge",
        RegexErrorKind::UnsupportedFeature => "UnsupportedFeature",
    }
}

fn format_regex_error(err: &RegexError) -> String {
    format!(
        "{}|offset={}|msg={}",
        regex_error_kind_name(err.kind()),
        err.offset(),
        err.message()
    )
}

fn map_options(bits: u32) -> Result<RegexOptions, String> {
    if (bits & !0x1Fu32) != 0 {
        return Err(format!(
            "未知の RegexOptions ビットが含まれています: 0x{bits:X}"
        ));
    }
    let mut opts = RegexOptions::NONE;
    if (bits & 1) != 0 {
        opts |= RegexOptions::IGNORE_CASE;
    }
    if (bits & 2) != 0 {
        opts |= RegexOptions::MULTILINE;
    }
    if (bits & 4) != 0 {
        opts |= RegexOptions::SINGLELINE;
    }
    if (bits & 8) != 0 {
        opts |= RegexOptions::IGNORE_PATTERN_WHITESPACE;
    }
    if (bits & 16) != 0 {
        opts |= RegexOptions::EXPLICIT_CAPTURE;
    }
    Ok(opts)
}

fn compile_regex(pattern: &str, bits: u32) -> Result<Regex, RpcOutcome> {
    let opts = match map_options(bits) {
        Ok(o) => o,
        Err(e) => return Err(RpcOutcome::fatal(&e)),
    };
    let res = if opts.is_empty() {
        Regex::create(pattern)
    } else {
        Regex::create_with_options(pattern, opts)
    };
    res.map_err(|e| RpcOutcome::expected_error(&format_regex_error(&e)))
}

fn handle_regex_compile(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };

    RpcOutcome::ok_with(|w| {
        w.write_str(re.pattern());
        w.write_string_array(re.group_names());
    })
}

fn handle_regex_is_match(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };
    let matched = re.is_match(input);
    RpcOutcome::ok_with(|w| w.write_bool(matched))
}

fn handle_regex_is_match_timeout_diff(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let _timeout_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match Regex::create(pattern) {
        Ok(r) => r,
        Err(e) => return RpcOutcome::expected_error(&format_regex_error(&e)),
    };
    let matched = re.is_match(input);
    RpcOutcome::ok_with(|w| w.write_bool(matched))
}

fn handle_regex_count(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };
    let cnt = u32::try_from(re.count(input)).unwrap_or(u32::MAX);
    RpcOutcome::ok_with(|w| w.write_u32(cnt))
}

fn handle_regex_enumerate_matches(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };
    let items: Vec<(u32, u32, &str)> = re
        .enumerate_matches(input)
        .map(|vm| {
            (
                u32::try_from(vm.start()).unwrap_or(u32::MAX),
                u32::try_from(vm.len()).unwrap_or(u32::MAX),
                vm.as_str(),
            )
        })
        .collect();

    RpcOutcome::ok_with(|w| {
        w.write_array(&items, |pw, item| {
            pw.write_u32(item.0);
            pw.write_u32(item.1);
            pw.write_str(item.2);
        });
    })
}

fn handle_regex_match_first(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };

    match re.match_first(input) {
        None => RpcOutcome::ok_with(|w| w.write_bool(false)),
        Some(m) => RpcOutcome::ok_with(|w| {
            w.write_bool(true);
            w.write_u32(u32::try_from(m.index()).unwrap_or(u32::MAX));
            w.write_u32(u32::try_from(m.length()).unwrap_or(u32::MAX));
            w.write_str(m.value());
            w.write_array(m.groups(), |pw, g| {
                pw.write_bool(g.success());
                pw.write_u32(u32::try_from(g.index()).unwrap_or(u32::MAX));
                pw.write_u32(u32::try_from(g.length()).unwrap_or(u32::MAX));
                pw.write_str(g.value());
                pw.write_str(g.name());
            });
        }),
    }
}

fn handle_regex_matches_all(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };

    let all: Vec<_> = re.matches(input).collect();
    RpcOutcome::ok_with(|w| {
        w.write_array(&all, |pw, m| {
            pw.write_u32(u32::try_from(m.index()).unwrap_or(u32::MAX));
            pw.write_u32(u32::try_from(m.length()).unwrap_or(u32::MAX));
            pw.write_str(m.value());
            pw.write_array(m.groups(), |gw, g| {
                gw.write_bool(g.success());
                gw.write_u32(u32::try_from(g.index()).unwrap_or(u32::MAX));
                gw.write_u32(u32::try_from(g.length()).unwrap_or(u32::MAX));
                gw.write_str(g.value());
            });
        });
    })
}

fn handle_regex_group_lookup(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let lookup_name = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let lookup_index = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };
    let group_idx_opt = re
        .group_index(lookup_name)
        .map(|i| u32::try_from(i).unwrap_or(u32::MAX));
    let m_opt = re.match_first(input);

    RpcOutcome::ok_with(|w| {
        w.write_option(group_idx_opt.as_ref(), |pw, v| pw.write_u32(*v));
        let Some(m) = m_opt else {
            w.write_bool(false);
            return;
        };
        w.write_bool(true);
        w.write_option(m.named_group(lookup_name).as_ref(), |pw, g| {
            pw.write_bool(g.success());
            pw.write_u32(u32::try_from(g.index()).unwrap_or(u32::MAX));
            pw.write_u32(u32::try_from(g.length()).unwrap_or(u32::MAX));
            pw.write_str(g.value());
        });
        w.write_option(m.group(lookup_index as usize).as_ref(), |pw, g| {
            pw.write_bool(g.success());
            pw.write_u32(u32::try_from(g.index()).unwrap_or(u32::MAX));
            pw.write_u32(u32::try_from(g.length()).unwrap_or(u32::MAX));
            pw.write_str(g.value());
        });
    })
}

fn handle_regex_replace(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let replacement = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_count = match reader.read_option(|r| r.read_u32()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };
    let output = match max_count {
        Some(n) => re.replace_count(input, replacement, n as usize),
        None => re.replace(input, replacement),
    };
    RpcOutcome::ok_with(|w| w.write_str(&output))
}

fn handle_regex_replace_with(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let evaluator_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    if evaluator_id > 2 {
        return RpcOutcome::fatal(&format!("未知の evaluator_id です: {evaluator_id}"));
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };

    let output = re.replace_with(input, |m| match evaluator_id {
        0 => match m.value().parse::<i64>() {
            Ok(n) => format!("{}", n.saturating_mul(2)),
            Err(_) => String::from(m.value()),
        },
        1 => format!("[{}:{}]", m.index(), m.value()),
        2 => match m.group(1) {
            Some(g) if g.success() => format!("<{}>", g.value().to_ascii_uppercase()),
            _ => String::from("<>"),
        },
        _ => String::from(m.value()),
    });

    RpcOutcome::ok_with(|w| w.write_str(&output))
}

fn handle_regex_split(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pattern = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let options_bits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_parts = match reader.read_option(|r| r.read_u32()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let re = match compile_regex(pattern, options_bits) {
        Ok(r) => r,
        Err(out) => return out,
    };
    let parts = match max_parts {
        Some(n) => re.split_count(input, n as usize),
        None => re.split(input),
    };
    RpcOutcome::ok_with(|w| w.write_str_array(&parts))
}

fn handle_regex_escape(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let escaped = Regex::escape(text);
    RpcOutcome::ok_with(|w| w.write_str(&escaped))
}

fn handle_regex_unescape(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    match Regex::unescape(text) {
        Ok(s) => RpcOutcome::ok_with(|w| w.write_str(&s)),
        Err(e) => RpcOutcome::expected_error(&format_regex_error(&e)),
    }
}

fn handle_regex_dotrs_extras(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match mode {
        0 => {
            const CONST_OPTS: RegexOptions =
                RegexOptions::IGNORE_CASE.union(RegexOptions::MULTILINE);
            let combined = RegexOptions::IGNORE_CASE
                | RegexOptions::MULTILINE
                | RegexOptions::SINGLELINE
                | RegexOptions::IGNORE_PATTERN_WHITESPACE
                | RegexOptions::EXPLICIT_CAPTURE;
            let stripped = combined.without(RegexOptions::SINGLELINE);
            let intersect = combined & CONST_OPTS;
            let def_opts = RegexOptions::default();

            let Ok(re) = Regex::create_with_options(r"^abc", CONST_OPTS) else {
                return RpcOutcome::fatal("DotrsExtras mode=0 コンパイル失敗");
            };
            let ok = RegexOptions::NONE.is_empty()
                && def_opts.is_empty()
                && !CONST_OPTS.is_empty()
                && combined.contains(RegexOptions::EXPLICIT_CAPTURE)
                && !stripped.contains(RegexOptions::SINGLELINE)
                && intersect == CONST_OPTS
                && re.options() == CONST_OPTS
                && re.pattern() == "^abc";

            RpcOutcome::ok_with(|w| {
                w.write_bool(ok);
                w.write_str(re.pattern());
            })
        }
        1 => {
            const SAMPLE_ERR: RegexError = RegexError::new(
                RegexErrorKind::InvalidQuantifier,
                4,
                "量指定子の範囲指定が不正です",
            );
            let err_ok = SAMPLE_ERR.kind() == RegexErrorKind::InvalidQuantifier
                && SAMPLE_ERR.offset() == 4
                && SAMPLE_ERR.message() == "量指定子の範囲指定が不正です";
            let err_display = format!("{SAMPLE_ERR}");

            let Ok(re) = Regex::create(r"(?<tag>[あ-ん]+)?\d+") else {
                return RpcOutcome::fatal("DotrsExtras mode=1 コンパイル失敗");
            };
            let re_clone = re.clone();
            let input = "Xあ12";
            let clone_ok = re_clone.is_match(input) && re_clone.pattern() == re.pattern();

            let mut vm_iter = re.enumerate_matches(input);
            let vm_first = vm_iter.next();
            let vm_done_1 = vm_iter.next().is_none();
            let vm_done_2 = vm_iter.next().is_none();
            let vm_ok = vm_first.is_some_and(|vm| {
                vm.start() == 1
                    && vm.end() == 6
                    && vm.len() == 5
                    && !vm.is_empty()
                    && vm.as_str() == "あ12"
            }) && vm_done_1
                && vm_done_2;

            let mut rm_iter = re.matches(input);
            let rm_first = rm_iter.next();
            let rm_done_1 = rm_iter.next().is_none();
            let rm_done_2 = rm_iter.next().is_none();
            let rm_ok = rm_first.is_some_and(|m| {
                m.success()
                    && m.index() == 1
                    && m.end() == 6
                    && !m.is_empty()
                    && m.group(0).is_some_and(|g| !g.is_empty() && g.end() == 6)
                    && m.named_group("tag").is_some_and(|g| {
                        g.success() && g.index() == 1 && g.end() == 4 && g.name() == "tag"
                    })
            }) && rm_done_1
                && rm_done_2;

            let Ok(empty_re) = Regex::create(r"^") else {
                return RpcOutcome::fatal("DotrsExtras mode=1 empty_re 失敗");
            };
            let empty_match_ok = empty_re
                .match_first("abc")
                .is_some_and(|m| m.is_empty() && m.end() == 0);

            RpcOutcome::ok_with(|w| {
                w.write_bool(err_ok);
                w.write_str(&err_display);
                w.write_bool(clone_ok);
                w.write_bool(vm_ok);
                w.write_bool(rm_ok);
                w.write_bool(empty_match_ok);
            })
        }
        2 => {
            let Ok(re_mix) = Regex::create(r"(?<year>\d{4})-(\d{2})") else {
                return RpcOutcome::fatal("DotrsExtras mode=2 コンパイル失敗");
            };
            let names: Vec<String> = re_mix.group_names().to_vec();
            let idx_year = re_mix
                .group_index("year")
                .map(|i| u32::try_from(i).unwrap_or(u32::MAX));
            let idx_two = re_mix
                .group_index("2")
                .map(|i| u32::try_from(i).unwrap_or(u32::MAX));
            let idx_missing = re_mix.group_index("missing").is_none();

            let Ok(re_num) = Regex::create(r"\d+") else {
                return RpcOutcome::fatal("DotrsExtras mode=2 re_num 失敗");
            };
            let replaced_dollar0 = re_num.replace("2026-12", "[$0]");
            let split_all = re_num.split_count("a1b2c", 0);
            let split_one = re_num.split_count("a1b2c", 1);
            let unescaped_braced = match Regex::unescape(r"\u{1F680}OK") {
                Ok(s) => s,
                Err(e) => return RpcOutcome::expected_error(&format_regex_error(&e)),
            };

            RpcOutcome::ok_with(|w| {
                w.write_string_array(&names);
                w.write_option(idx_year.as_ref(), |pw, v| pw.write_u32(*v));
                w.write_option(idx_two.as_ref(), |pw, v| pw.write_u32(*v));
                w.write_bool(idx_missing);
                w.write_str(&replaced_dollar0);
                w.write_str_array(&split_all);
                w.write_str_array(&split_one);
                w.write_str(&unescaped_braced);
            })
        }
        _ => RpcOutcome::fatal(&format!("未知の DotrsExtras mode です: {mode}")),
    }
}
