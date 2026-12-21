use alloc::format;
use alloc::string::String;
use dotrs::System::IO::{IoError, IoErrorKind};
use dotrs::System::Text::{
    DecodeMap, EncodeMap, Encoding, EncodingError, EncodingErrorKind, EncodingOptions, FieldPad,
    PadDirection, normalize_japanese_symbols,
};

use super::{encoding_to_id, id_to_encoding, id_to_glyph_style};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(crate) fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Text.Encoding.Metadata", handle_metadata);
    reg.register(
        "System.Text.Encoding.ResolveNameAndCodePage",
        handle_resolve_name_cp,
    );
    reg.register("System.Text.Encoding.EncodeStrict", handle_encode_strict);
    reg.register("System.Text.Encoding.DecodeStrict", handle_decode_strict);
    reg.register("System.Text.Encoding.DecodeKeepBom", handle_decode_keep_bom);
    reg.register("System.Text.Encoding.EncodeLossy", handle_encode_lossy);
    reg.register("System.Text.Encoding.DecodeLossy", handle_decode_lossy);
    reg.register("System.Text.Encoding.EncodeReplace", handle_encode_replace);
    reg.register("System.Text.Encoding.DecodeReplace", handle_decode_replace);
    reg.register("System.Text.Encoding.WithOptions", handle_with_options);
    reg.register("System.Text.Encoding.ErrorInspect", handle_error_inspect);
    reg.register("System.Text.Encoding.MapsAndHooks", handle_maps_and_hooks);
    reg.register(
        "System.Text.Encoding.NormalizeSymbols",
        handle_normalize_symbols,
    );
    reg.register("System.Text.Encoding.Detect", handle_detect);
    reg.register("System.Text.Encoding.FixedField", handle_fixed_field);
}

fn handle_metadata(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let name = enc.name();
    let cp_opt = enc.code_page();
    let bom = enc.bom_bytes();
    let is_sb = enc.is_single_byte();
    let is_ebcdic = enc.is_ebcdic();

    RpcOutcome::ok_with(|w| {
        w.write_str(name);
        w.write_option(cp_opt.as_ref(), |pw, v| pw.write_u32(*v));
        w.write_bytes(bom);
        w.write_bool(is_sb);
        w.write_bool(is_ebcdic);
    })
}

fn handle_resolve_name_cp(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let is_code_page = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let label = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let cp = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let resolved = if is_code_page {
        Encoding::from_code_page(cp)
    } else {
        Encoding::from_name(label)
    };
    let id_opt = resolved.map(encoding_to_id);
    RpcOutcome::ok_with(|w| w.write_option(id_opt.as_ref(), |pw, v| pw.write_u8(*v)))
}

fn handle_encode_strict(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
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

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    match enc.encode_strict(text) {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_decode_strict(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let raw = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    match enc.decode_strict(raw) {
        Ok(text) => RpcOutcome::ok_with(|w| w.write_str(&text)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_decode_keep_bom(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let raw = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let opts = EncodingOptions::new().with_strip_bom_on_decode(false);
    match enc.decode_with_options(raw, opts) {
        Ok(text) => RpcOutcome::ok_with(|w| w.write_str(&text)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_encode_lossy(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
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

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let bytes = enc.encode_lossy(text);
    RpcOutcome::ok_with(|w| w.write_bytes(&bytes))
}

fn handle_decode_lossy(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let raw = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let text = enc.decode_lossy(raw);
    RpcOutcome::ok_with(|w| w.write_str(&text))
}

fn handle_encode_replace(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let replacement = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    match enc.encode_replace(text, replacement) {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_decode_replace(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let raw = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let replacement = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let text = enc.decode_replace(raw, replacement);
    RpcOutcome::ok_with(|w| w.write_str(&text))
}

fn handle_with_options(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_encode = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let strip_bom = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let accept_compat = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let glyph_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let glyph = match id_to_glyph_style(glyph_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let opts = EncodingOptions::new()
        .with_strip_bom_on_decode(strip_bom)
        .with_accept_compat_variants_on_encode(accept_compat)
        .with_decode_glyph_style(glyph);

    if is_encode {
        let Ok(text) = core::str::from_utf8(input) else {
            return RpcOutcome::fatal("encode 用入力が有効な UTF-8 ではありません");
        };
        match enc.encode_with_options(text, opts) {
            Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
            Err(err) => RpcOutcome::expected_error(&format!("{err}")),
        }
    } else {
        match enc.decode_with_options(input, opts) {
            Ok(text) => RpcOutcome::ok_with(|w| w.write_str(&text)),
            Err(err) => RpcOutcome::expected_error(&format!("{err}")),
        }
    }
}

fn handle_error_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_encode = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let accept_compat = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let err = if is_encode {
        let Ok(text) = core::str::from_utf8(input) else {
            return RpcOutcome::fatal("encode 用入力が有効な UTF-8 ではありません");
        };
        let opts = EncodingOptions::new().with_accept_compat_variants_on_encode(accept_compat);
        match enc.encode_with_options(text, opts) {
            Ok(_) => {
                return RpcOutcome::expected_error("エンコードエラーを期待しましたが成功しました");
            }
            Err(e) => e,
        }
    } else {
        match enc.decode(input) {
            Ok(_) => {
                return RpcOutcome::expected_error("デコードエラーを期待しましたが成功しました");
            }
            Err(e) => e,
        }
    };

    let (kind_code, cp) = match err.kind() {
        EncodingErrorKind::InvalidByteSequence => (0u8, 0u32),
        EncodingErrorKind::UnexpectedEof => (1u8, 0u32),
        EncodingErrorKind::UnmappableChar(c) => (2u8, c as u32),
        EncodingErrorKind::UndefinedCode => (3u8, 0u32),
        EncodingErrorKind::InvalidConfiguration => (4u8, 0u32),
    };
    let err_enc_id = encoding_to_id(err.encoding());
    let offset_u32 = u32::try_from(err.offset()).unwrap_or(u32::MAX);
    let len_u32 = u32::try_from(err.length()).unwrap_or(u32::MAX);
    let msg = err.message();
    let disp = format!("{err}");
    let io_err: IoError = err.into();
    let io_kind_code = match io_err.kind() {
        IoErrorKind::InvalidUtf8 => 1u8,
        IoErrorKind::InvalidData => 2u8,
        _ => 255u8,
    };

    RpcOutcome::ok_with(|w| {
        w.write_u8(kind_code);
        w.write_u32(cp);
        w.write_u8(err_enc_id);
        w.write_u32(offset_u32);
        w.write_u32(len_u32);
        w.write_str(msg);
        w.write_str(&disp);
        w.write_u8(io_kind_code);
    })
}

fn handle_maps_and_hooks(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    match case_kind {
        0 => {
            static SORTED_GAIJI: &[(&[u8], &str)] =
                &[(b"\xF0\x40", "[外字1]"), (b"\xF0\x41", "[外字2]")];
            let map = DecodeMap::from_sorted_slice(SORTED_GAIJI);
            let hit = map.lookup(b"\xF0\x41").unwrap_or("");
            let miss = map.lookup(b"\xF0\x42").is_none();
            match enc.decode_with_map(input, &map) {
                Ok(text) => RpcOutcome::ok_with(|w| {
                    w.write_str(&text);
                    w.write_str(hit);
                    w.write_bool(miss);
                }),
                Err(err) => RpcOutcome::expected_error(&format!("{err}")),
            }
        }
        1 => {
            let entries = [(b"\xFF".as_slice(), "<FF>"), (b"\x80".as_slice(), "<EUR>")];
            let map = DecodeMap::from_entries(&entries);
            match enc.decode_with_map(input, &map) {
                Ok(text) => RpcOutcome::ok_with(|w| w.write_str(&text)),
                Err(err) => RpcOutcome::expected_error(&format!("{err}")),
            }
        }
        2 => {
            static SORTED_KANJI: &[(char, &str)] = &[('髙', "高"), ('﨑', "崎")];
            let map = EncodeMap::from_sorted_slice(SORTED_KANJI);
            let hit = map.lookup('髙').unwrap_or("");
            let miss = map.lookup('山').is_none();
            let Ok(text) = core::str::from_utf8(input) else {
                return RpcOutcome::fatal("入力が有効な UTF-8 ではありません");
            };
            match enc.encode_with_map(text, &map) {
                Ok(bytes) => RpcOutcome::ok_with(|w| {
                    w.write_bytes(&bytes);
                    w.write_str(hit);
                    w.write_bool(miss);
                }),
                Err(err) => RpcOutcome::expected_error(&format!("{err}")),
            }
        }
        3 => {
            let entries = [('😀', ":grin:"), ('あ', "a"), ('★', "日本")];
            let map = EncodeMap::from_entries(&entries);
            let Ok(text) = core::str::from_utf8(input) else {
                return RpcOutcome::fatal("入力が有効な UTF-8 ではありません");
            };
            match enc.encode_with_map(text, &map) {
                Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
                Err(err) => RpcOutcome::expected_error(&format!("{err}")),
            }
        }
        4 => {
            let res = enc.decode_with_hook(input, |info| {
                if info.bytes == [0xEE] {
                    return Err(EncodingError::new(
                        EncodingErrorKind::InvalidByteSequence,
                        enc,
                        info.offset,
                        info.bytes.len(),
                        "フックにより中断されました",
                    ));
                }
                let mut hex = String::new();
                for &b in info.bytes {
                    hex.push_str(&format!("{b:02X}"));
                }
                Ok(format!("[{:?}@{}:{hex}]", info.kind, info.offset))
            });
            match res {
                Ok(text) => RpcOutcome::ok_with(|w| w.write_str(&text)),
                Err(err) => RpcOutcome::expected_error(&format!("{err}")),
            }
        }
        5 => {
            let Ok(text) = core::str::from_utf8(input) else {
                return RpcOutcome::fatal("入力が有効な UTF-8 ではありません");
            };
            let res = enc.encode_with_hook(text, |info, sink| {
                if info.ch == '😀' {
                    sink.write_replacement_str(&format!("[U+{:X}@{}]", info.ch as u32, info.offset))
                } else if info.ch == '★' {
                    sink.write_raw_sbcs(b"*")
                } else if info.ch == '♥' {
                    sink.write_raw_dbcs_pair(0x40, 0x40)
                } else {
                    Err(EncodingError::new(
                        EncodingErrorKind::UnmappableChar(info.ch),
                        enc,
                        info.offset,
                        info.ch.len_utf8(),
                        "未対応文字",
                    ))
                }
            });
            match res {
                Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
                Err(err) => RpcOutcome::expected_error(&format!("{err}")),
            }
        }
        6 => {
            let Ok(text) = core::str::from_utf8(input) else {
                return RpcOutcome::fatal("入力が有効な UTF-8 ではありません");
            };
            let res = enc.encode_with_hook(text, |info, sink| {
                if info.ch == '😀' {
                    sink.write_raw_sbcs(b"\x0E")
                } else {
                    sink.write_raw_dbcs_pair(0x20, 0x20)
                }
            });
            match res {
                Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
                Err(err) => RpcOutcome::expected_error(&format!("{err}")),
            }
        }
        _ => RpcOutcome::fatal("未知の MapsAndHooks case_kind です"),
    }
}

fn handle_normalize_symbols(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let style_id = match reader.read_u8() {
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

    let style = match id_to_glyph_style(style_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let normalized = normalize_japanese_symbols(text, style);
    RpcOutcome::ok_with(|w| w.write_str(&normalized))
}

fn handle_detect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let det_simple = Encoding::detect(raw);
    let det = Encoding::detect_detailed(raw);

    RpcOutcome::ok_with(|w| {
        w.write_u8(encoding_to_id(det_simple));
        w.write_u8(encoding_to_id(det.encoding));
        w.write_u8(det.confidence);
        w.write_bool(det.has_bom);
    })
}

fn handle_fixed_field(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let limit_or_len = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let dir_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pad_byte = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let input = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let enc = match id_to_encoding(enc_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let dir = match dir_id {
        0 => PadDirection::Right,
        1 => PadDirection::Left,
        _ => return RpcOutcome::fatal("未知の PadDirection ID です"),
    };
    let pad = match pad_kind {
        0 => FieldPad::Space,
        1 => FieldPad::FullwidthSpace,
        2 => FieldPad::Zero,
        3 => FieldPad::CustomSbcs(pad_byte),
        _ => return RpcOutcome::fatal("未知の FieldPad ID です"),
    };

    match op {
        0 => match enc.valid_truncate_len(input, limit_or_len) {
            Ok(n) => {
                let n_u32 = u32::try_from(n).unwrap_or(u32::MAX);
                RpcOutcome::ok_with(|w| w.write_u32(n_u32))
            }
            Err(err) => RpcOutcome::expected_error(&format!("{err}")),
        },
        1 => match enc.truncate_encoded_bytes(input, limit_or_len) {
            Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
            Err(err) => RpcOutcome::expected_error(&format!("{err}")),
        },
        2 => {
            let Ok(text) = core::str::from_utf8(input) else {
                return RpcOutcome::fatal("encode_fixed_field 用入力が有効な UTF-8 ではありません");
            };
            match enc.encode_fixed_field(text, limit_or_len, dir, pad) {
                Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
                Err(err) => RpcOutcome::expected_error(&format!("{err}")),
            }
        }
        3 => {
            let Ok(text) = core::str::from_utf8(input) else {
                return RpcOutcome::fatal(
                    "encode_fixed_field_lossy 用入力が有効な UTF-8 ではありません",
                );
            };
            let bytes = enc.encode_fixed_field_lossy(text, limit_or_len, dir, pad);
            RpcOutcome::ok_with(|w| w.write_bytes(&bytes))
        }
        _ => RpcOutcome::fatal("未知の FixedField op です"),
    }
}
