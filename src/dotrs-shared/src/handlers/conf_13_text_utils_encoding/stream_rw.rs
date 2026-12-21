use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::{IoErrorKind, IoResult, Read, Write};
use dotrs::System::Text::{Encoding, EncodingOptions, EncodingReader, EncodingWriter};

use super::{encoding_to_id, id_to_encoding, id_to_glyph_style};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(crate) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Text.EncodingReader.ReadChunked",
        handle_reader_read_chunked,
    );
    reg.register(
        "System.Text.EncodingWriter.WriteChunked",
        handle_writer_write_chunked,
    );
    reg.register(
        "System.Text.EncodingWriter.PartialAndFlushBehavior",
        handle_writer_partial_and_flush,
    );
}

struct ChunkedSliceReader<'a> {
    rest: &'a [u8],
    max_chunk: usize,
}

impl<'a> ChunkedSliceReader<'a> {
    const fn new(data: &'a [u8], max_chunk: usize) -> Self {
        Self {
            rest: data,
            max_chunk: if max_chunk == 0 {
                usize::MAX
            } else {
                max_chunk
            },
        }
    }

    const fn remaining_len(&self) -> usize {
        self.rest.len()
    }
}

impl Read for ChunkedSliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if self.rest.is_empty() || buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(self.max_chunk).min(self.rest.len());
        let Some(src) = self.rest.get(..n) else {
            return Ok(0);
        };
        let Some(dst) = buf.get_mut(..n) else {
            return Ok(0);
        };
        dst.copy_from_slice(src);
        self.rest = self.rest.get(n..).unwrap_or(&[]);
        Ok(n)
    }
}

struct OneByteLimitWriter {
    buf: Vec<u8>,
}

impl OneByteLimitWriter {
    const fn new() -> Self {
        Self { buf: Vec::new() }
    }
}

impl Write for OneByteLimitWriter {
    fn write(&mut self, data: &[u8]) -> IoResult<usize> {
        if let Some(&first) = data.first() {
            self.buf.push(first);
            Ok(1)
        } else {
            Ok(0)
        }
    }

    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

fn handle_reader_read_chunked(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunk_size = match reader.read_u8() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let read_buf_size = match reader.read_u8() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let lossy = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let strip_bom = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let glyph_id = match reader.read_u8() {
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
    let glyph = match id_to_glyph_style(glyph_id) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let src = ChunkedSliceReader::new(raw, chunk_size);
    let mut enc_reader = if strip_bom && glyph_id == 0 {
        if lossy {
            EncodingReader::new_lossy(src, enc)
        } else {
            EncodingReader::new(src, enc)
        }
    } else {
        let opts = EncodingOptions::new()
            .with_strip_bom_on_decode(strip_bom)
            .with_decode_glyph_style(glyph);
        EncodingReader::with_options(src, enc, opts, lossy)
    };

    let actual_enc_id = encoding_to_id(enc_reader.encoding());

    let text = if read_buf_size == 0 {
        let mut out = String::new();
        if let Err(err) = enc_reader.read_to_string(&mut out) {
            return RpcOutcome::expected_error(&format!("{err}"));
        }
        out
    } else {
        let mut out_bytes: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; read_buf_size];
        loop {
            match enc_reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(slice) = buf.get(..n) {
                        out_bytes.extend_from_slice(slice);
                    }
                }
                Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
            }
        }
        match String::from_utf8(out_bytes) {
            Ok(s) => s,
            Err(_) => {
                return RpcOutcome::fatal("EncodingReader::read が不正な UTF-8 を出力しました");
            }
        }
    };

    let inner = enc_reader.into_inner();
    if inner.remaining_len() != 0 {
        return RpcOutcome::expected_error("ストリーム終端後に未読バイトが残っています");
    }

    RpcOutcome::ok_with(|w| {
        w.write_str(&text);
        w.write_u8(actual_enc_id);
    })
}

fn handle_writer_write_chunked(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let enc_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let lossy = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let accept_compat = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_write_str = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let flush_shift_mid = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunks = match reader.read_bytes_array() {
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

    let mut enc_writer = if accept_compat {
        if lossy {
            EncodingWriter::new_lossy(Vec::new(), enc)
        } else {
            EncodingWriter::new(Vec::new(), enc)
        }
    } else {
        let opts = EncodingOptions::new().with_accept_compat_variants_on_encode(false);
        EncodingWriter::with_options(Vec::new(), enc, opts, lossy)
    };

    let mid = chunks.len() / 2;
    for (idx, chunk) in chunks.iter().enumerate() {
        if use_write_str {
            let Ok(text) = core::str::from_utf8(chunk) else {
                return RpcOutcome::expected_error(
                    "write_str 用チャンクが有効な UTF-8 ではありません",
                );
            };
            if let Err(err) = enc_writer.write_str(text) {
                return RpcOutcome::expected_error(&format!("{err}"));
            }
        } else if let Err(err) = enc_writer.write_all(chunk) {
            return RpcOutcome::expected_error(&format!("{err}"));
        }

        if flush_shift_mid && idx == mid {
            if let Err(err) = enc_writer.flush_shift_state() {
                return RpcOutcome::expected_error(&format!("{err}"));
            }
        }
    }

    match enc_writer.finish() {
        Ok(out) => RpcOutcome::ok_with(|w| w.write_bytes(&out)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_writer_partial_and_flush(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match case_id {
        0 => {
            // 1 バイトずつしか書けない下位ライター + flush() がシフト状態を閉じないことの確認
            let mut w = EncodingWriter::new(OneByteLimitWriter::new(), Encoding::Iso2022Jp);
            let enc_ok = w.encoding() == Encoding::Iso2022Jp;
            if let Err(e) = w.write_str("あい") {
                return RpcOutcome::expected_error(&format!("{e}"));
            }
            if let Err(e) = w.flush() {
                return RpcOutcome::expected_error(&format!("{e}"));
            }
            if let Err(e) = w.write_str("う") {
                return RpcOutcome::expected_error(&format!("{e}"));
            }
            let out = match w.finish() {
                Ok(inner) => inner.buf,
                Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
            };
            RpcOutcome::ok_with(|pw| {
                pw.write_bool(enc_ok);
                pw.write_bytes(&out);
            })
        }
        1 => {
            // 空の Utf8Bom で finish() した際に BOM が出力されること
            let w = EncodingWriter::new(Vec::new(), Encoding::Utf8Bom);
            match w.finish() {
                Ok(out) => RpcOutcome::ok_with(|pw| pw.write_bytes(&out)),
                Err(e) => RpcOutcome::expected_error(&format!("{e}")),
            }
        }
        2 => {
            // 未完結 UTF-8 断片を残したまま write_str() すると InvalidUtf8 になること
            let mut w = EncodingWriter::new(Vec::new(), Encoding::Utf8);
            let _ = w.write(&[0xE3, 0x81]);
            let err_kind = match w.write_str("A") {
                Ok(()) => 0u8,
                Err(e) if e.kind() == IoErrorKind::InvalidUtf8 => 1u8,
                Err(_) => 2u8,
            };
            RpcOutcome::ok_with(|pw| pw.write_u8(err_kind))
        }
        3 => {
            // 未完結 UTF-8 断片を残したまま new_lossy + finish() すると U+FFFD になること
            let mut w = EncodingWriter::new_lossy(Vec::new(), Encoding::Utf8);
            if let Err(e) = w.write(&[b'A', 0xE3, 0x81]) {
                return RpcOutcome::expected_error(&format!("{e}"));
            }
            match w.finish() {
                Ok(out) => RpcOutcome::ok_with(|pw| pw.write_bytes(&out)),
                Err(e) => RpcOutcome::expected_error(&format!("{e}")),
            }
        }
        4 => {
            // Cp930 で 1 バイトずつ UTF-8 分割書込 + flush_shift_state による SI リセット
            let mut w = EncodingWriter::new(OneByteLimitWriter::new(), Encoding::Cp930);
            let src = "漢字".as_bytes();
            for chunk in src.chunks(1) {
                if let Err(e) = w.write_all(chunk) {
                    return RpcOutcome::expected_error(&format!("{e}"));
                }
            }
            if let Err(e) = w.flush_shift_state() {
                return RpcOutcome::expected_error(&format!("{e}"));
            }
            if let Err(e) = w.write_str("12") {
                return RpcOutcome::expected_error(&format!("{e}"));
            }
            match w.finish() {
                Ok(inner) => RpcOutcome::ok_with(|pw| pw.write_bytes(&inner.buf)),
                Err(e) => RpcOutcome::expected_error(&format!("{e}")),
            }
        }
        _ => RpcOutcome::fatal("未知の PartialAndFlushBehavior case_id です"),
    }
}
