use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::{BufWriter, Cursor, IoError, IoErrorKind, IoResult, Read, Write};
use dotrs::System::Text::Csv::{
    CsvError, CsvErrorKind, CsvOptions, CsvReader, CsvRecord, CsvWriter,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Text.Csv.CsvReader.Parse", handle_csv_reader_parse);
    reg.register(
        "System.Text.Csv.CsvReader.RecordOps",
        handle_csv_reader_record_ops,
    );
    reg.register("System.Text.Csv.CsvWriter.Write", handle_csv_writer_write);
    reg.register(
        "System.Text.Csv.CsvWriter.RoundTrip",
        handle_csv_writer_round_trip,
    );
    reg.register("System.Text.Csv.CsvError.Inspect", handle_csv_error_inspect);
}

struct ChunkedSliceReader<'a> {
    data: &'a [u8],
    pos: usize,
    max_chunk: usize,
}

impl<'a> ChunkedSliceReader<'a> {
    const fn new(data: &'a [u8], max_chunk: usize) -> Self {
        Self {
            data,
            pos: 0,
            max_chunk,
        }
    }
}

impl Read for ChunkedSliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() || self.pos >= self.data.len() {
            return Ok(0);
        }
        let rem = self.data.len().saturating_sub(self.pos);
        let chunk_cap = if self.max_chunk == 0 {
            1
        } else {
            self.max_chunk
        };
        let n = rem.min(buf.len()).min(chunk_cap);
        let end = self.pos.saturating_add(n);
        let Some(src) = self.data.get(self.pos..end) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "チャンク読み取り範囲が不正です",
            ));
        };
        let Some(dst) = buf.get_mut(..n) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "チャンク書き込み先バッファ範囲が不正です",
            ));
        };
        dst.copy_from_slice(src);
        self.pos = end;
        Ok(n)
    }
}

struct OverflowReadStub;

impl Read for OverflowReadStub {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        Ok(buf.len().saturating_add(1))
    }
}

struct LimitedWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl LimitedWriter {
    const fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }
}

impl Write for LimitedWriter {
    fn write(&mut self, data: &[u8]) -> IoResult<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(IoError::new(
                IoErrorKind::WriteZero,
                "書き込み上限を超過しました",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

fn format_csv_error(err: &CsvError) -> String {
    let kind_str = match err.kind() {
        CsvErrorKind::UnexpectedEofInQuote => String::from("UnexpectedEofInQuote"),
        CsvErrorKind::InvalidQuote => String::from("InvalidQuote"),
        CsvErrorKind::ColumnCountMismatch { expected, actual } => {
            format!("ColumnCountMismatch({expected},{actual})")
        }
        CsvErrorKind::InvalidUtf8 => String::from("InvalidUtf8"),
        CsvErrorKind::Io(io_err) => format!("Io({:?})", io_err.kind()),
    };
    format!("{kind_str}|rec={}|line={}", err.record_number(), err.line())
}

fn run_csv_reader<R: Read>(mut reader: CsvReader<R>, read_headers_first: bool) -> RpcOutcome {
    let hdr_opt: Option<Vec<String>> = if read_headers_first {
        let first_hdr = match reader.headers() {
            Ok(h) => h.map(|r| r.as_slice().to_vec()),
            Err(e) => return RpcOutcome::expected_error(&format_csv_error(&e)),
        };
        let second_hdr = match reader.headers() {
            Ok(h) => h.map(|r| r.as_slice().to_vec()),
            Err(e) => return RpcOutcome::expected_error(&format_csv_error(&e)),
        };
        if first_hdr != second_hdr {
            return RpcOutcome::fatal("CsvReader::headers の再呼び出し結果が一致しません");
        }
        first_hdr
    } else {
        None
    };

    let rows = match reader.read_all() {
        Ok(r) => r,
        Err(e) => return RpcOutcome::expected_error(&format_csv_error(&e)),
    };

    RpcOutcome::ok_with(|w| {
        w.write_option(hdr_opt.as_ref(), |pw, hdr| pw.write_string_array(hdr));
        w.write_array(&rows, |pw, rec| pw.write_string_array(rec.as_slice()));
    })
}

fn handle_csv_reader_parse(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let delimiter = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_headers = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let trim_whitespace = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let flexible_column_count = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let reader_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let read_headers_first = match reader.read_bool() {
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

    let opts = CsvOptions::new()
        .with_delimiter(delimiter)
        .with_has_headers(has_headers)
        .with_trim_whitespace(trim_whitespace)
        .with_flexible_column_count(flexible_column_count);

    let is_default_opts =
        delimiter == b',' && has_headers && !trim_whitespace && !flexible_column_count;

    match reader_mode {
        0 => {
            let csv_reader = if is_default_opts {
                CsvReader::new(Cursor::new(input))
            } else {
                CsvReader::with_options(Cursor::new(input), opts)
            };
            run_csv_reader(csv_reader, read_headers_first)
        }
        1 => {
            let csv_reader = CsvReader::with_options(ChunkedSliceReader::new(input, 1), opts);
            run_csv_reader(csv_reader, read_headers_first)
        }
        2 => {
            let csv_reader = CsvReader::with_options(ChunkedSliceReader::new(input, 3), opts);
            run_csv_reader(csv_reader, read_headers_first)
        }
        3 => {
            let Ok(text) = core::str::from_utf8(input) else {
                return RpcOutcome::fatal(
                    "reader_mode=3 (from_str_slice) には有効な UTF-8 が必要です",
                );
            };
            let csv_reader = CsvReader::from_str_slice(text, opts);
            run_csv_reader(csv_reader, read_headers_first)
        }
        4 => {
            let csv_reader = CsvReader::with_options(OverflowReadStub, opts);
            run_csv_reader(csv_reader, read_headers_first)
        }
        _ => RpcOutcome::fatal(&format!("未知の reader_mode です: {reader_mode}")),
    }
}

fn handle_csv_reader_record_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut csv_reader = CsvReader::from_str_slice(input, CsvOptions::new());
    let hdr = match csv_reader.headers() {
        Ok(Some(h)) => h.clone(),
        Ok(None) => return RpcOutcome::expected_error("ヘッダが存在しません"),
        Err(e) => return RpcOutcome::expected_error(&format_csv_error(&e)),
    };

    let mut rec = CsvRecord::new();
    let initial_empty = rec.is_empty() && rec.len() == 0;

    let mut row_summaries: Vec<(u32, bool, String, String, bool, bool)> = Vec::new();
    loop {
        match csv_reader.read_record_into(&mut rec) {
            Ok(true) => {
                let len = u32::try_from(rec.len()).unwrap_or(u32::MAX);
                let is_empty = rec.is_empty();
                let first_ok = rec.get(0).unwrap_or("").to_string();
                let by_hdr_name = rec.get_by_header(&hdr, "name").unwrap_or("").to_string();
                let oob_none = rec.get(999).is_none();
                let try_get_oob_not_found = matches!(
                    rec.try_get(999),
                    Err(ref io_e) if io_e.kind() == IoErrorKind::NotFound
                );
                let try_get_0_ok = rec.try_get(0).ok() == rec.get(0);
                let missing_hdr_none = rec.get_by_header(&hdr, "not_exists").is_none();
                let iter_vec: Vec<String> = rec.iter().cloned().collect();
                let ref_into_vec: Vec<String> = (&rec).into_iter().cloned().collect();
                let owned_vec = rec.clone().into_vec();
                let slice_match = iter_vec.as_slice() == rec.as_slice()
                    && ref_into_vec.as_slice() == rec.as_slice()
                    && owned_vec.as_slice() == rec.as_slice();

                let flags_ok =
                    oob_none && try_get_oob_not_found && try_get_0_ok && missing_hdr_none;
                row_summaries.push((len, is_empty, first_ok, by_hdr_name, flags_ok, slice_match));
            }
            Ok(false) => break,
            Err(e) => return RpcOutcome::expected_error(&format_csv_error(&e)),
        }
    }

    rec.clear();
    let cleared_empty = rec.is_empty() && rec.len() == 0;

    let mut cursor_reader = CsvReader::new(Cursor::new(input.as_bytes()));
    if let Err(e) = cursor_reader.read_all() {
        return RpcOutcome::expected_error(&format_csv_error(&e));
    }
    let cursor = cursor_reader.into_inner();
    let cursor_pos = cursor.position();

    RpcOutcome::ok_with(|w| {
        w.write_bool(initial_empty);
        w.write_bool(cleared_empty);
        w.write_u64(cursor_pos);
        w.write_string_array(hdr.as_slice());
        w.write_array(&row_summaries, |pw, item| {
            pw.write_u32(item.0);
            pw.write_bool(item.1);
            pw.write_str(&item.2);
            pw.write_str(&item.3);
            pw.write_bool(item.4);
            pw.write_bool(item.5);
        });
    })
}

fn handle_csv_writer_write(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let delimiter = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let write_crlf = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let write_utf8_bom = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_write_to_string = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_buf_writer = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let fail_after_bytes = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let headers = match reader.read_option(|r| r.read_string_array()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let rows = match reader.read_array(|r| r.read_string_array()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let opts = CsvOptions::new()
        .with_delimiter(delimiter)
        .with_write_crlf(write_crlf)
        .with_write_utf8_bom(write_utf8_bom);

    if use_write_to_string {
        let hdr_refs: Option<Vec<&str>> = headers
            .as_ref()
            .map(|h| h.iter().map(String::as_str).collect());
        let row_vec_refs: Vec<Vec<&str>> = rows
            .iter()
            .map(|r| r.iter().map(String::as_str).collect())
            .collect();
        let row_slice_refs: Vec<&[&str]> = row_vec_refs.iter().map(Vec::as_slice).collect();
        return match CsvWriter::write_to_string(opts, hdr_refs.as_deref(), &row_slice_refs) {
            Ok(s) => RpcOutcome::ok_with(|w| w.write_bytes(s.as_bytes())),
            Err(e) => RpcOutcome::expected_error(&format_csv_error(&e)),
        };
    }

    if fail_after_bytes != u32::MAX {
        let mut writer =
            CsvWriter::with_options(LimitedWriter::new(fail_after_bytes as usize), opts);
        if let Some(ref hdr) = headers
            && let Err(e) = writer.write_record(hdr)
        {
            return RpcOutcome::expected_error(&format_csv_error(&e));
        }
        for row in &rows {
            if let Err(e) = writer.write_record(row) {
                return RpcOutcome::expected_error(&format_csv_error(&e));
            }
        }
        if let Err(e) = writer.flush() {
            return RpcOutcome::expected_error(&format_csv_error(&e));
        }
        let lw = writer.into_inner();
        return RpcOutcome::ok_with(|w| w.write_bytes(&lw.buf));
    }

    if use_buf_writer {
        let mut writer = CsvWriter::with_options(BufWriter::new(Vec::new()), opts);
        if let Some(ref hdr) = headers
            && let Err(e) = writer.write_record(hdr)
        {
            return RpcOutcome::expected_error(&format_csv_error(&e));
        }
        for row in &rows {
            if let Err(e) = writer.write_record(row) {
                return RpcOutcome::expected_error(&format_csv_error(&e));
            }
        }
        if let Err(e) = writer.flush() {
            return RpcOutcome::expected_error(&format_csv_error(&e));
        }
        let buf_writer = writer.into_inner();
        return match buf_writer.into_inner() {
            Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
            Err(e) => RpcOutcome::expected_error(&format_csv_error(&CsvError::from(e))),
        };
    }

    let is_default = delimiter == b',' && write_crlf && !write_utf8_bom;
    let mut writer = if is_default {
        CsvWriter::new(Vec::new())
    } else {
        CsvWriter::with_options(Vec::new(), opts)
    };
    if let Some(ref hdr) = headers
        && let Err(e) = writer.write_record(hdr)
    {
        return RpcOutcome::expected_error(&format_csv_error(&e));
    }
    for row in &rows {
        if let Err(e) = writer.write_record(row) {
            return RpcOutcome::expected_error(&format_csv_error(&e));
        }
    }
    if let Err(e) = writer.flush() {
        return RpcOutcome::expected_error(&format_csv_error(&e));
    }
    let out = writer.into_inner();
    RpcOutcome::ok_with(|w| w.write_bytes(&out))
}

fn handle_csv_writer_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let delimiter = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_headers = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let write_crlf = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let write_utf8_bom = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let headers = match reader.read_option(|r| r.read_string_array()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let rows = match reader.read_array(|r| r.read_string_array()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let opts = CsvOptions::new()
        .with_delimiter(delimiter)
        .with_has_headers(has_headers)
        .with_write_crlf(write_crlf)
        .with_write_utf8_bom(write_utf8_bom)
        .with_flexible_column_count(true);

    let mut writer = CsvWriter::with_options(Vec::new(), opts);
    if let Some(ref hdr) = headers
        && let Err(e) = writer.write_record(hdr)
    {
        return RpcOutcome::expected_error(&format_csv_error(&e));
    }
    for row in &rows {
        if let Err(e) = writer.write_record(row) {
            return RpcOutcome::expected_error(&format_csv_error(&e));
        }
    }
    if let Err(e) = writer.flush() {
        return RpcOutcome::expected_error(&format_csv_error(&e));
    }
    let bytes = writer.into_inner();

    let mut csv_reader = CsvReader::with_options(bytes.as_slice(), opts);
    let parsed_hdr = match csv_reader.headers() {
        Ok(h) => h.map(|r| r.as_slice().to_vec()),
        Err(e) => return RpcOutcome::expected_error(&format_csv_error(&e)),
    };
    let parsed_rows = match csv_reader.read_all() {
        Ok(r) => r,
        Err(e) => return RpcOutcome::expected_error(&format_csv_error(&e)),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&bytes);
        w.write_option(parsed_hdr.as_ref(), |pw, h| pw.write_string_array(h));
        w.write_array(&parsed_rows, |pw, rec| {
            pw.write_string_array(rec.as_slice())
        });
    })
}

fn handle_csv_error_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const SAMPLE_ERR: CsvError = CsvError::new(
        CsvErrorKind::ColumnCountMismatch {
            expected: 3,
            actual: 2,
        },
        4,
        5,
    );
    let sample_kind_ok = matches!(
        SAMPLE_ERR.kind(),
        CsvErrorKind::ColumnCountMismatch {
            expected: 3,
            actual: 2
        }
    );
    let sample_rec = u32::try_from(SAMPLE_ERR.record_number()).unwrap_or(u32::MAX);
    let sample_line = u32::try_from(SAMPLE_ERR.line()).unwrap_or(u32::MAX);
    let sample_display = format!("{SAMPLE_ERR}");

    let io_csv: CsvError = IoError::new(IoErrorKind::UnexpectedEof, "eof").into();
    let io_kind_ok = matches!(
        io_csv.kind(),
        CsvErrorKind::Io(ie) if ie.kind() == IoErrorKind::UnexpectedEof
    );
    let io_rec = u32::try_from(io_csv.record_number()).unwrap_or(u32::MAX);
    let io_line = u32::try_from(io_csv.line()).unwrap_or(u32::MAX);

    let def_opts = CsvOptions::default();
    let new_opts = CsvOptions::new();
    let tsv_opts = CsvOptions::tsv();
    let opts_ok = def_opts.delimiter == b','
        && new_opts.delimiter == b','
        && new_opts.has_headers
        && !new_opts.trim_whitespace
        && !new_opts.flexible_column_count
        && new_opts.write_crlf
        && !new_opts.write_utf8_bom
        && tsv_opts.delimiter == b'\t'
        && tsv_opts.has_headers
        && tsv_opts.write_crlf;

    let def_rec = CsvRecord::default();
    let rec_ok = def_rec.is_empty() && def_rec.len() == 0;

    RpcOutcome::ok_with(|w| {
        w.write_bool(sample_kind_ok);
        w.write_u32(sample_rec);
        w.write_u32(sample_line);
        w.write_str(&sample_display);
        w.write_bool(io_kind_ok);
        w.write_u32(io_rec);
        w.write_u32(io_line);
        w.write_bool(opts_ok);
        w.write_bool(rec_ok);
    })
}
