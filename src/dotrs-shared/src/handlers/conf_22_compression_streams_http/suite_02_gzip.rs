use alloc::format;
use alloc::vec::Vec;
use dotrs::System::IO::Compression::{
    CompressionMode, GZipDecoder, GZipHeader, GZipStream, gzip_compress, gzip_decompress,
};
use dotrs::System::IO::{Cursor, Write};
use dotrs::System::UtcDateTime;

use crate::handlers::conf_22_compression_streams_http::common::{
    compression_err_outcome, decode_level_tag, read_all_chunked,
};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 02 (GZip): RFC 1952 単一・連結マルチメンバー・ヘッダ全フラグ検証ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Compression.GZip.Compress", handle_gzip_compress);
    reg.register("Compression.GZip.Decompress", handle_gzip_decompress);
    reg.register(
        "Compression.GZip.CompressWithHeader",
        handle_gzip_compress_with_header,
    );
    reg.register("Compression.GZip.InspectHeader", handle_gzip_inspect_header);
}

fn handle_gzip_compress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let level_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let members = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let level = match decode_level_tag(level_tag) {
        Ok(l) => l,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let mut out = Vec::new();
    for member in &members {
        match gzip_compress(member, level) {
            Ok(compressed) => out.extend_from_slice(&compressed),
            Err(e) => return compression_err_outcome(&e),
        }
    }
    RpcOutcome::ok_with(|w| w.write_bytes(&out))
}

fn handle_gzip_decompress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let read_chunk_size = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let compressed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if read_chunk_size == 0 {
        return match gzip_decompress(compressed) {
            Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
            Err(e) => compression_err_outcome(&e),
        };
    }

    let cursor = Cursor::new(compressed.to_vec());
    let mut stream = GZipStream::new(cursor, CompressionMode::Decompress);
    match read_all_chunked(&mut stream, read_chunk_size) {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind())),
    }
}

fn handle_gzip_compress_with_header(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let level_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let file_name = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let comment = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let extra = match reader.read_option(|r| r.read_bytes().map(|s| s.to_vec())) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mtime_secs = match reader.read_option(|r| r.read_i64()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let has_fhcrc = match reader.read_bool() {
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

    let level = match decode_level_tag(level_tag) {
        Ok(l) => l,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let mut header = GZipHeader::new()
        .with_modified_time(mtime_secs.map(UtcDateTime::from_unix_secs))
        .with_header_crc(has_fhcrc);
    if let Some(name) = file_name {
        header = header.with_file_name(name);
    }
    if let Some(c) = comment {
        header = header.with_comment(c);
    }
    if let Some(ex) = extra {
        header = header.with_extra(ex);
    }

    let mut stream = GZipStream::with_header(Vec::new(), level, header);
    if let Err(e) = stream.write_all(raw) {
        return RpcOutcome::expected_error(&format!("GZipStream write 失敗: {e}"));
    }
    match stream.finish() {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => compression_err_outcome(&e),
    }
}

fn handle_gzip_inspect_header(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let compressed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut decoder = GZipDecoder::new();
    let mut output = Vec::new();
    let mut pos = 0usize;
    while pos < compressed.len() {
        let Some(slice) = compressed.get(pos..) else {
            break;
        };
        let (consumed, _) = match decoder.decode_step(slice, &mut output, true) {
            Ok(pair) => pair,
            Err(e) => return compression_err_outcome(&e),
        };
        if consumed == 0 {
            break;
        }
        pos = pos.saturating_add(consumed);
    }
    let _ = match decoder.decode_step(&[], &mut output, true) {
        Ok(pair) => pair,
        Err(e) => return compression_err_outcome(&e),
    };

    let member_count = u32::try_from(decoder.member_count()).unwrap_or(u32::MAX);
    let hdr = decoder.header();

    RpcOutcome::ok_with(|w| {
        w.write_u32(member_count);
        w.write_option(hdr.and_then(|h| h.file_name.as_ref()), |ww, s| {
            ww.write_str(s)
        });
        w.write_option(hdr.and_then(|h| h.comment.as_ref()), |ww, s| {
            ww.write_str(s)
        });
        w.write_option(hdr.and_then(|h| h.extra.as_ref()), |ww, b| {
            ww.write_bytes(b)
        });
        let mtime = hdr.and_then(|h| h.modified_time).map(|dt| dt.unix_secs());
        w.write_option(mtime.as_ref(), |ww, s| ww.write_i64(*s));
        w.write_bool(hdr.is_some_and(|h| h.has_header_crc));
        w.write_bytes(&output);
    })
}
