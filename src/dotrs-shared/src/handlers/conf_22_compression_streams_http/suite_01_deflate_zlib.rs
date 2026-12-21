use alloc::format;
use alloc::vec::Vec;
use dotrs::System::IO::Compression::{
    Adler32, CompressionLevel, CompressionMode, DeflateEncoder, DeflateStream, FlushMode,
    ZLibEncoder, ZLibStream, deflate_compress, deflate_decompress, zlib_compress, zlib_decompress,
};
use dotrs::System::IO::{Cursor, Write};

use crate::handlers::conf_22_compression_streams_http::common::{
    compression_err_outcome, decode_level_tag, read_all_chunked,
};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 01 (Deflate & ZLib): RFC 1951 / RFC 1950 圧縮・解凍ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Compression.Deflate.Compress", handle_deflate_compress);
    reg.register("Compression.Deflate.Decompress", handle_deflate_decompress);
    reg.register("Compression.ZLib.Compress", handle_zlib_compress);
    reg.register("Compression.ZLib.Decompress", handle_zlib_decompress);
    reg.register("Compression.Deflate.Adler32", handle_adler32);
}

fn handle_deflate_compress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let level_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let sync_chunk_size = match reader.read_u32() {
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

    let res = if sync_chunk_size > 0 {
        compress_deflate_sync_flush(raw, level, sync_chunk_size as usize)
    } else if matches!(level, CompressionLevel::Level(_)) {
        let mut stream = DeflateStream::with_level(Vec::new(), level);
        if let Err(e) = stream.write_all(raw) {
            return RpcOutcome::expected_error(&format!("DeflateStream write 失敗: {e}"));
        }
        stream.finish()
    } else {
        deflate_compress(raw, level)
    };

    match res {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => compression_err_outcome(&e),
    }
}

fn compress_deflate_sync_flush(
    raw: &[u8],
    level: CompressionLevel,
    chunk_size: usize,
) -> dotrs::System::IO::Compression::CompressionResult<Vec<u8>> {
    let mut enc = DeflateEncoder::new(level);
    let mut out = Vec::new();
    let step = chunk_size.max(1);
    let mut offset = 0usize;
    while offset < raw.len() {
        let end = offset.saturating_add(step).min(raw.len());
        let Some(slice) = raw.get(offset..end) else {
            break;
        };
        let (_, _) = enc.encode_step(slice, &mut out, FlushMode::Sync)?;
        offset = end;
    }
    let (_, _) = enc.encode_step(&[], &mut out, FlushMode::Finish)?;
    Ok(out)
}

fn handle_deflate_decompress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
        return match deflate_decompress(compressed) {
            Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
            Err(e) => compression_err_outcome(&e),
        };
    }

    let cursor = Cursor::new(compressed.to_vec());
    let mut stream = DeflateStream::new(cursor, CompressionMode::Decompress);
    match read_all_chunked(&mut stream, read_chunk_size) {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind())),
    }
}

fn handle_zlib_compress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let level_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let sync_chunk_size = match reader.read_u32() {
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

    let res = if sync_chunk_size > 0 {
        compress_zlib_sync_flush(raw, level, sync_chunk_size as usize)
    } else if matches!(level, CompressionLevel::Level(_)) {
        let mut stream = ZLibStream::with_level(Vec::new(), level);
        if let Err(e) = stream.write_all(raw) {
            return RpcOutcome::expected_error(&format!("ZLibStream write 失敗: {e}"));
        }
        stream.finish()
    } else {
        zlib_compress(raw, level)
    };

    match res {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => compression_err_outcome(&e),
    }
}

fn compress_zlib_sync_flush(
    raw: &[u8],
    level: CompressionLevel,
    chunk_size: usize,
) -> dotrs::System::IO::Compression::CompressionResult<Vec<u8>> {
    let mut enc = ZLibEncoder::new(level);
    let mut out = Vec::new();
    let step = chunk_size.max(1);
    let mut offset = 0usize;
    while offset < raw.len() {
        let end = offset.saturating_add(step).min(raw.len());
        let Some(slice) = raw.get(offset..end) else {
            break;
        };
        let (_, _) = enc.encode_step(slice, &mut out, FlushMode::Sync)?;
        offset = end;
    }
    let (_, _) = enc.encode_step(&[], &mut out, FlushMode::Finish)?;
    Ok(out)
}

fn handle_zlib_decompress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
        return match zlib_decompress(compressed) {
            Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
            Err(e) => compression_err_outcome(&e),
        };
    }

    let cursor = Cursor::new(compressed.to_vec());
    let mut stream = ZLibStream::new(cursor, CompressionMode::Decompress);
    match read_all_chunked(&mut stream, read_chunk_size) {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind())),
    }
}

fn handle_adler32(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_u32() {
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

    let mut hasher = if initial == 1 {
        Adler32::new()
    } else {
        Adler32::with_initial(initial)
    };
    let mut joined = Vec::new();
    for chunk in &chunks {
        hasher.update(chunk);
        joined.extend_from_slice(chunk);
    }
    let current = hasher.current_hash_u32();
    let finalized = hasher.finalize();

    let mut reset_hasher = Adler32::new();
    reset_hasher.update(b"discarded");
    reset_hasher.reset();
    reset_hasher.update(&joined);
    let after_reset = reset_hasher.finalize();
    let oneshot = Adler32::hash_to_u32(&joined);

    RpcOutcome::ok_with(|w| {
        w.write_u32(current);
        w.write_u32(finalized);
        w.write_u32(after_reset);
        w.write_u32(oneshot);
    })
}
