use alloc::format;
use alloc::vec::Vec;
use dotrs::System::IO::Compression::{
    CompressionLevel, CompressionMode, ZstandardStream, ZstdDecoder, ZstdDecoderOptions,
    ZstdDictionary, ZstdEncoderOptions, zstd_compress_with_dict, zstd_decompress,
    zstd_decompress_with_dict,
};
use dotrs::System::IO::{Cursor, Write};

use crate::handlers::conf_22_compression_streams_http::common::{
    compression_err_outcome, read_all_chunked,
};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 03 (Zstandard): RFC 8878 デコーダ・Lv 1〜22 全 8 戦略・FastCover 辞書ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Compression.Zstd.Compress", handle_zstd_compress);
    reg.register("Compression.Zstd.Decompress", handle_zstd_decompress);
    reg.register(
        "Compression.Zstd.CompressWithSkippable",
        handle_zstd_compress_with_skippable,
    );
    reg.register(
        "Compression.Zstd.TrainAndCompressWithDict",
        handle_train_and_compress,
    );
    reg.register("Compression.Zstd.TrainDictOnly", handle_train_dict_only);
    reg.register(
        "Compression.Zstd.CompressWithDict",
        handle_compress_with_dict,
    );
    reg.register(
        "Compression.Zstd.DecompressWithDict",
        handle_decompress_with_dict,
    );
    reg.register(
        "Compression.Zstd.DecompressWithWindowLimit",
        handle_decompress_with_window_limit,
    );
}

fn handle_zstd_compress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let quality = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let append_checksum = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let frames = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut out = Vec::new();
    for frame_data in &frames {
        let options = ZstdEncoderOptions::new()
            .with_level(CompressionLevel::Level(quality))
            .with_checksum(append_checksum)
            .with_pledged_size(Some(frame_data.len() as u64));
        let mut stream = ZstandardStream::with_encoder_options(Vec::new(), options);
        if let Err(e) = stream.write_all(frame_data) {
            return RpcOutcome::expected_error(&format!("ZstandardStream write 失敗: {e}"));
        }
        match stream.finish() {
            Ok(compressed) => out.extend_from_slice(&compressed),
            Err(e) => return compression_err_outcome(&e),
        }
    }

    RpcOutcome::ok_with(|w| w.write_bytes(&out))
}

fn handle_zstd_compress_with_skippable(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let quality = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let part1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let skip_payload = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let part2 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut out = Vec::new();
    let opts1 = ZstdEncoderOptions::new()
        .with_level(CompressionLevel::Level(quality))
        .with_checksum(true);
    let mut s1 = ZstandardStream::with_encoder_options(Vec::new(), opts1);
    if let Err(e) = s1.write_all(part1) {
        return RpcOutcome::expected_error(&format!("ZstandardStream write(1) 失敗: {e}"));
    }
    match s1.finish() {
        Ok(b) => out.extend_from_slice(&b),
        Err(e) => return compression_err_outcome(&e),
    }

    let skip_magic = 0x184D_2A55u32;
    out.extend_from_slice(&skip_magic.to_le_bytes());
    let skip_len = u32::try_from(skip_payload.len()).unwrap_or(0);
    out.extend_from_slice(&skip_len.to_le_bytes());
    out.extend_from_slice(skip_payload);

    let opts2 = ZstdEncoderOptions::new()
        .with_level(CompressionLevel::Level(quality))
        .with_checksum(true);
    let mut s2 = ZstandardStream::with_encoder_options(Vec::new(), opts2);
    if let Err(e) = s2.write_all(part2) {
        return RpcOutcome::expected_error(&format!("ZstandardStream write(2) 失敗: {e}"));
    }
    match s2.finish() {
        Ok(b) => out.extend_from_slice(&b),
        Err(e) => return compression_err_outcome(&e),
    }

    RpcOutcome::ok_with(|w| w.write_bytes(&out))
}

fn handle_zstd_decompress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
        return match zstd_decompress(compressed) {
            Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
            Err(e) => compression_err_outcome(&e),
        };
    }

    let cursor = Cursor::new(compressed.to_vec());
    let mut stream = ZstandardStream::new(cursor, CompressionMode::Decompress);
    match read_all_chunked(&mut stream, read_chunk_size) {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind())),
    }
}

fn handle_train_and_compress(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let max_dict_size = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let quality = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let samples = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let target = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sample_refs: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
    let dict = match ZstdDictionary::train(&sample_refs, max_dict_size) {
        Ok(d) => d,
        Err(e) => return compression_err_outcome(&e),
    };
    let dict_bytes = match dict.to_bytes() {
        Ok(b) => b,
        Err(e) => return compression_err_outcome(&e),
    };
    let compressed = match zstd_compress_with_dict(target, CompressionLevel::Level(quality), &dict)
    {
        Ok(c) => c,
        Err(e) => return compression_err_outcome(&e),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&dict_bytes);
        w.write_bool(false);
        w.write_bytes(&compressed);
    })
}

fn handle_train_dict_only(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let max_dict_size = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let samples = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sample_refs: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
    let dict = match ZstdDictionary::train(&sample_refs, max_dict_size) {
        Ok(d) => d,
        Err(e) => return compression_err_outcome(&e),
    };
    let dict_bytes = match dict.to_bytes() {
        Ok(b) => b,
        Err(e) => return compression_err_outcome(&e),
    };
    RpcOutcome::ok_with(|w| w.write_bytes(&dict_bytes))
}

fn handle_compress_with_dict(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let dict_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_raw_dict = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let quality = match reader.read_i32() {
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

    let dict = if is_raw_dict {
        match ZstdDictionary::from_raw(dict_bytes, 0) {
            Ok(d) => d,
            Err(e) => return compression_err_outcome(&e),
        }
    } else {
        match ZstdDictionary::parse(dict_bytes) {
            Ok(d) => d,
            Err(e) => return compression_err_outcome(&e),
        }
    };

    let compressed = match zstd_compress_with_dict(raw, CompressionLevel::Level(quality), &dict) {
        Ok(c) => c,
        Err(e) => return compression_err_outcome(&e),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bytes(dict_bytes);
        w.write_bool(is_raw_dict);
        w.write_bytes(&compressed);
    })
}

fn handle_decompress_with_dict(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let dict_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_raw_dict = match reader.read_bool() {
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

    let dict = if is_raw_dict {
        match ZstdDictionary::from_raw(dict_bytes, 0) {
            Ok(d) => d,
            Err(e) => return compression_err_outcome(&e),
        }
    } else {
        match ZstdDictionary::parse(dict_bytes) {
            Ok(d) => d,
            Err(e) => return compression_err_outcome(&e),
        }
    };

    match zstd_decompress_with_dict(compressed, &dict) {
        Ok(decoded) => RpcOutcome::ok_with(|w| w.write_bytes(&decoded)),
        Err(e) => compression_err_outcome(&e),
    }
}

fn handle_decompress_with_window_limit(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let max_window_bytes = match reader.read_u64() {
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

    let limit = usize::try_from(max_window_bytes).unwrap_or(usize::MAX);
    let options = ZstdDecoderOptions::new().with_max_window_size(limit);
    let mut decoder = ZstdDecoder::with_options(options);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < compressed.len() {
        let Some(slice) = compressed.get(pos..) else {
            break;
        };
        let (consumed, _) = match decoder.decode_step(slice, &mut out, true) {
            Ok(pair) => pair,
            Err(e) => return compression_err_outcome(&e),
        };
        if consumed == 0 {
            break;
        }
        pos = pos.saturating_add(consumed);
    }
    match decoder.decode_step(&[], &mut out, true) {
        Ok(_) => RpcOutcome::ok_with(|w| w.write_bytes(&out)),
        Err(e) => compression_err_outcome(&e),
    }
}
