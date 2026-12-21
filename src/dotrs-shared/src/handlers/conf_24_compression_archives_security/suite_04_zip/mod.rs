mod ext;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::Compression::{
    CompressionLevel, ZipArchive, ZipArchiveMode, ZipCompressionMethod, ZipEntryOptions, ZipFile,
    ZipOpenOptions, ZipTextEncoding,
};
use dotrs::System::IO::Hashing::Crc32;
use dotrs::System::IO::{Cursor, Read, Write};
use dotrs::System::Text::Encoding;
use dotrs::System::UtcDateTime;

use crate::handlers::conf_22_compression_streams_http::common::{
    collect_dir_files_sorted, compression_err_outcome, decode_level_tag, mix_fnv1a_64,
    populate_dir_files, with_temp_dir,
};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 04 (Zip): ZIP / ZIP64 / 文字コード / NFD / セキュリティハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Compression.Zip.Create", handle_zip_create);
    reg.register("Compression.Zip.Update", handle_zip_update);
    reg.register("Compression.Zip.Inspect", handle_zip_inspect);
    reg.register(
        "Compression.Zip.VerifyLegacyDual",
        handle_verify_legacy_dual,
    );
    reg.register(
        "Compression.Zip.DirectoryRoundTrip",
        handle_directory_round_trip,
    );
    reg.register(
        "Compression.Zip.Method93RoundTrip",
        handle_method93_round_trip,
    );
    ext::register(reg);
}

fn handle_zip_create(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text_enc_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let _archive_comment = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let entry_count = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mut specs: Vec<(String, Vec<u8>, u8, u8, Option<i64>, String)> =
        Vec::with_capacity(entry_count.min(4096));
    for _ in 0..entry_count {
        let name = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let data = match reader.read_bytes() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let method = match reader.read_u8() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let level_tag = match reader.read_u8() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let mtime = match reader.read_option(|r| r.read_i64()) {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let comment = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        specs.push((name, data, method, level_tag, mtime, comment));
    }
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let text_encoding = match text_enc_mode {
        0 => ZipTextEncoding::ModernUtf8,
        1 => ZipTextEncoding::LegacyJapaneseDual,
        _ => return RpcOutcome::fatal("未知の text_encoding モードです"),
    };

    let open_opts = ZipOpenOptions::new().with_text_encoding(text_encoding);
    let cursor = Cursor::new(Vec::new());
    let mut archive = match ZipArchive::create_with_options(cursor, open_opts) {
        Ok(a) => a,
        Err(e) => return compression_err_outcome(&e),
    };

    for (name, data, method_tag, level_tag, mtime_secs, _comment) in specs {
        let method = match method_tag {
            0 => ZipCompressionMethod::Stored,
            8 => ZipCompressionMethod::Deflate,
            93 => ZipCompressionMethod::Zstandard,
            _ => return RpcOutcome::fatal("未知の ZIP method タグです"),
        };
        let level = match decode_level_tag(level_tag) {
            Ok(l) => l,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let opts = ZipEntryOptions::new()
            .with_method(method)
            .with_level(level)
            .with_modified_time(mtime_secs.map(UtcDateTime::from_unix_secs));
        let mut writer = match archive.create_entry(&name, opts) {
            Ok(w) => w,
            Err(e) => return compression_err_outcome(&e),
        };
        if !data.is_empty() {
            if let Err(e) = writer.write_all(&data) {
                return RpcOutcome::expected_error(&format!("ZIP エントリ書込失敗: {e}"));
            }
        }
        if let Err(e) = writer.finish() {
            return compression_err_outcome(&e);
        }
    }

    match archive.finish() {
        Ok(cur) => RpcOutcome::ok_with(|w| w.write_bytes(&cur.into_inner())),
        Err(e) => compression_err_outcome(&e),
    }
}

fn handle_zip_update(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial_zip = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let delete_names = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let add_name = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let add_data = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cursor = Cursor::new(initial_zip);
    let mut archive =
        match ZipArchive::open_mode(cursor, ZipArchiveMode::Update, ZipOpenOptions::new()) {
            Ok(a) => a,
            Err(e) => return compression_err_outcome(&e),
        };
    for del in &delete_names {
        if let Err(e) = archive.delete_entry(del) {
            return compression_err_outcome(&e);
        }
    }
    let opts = ZipEntryOptions::new()
        .with_method(ZipCompressionMethod::Deflate)
        .with_level(CompressionLevel::Optimal)
        .with_modified_time(Some(UtcDateTime::from_unix_secs(1_735_689_600)));
    let mut writer = match archive.create_entry(&add_name, opts) {
        Ok(w) => w,
        Err(e) => return compression_err_outcome(&e),
    };
    if !add_data.is_empty() {
        if let Err(e) = writer.write_all(&add_data) {
            return RpcOutcome::expected_error(&format!("ZIP 更新書込失敗: {e}"));
        }
    }
    if let Err(e) = writer.finish() {
        return compression_err_outcome(&e);
    }
    match archive.finish() {
        Ok(cur) => RpcOutcome::ok_with(|w| w.write_bytes(&cur.into_inner())),
        Err(e) => compression_err_outcome(&e),
    }
}

fn handle_zip_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let digest_mode = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let include_comment = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let include_mtime = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let zip_bytes = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cursor = Cursor::new(zip_bytes);
    let mut archive = match ZipArchive::open(cursor) {
        Ok(a) => a,
        Err(e) => return compression_err_outcome(&e),
    };

    let count = archive.entry_count();
    if digest_mode {
        let mut name_hash = 14_695_981_039_346_656_037u64;
        let mut data_hash = 14_695_981_039_346_656_037u64;
        let metas: Vec<String> = archive
            .entries()
            .iter()
            .map(|m| m.name().to_string())
            .collect();
        for (idx, name) in metas.iter().enumerate() {
            name_hash = mix_fnv1a_64(name_hash, name.as_bytes());
            let mut er = match archive.open_entry(idx) {
                Ok(r) => r,
                Err(e) => return compression_err_outcome(&e),
            };
            let mut content = Vec::new();
            if let Err(e) = er.read_to_end(&mut content) {
                return RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind()));
            }
            data_hash = mix_fnv1a_64(data_hash, &content);
        }
        return RpcOutcome::ok_with(|w| {
            w.write_u32(u32::try_from(count).unwrap_or(u32::MAX));
            w.write_u64(name_hash);
            w.write_u64(data_hash);
        });
    }

    struct Row {
        name: String,
        is_dir: bool,
        length: u64,
        crc: u32,
        mtime: Option<UtcDateTime>,
        comment: String,
        data: Vec<u8>,
    }

    let metas: Vec<(String, bool, Option<UtcDateTime>, String)> = archive
        .entries()
        .iter()
        .map(|m| {
            (
                m.name().to_string(),
                m.is_directory(),
                m.last_write_time(),
                m.comment().to_string(),
            )
        })
        .collect();

    let mut rows = Vec::with_capacity(metas.len());
    for (idx, (name, is_dir, mtime, comment)) in metas.into_iter().enumerate() {
        let mut er = match archive.open_entry(idx) {
            Ok(r) => r,
            Err(e) => return compression_err_outcome(&e),
        };
        let mut data = Vec::new();
        if let Err(e) = er.read_to_end(&mut data) {
            return RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind()));
        }
        let crc = Crc32::hash_to_u32(&data);
        rows.push(Row {
            name,
            is_dir,
            length: data.len() as u64,
            crc,
            mtime,
            comment,
            data,
        });
    }

    RpcOutcome::ok_with(|w| {
        w.write_u32(u32::try_from(rows.len()).unwrap_or(u32::MAX));
        for row in &rows {
            w.write_str(&row.name);
            w.write_bool(row.is_dir);
            w.write_u64(row.length);
            w.write_u32(row.crc);
            if include_mtime {
                let dt = row.mtime.unwrap_or(UtcDateTime::UNIX_EPOCH);
                let (y, m, d, h, min, s) = dt.to_ymd_hms();
                w.write_i32(y);
                w.write_u8(m);
                w.write_u8(d);
                w.write_u8(h);
                w.write_u8(min);
                w.write_u8(s);
            }
            if include_comment {
                w.write_str(&row.comment);
            }
            w.write_bytes(&row.data);
        }
    })
}

fn handle_verify_legacy_dual(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let zip_bytes = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let (all_bit11_off, all_x7075_valid, x7075_names, cp932_names) =
        match inspect_cd_unicode_fields(&zip_bytes) {
            Ok(v) => v,
            Err(msg) => return RpcOutcome::expected_error(&msg),
        };

    let mut archive = match ZipArchive::open(Cursor::new(zip_bytes)) {
        Ok(a) => a,
        Err(e) => return compression_err_outcome(&e),
    };
    let mut contents: Vec<Vec<u8>> = Vec::with_capacity(cp932_names.len());
    for idx in 0..cp932_names.len() {
        let mut er = match archive.open_entry(idx) {
            Ok(r) => r,
            Err(e) => return compression_err_outcome(&e),
        };
        let mut data = Vec::new();
        if let Err(e) = er.read_to_end(&mut data) {
            return RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind()));
        }
        contents.push(data);
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_bit11_off);
        w.write_bool(all_x7075_valid);
        w.write_string_array(&x7075_names);
        w.write_string_array(&cp932_names);
        w.write_bytes_array(&contents);
    })
}

fn handle_directory_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let rel_paths = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let payloads = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let include_base_dir = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let src_dir = dir.path().join("src_data");
        let zip_path = dir.path().join("archive.zip");
        let dst_dir = dir.path().join("dst_data");
        populate_dir_files(src_dir.as_path(), &rel_paths, &payloads)?;

        ZipFile::create_from_directory_with_options(
            &src_dir,
            &zip_path,
            ZipEntryOptions::new(),
            ZipTextEncoding::ModernUtf8,
            include_base_dir,
        )
        .map_err(|e| format!("{:?}: {}", e.kind(), e.message()))?;

        ZipFile::extract_to_directory(&zip_path, &dst_dir)
            .map_err(|e| format!("{:?}: {}", e.kind(), e.message()))?;

        let files = collect_dir_files_sorted(dst_dir.as_path())
            .map_err(|e| format!("展開結果収集失敗: {e}"))?;
        let out_paths: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
        let out_bytes: Vec<Vec<u8>> = files.into_iter().map(|(_, b)| b).collect();

        Ok(RpcOutcome::ok_with(|w| {
            w.write_string_array(&out_paths);
            w.write_bytes_array(&out_bytes);
        }))
    })
}

fn handle_method93_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let entry_name = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let payload = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut archive = match ZipArchive::create(Cursor::new(Vec::new())) {
        Ok(a) => a,
        Err(e) => return compression_err_outcome(&e),
    };
    let opts = ZipEntryOptions::new()
        .with_method(ZipCompressionMethod::Zstandard)
        .with_level(CompressionLevel::Level(6));
    let mut writer = match archive.create_entry(&entry_name, opts) {
        Ok(w) => w,
        Err(e) => return compression_err_outcome(&e),
    };
    if !payload.is_empty() {
        if let Err(e) = writer.write_all(&payload) {
            return RpcOutcome::expected_error(&format!("Method 93 書込失敗: {e}"));
        }
    }
    if let Err(e) = writer.finish() {
        return compression_err_outcome(&e);
    }
    let zip_bytes = match archive.finish() {
        Ok(c) => c.into_inner(),
        Err(e) => return compression_err_outcome(&e),
    };

    let mut reader_arc = match ZipArchive::open(Cursor::new(zip_bytes)) {
        Ok(a) => a,
        Err(e) => return compression_err_outcome(&e),
    };
    let Some(meta) = reader_arc.get_entry(&entry_name) else {
        return RpcOutcome::expected_error("Method 93 エントリが見つかりません");
    };
    let method = meta.compression_method();
    let crc = meta.crc32();
    let mut er = match reader_arc.open_entry_by_name(&entry_name) {
        Ok(r) => r,
        Err(e) => return compression_err_outcome(&e),
    };
    let mut restored = Vec::new();
    if let Err(e) = er.read_to_end(&mut restored) {
        return RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind()));
    }

    RpcOutcome::ok_with(|w| {
        w.write_u16(method);
        w.write_u32(crc);
        w.write_bytes(&restored);
    })
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    let arr = <[u8; 2]>::try_from(slice).ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    let arr = <[u8; 4]>::try_from(slice).ok()?;
    Some(u32::from_le_bytes(arr))
}

fn inspect_cd_unicode_fields(
    zip_bytes: &[u8],
) -> Result<(bool, bool, Vec<String>, Vec<String>), String> {
    let eocd_pos = find_eocd_offset(zip_bytes).ok_or_else(|| String::from("EOCD 未検出"))?;
    let total = read_u16_le(zip_bytes, eocd_pos.saturating_add(10))
        .ok_or_else(|| String::from("EOCD entries 読取失敗"))? as usize;
    let mut pos = read_u32_le(zip_bytes, eocd_pos.saturating_add(16))
        .ok_or_else(|| String::from("EOCD cd_offset 読取失敗"))? as usize;

    let mut all_bit11_off = true;
    let mut all_x7075_valid = true;
    let mut utf8_names = Vec::with_capacity(total);
    let mut cp932_names = Vec::with_capacity(total);

    for _ in 0..total {
        let sig = read_u32_le(zip_bytes, pos).ok_or_else(|| String::from("CDH sig 不正"))?;
        if sig != 0x0201_4B50u32 {
            return Err(String::from("CDH シグネチャ不一致"));
        }
        let flags = read_u16_le(zip_bytes, pos.saturating_add(8))
            .ok_or_else(|| String::from("CDH flags 不正"))?;
        let name_len = read_u16_le(zip_bytes, pos.saturating_add(28))
            .ok_or_else(|| String::from("CDH name_len 不正"))? as usize;
        let extra_len = read_u16_le(zip_bytes, pos.saturating_add(30))
            .ok_or_else(|| String::from("CDH extra_len 不正"))? as usize;
        let comment_len = read_u16_le(zip_bytes, pos.saturating_add(32))
            .ok_or_else(|| String::from("CDH comment_len 不正"))?
            as usize;

        if (flags & 0x0800) != 0 {
            all_bit11_off = false;
        }
        let name_start = pos.saturating_add(46);
        let extra_start = name_start.saturating_add(name_len);
        let next_pos = extra_start
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        let raw_name = zip_bytes
            .get(name_start..extra_start)
            .ok_or_else(|| String::from("CDH raw_name 範囲外"))?;
        let extra = zip_bytes
            .get(extra_start..extra_start.saturating_add(extra_len))
            .ok_or_else(|| String::from("CDH extra 範囲外"))?;
        let cp932_name = Encoding::ShiftJis
            .decode(raw_name)
            .map_err(|e| format!("CP932 デコード失敗: {e}"))?;
        cp932_names.push(cp932_name);
        let name_crc = Crc32::hash_to_u32(raw_name);
        match parse_x7075(extra, name_crc) {
            Some(s) => utf8_names.push(s),
            None => {
                all_x7075_valid = false;
                utf8_names.push(String::new());
            }
        }
        pos = next_pos;
    }

    Ok((all_bit11_off, all_x7075_valid, utf8_names, cp932_names))
}

fn find_eocd_offset(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_off = data.len().saturating_sub(65_557);
    let mut i = data.len().saturating_sub(22);
    loop {
        if read_u32_le(data, i) == Some(0x0605_4B50u32) {
            if let Some(clen) = read_u16_le(data, i.saturating_add(20)) {
                if i.saturating_add(22).saturating_add(clen as usize) == data.len() {
                    return Some(i);
                }
            }
        }
        if i == min_off {
            break;
        }
        i = i.saturating_sub(1);
    }
    None
}

fn parse_x7075(extra: &[u8], expected_crc: u32) -> Option<String> {
    let mut off = 0usize;
    while off.saturating_add(4) <= extra.len() {
        let id = read_u16_le(extra, off)?;
        let size = read_u16_le(extra, off.saturating_add(2))? as usize;
        let data_start = off.saturating_add(4);
        let data_end = data_start.checked_add(size)?;
        let field = extra.get(data_start..data_end)?;
        if id == 0x7075 && field.len() >= 5 {
            let ver = *field.first()?;
            let rec_crc = read_u32_le(field, 1)?;
            if ver != 1 || rec_crc != expected_crc {
                return None;
            }
            let utf8_bytes = field.get(5..)?;
            let s = core::str::from_utf8(utf8_bytes).ok()?;
            return Some(s.to_string());
        }
        off = data_end;
    }
    None
}
