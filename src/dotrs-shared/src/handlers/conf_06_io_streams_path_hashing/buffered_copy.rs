use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::{
    AsyncRead, AsyncWrite, BufRead, BufReader, BufWriter, Cursor, File, IoResult, Lines, Read,
    Seek, SeekFrom, TempDirectory, Write, copy, copy_async,
};
use dotrs::prelude::block_on;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.IO` バッファリング・コピー系（`BufReader`, `BufWriter`, `StreamCopy`）ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    // BufReader
    reg.register(
        "System.IO.BufReader.ChunkedReadAndSeek",
        handle_buf_reader_chunked_read_and_seek,
    );
    reg.register(
        "System.IO.BufReader.ZeroCapacityClamp",
        handle_buf_reader_zero_capacity_clamp,
    );
    reg.register(
        "System.IO.BufReader.SeekNegativeError",
        handle_buf_reader_seek_negative_error,
    );
    reg.register(
        "System.IO.BufReader.ReadLinesAndInvalidUtf8",
        handle_buf_reader_read_lines_and_invalid_utf8,
    );
    reg.register(
        "System.IO.BufReader.DotrsInternalsAndAsync",
        handle_buf_reader_dotrs_internals_and_async,
    );

    // BufWriter
    reg.register(
        "System.IO.BufWriter.BufferedWriteAndBypass",
        handle_buf_writer_buffered_write_and_bypass,
    );
    reg.register(
        "System.IO.BufWriter.ZeroCapacityClamp",
        handle_buf_writer_zero_capacity_clamp,
    );
    reg.register(
        "System.IO.BufWriter.DotrsInternalsAndAsync",
        handle_buf_writer_dotrs_internals_and_async,
    );

    // StreamCopy
    reg.register("System.IO.StreamCopy.CopySync", handle_stream_copy_sync);
    reg.register("System.IO.StreamCopy.CopyAsync", handle_stream_copy_async);
    reg.register(
        "System.IO.StreamCopy.DotrsTakeAndBufWriter",
        handle_stream_copy_dotrs_take_and_buf_writer,
    );
}

fn handle_buf_reader_chunked_read_and_seek(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let buf_cap = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let first_read_len = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seek_delta = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let second_read_len = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seek_end_offset = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(Vec<u8>, u64, Vec<u8>, u64, Vec<u8>)> = (|| {
        let mut br = BufReader::with_capacity(buf_cap as usize, Cursor::new(data));
        let mut b1 = vec![0u8; first_read_len as usize];
        br.read_exact(&mut b1)?;
        let p1 = br.seek(SeekFrom::Current(seek_delta))?;
        let mut b2 = vec![0u8; second_read_len as usize];
        br.read_exact(&mut b2)?;
        let p2 = br.seek(SeekFrom::End(seek_end_offset))?;
        let mut tail = Vec::new();
        let _ = br.read_to_end(&mut tail)?;
        Ok((b1, p1, b2, p2, tail))
    })();

    match res {
        Ok((b1, p1, b2, p2, tail)) => RpcOutcome::ok_with(|w| {
            w.write_bytes(&b1);
            w.write_u64(p1);
            w.write_bytes(&b2);
            w.write_u64(p2);
            w.write_bytes(&tail);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_buf_reader_zero_capacity_clamp(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut br = BufReader::with_capacity(0, Cursor::new(data));
    let cap = br.capacity();
    let mut out = Vec::new();
    match br.read_to_end(&mut out) {
        Ok(_) => RpcOutcome::ok_with(|w| {
            w.write_u32(u32::try_from(cap).unwrap_or(u32::MAX));
            w.write_bytes(&out);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_buf_reader_seek_negative_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let buf_cap = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seek_delta = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut br = BufReader::with_capacity(buf_cap as usize, Cursor::new(data));
    let mut probe = [0u8; 2];
    let _ = br.read(&mut probe);
    match br.seek(SeekFrom::Current(seek_delta)) {
        Ok(pos) => RpcOutcome::ok_with(|w| w.write_u64(pos)),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_buf_reader_read_lines_and_invalid_utf8(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let buf_cap = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let br = BufReader::with_capacity(buf_cap as usize, Cursor::new(data));
    let lines_res: IoResult<Vec<String>> = br.lines().collect();
    match lines_res {
        Ok(lines) => RpcOutcome::ok_with(|w| w.write_string_array(&lines)),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_buf_reader_dotrs_internals_and_async(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let buf_cap = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(
        u32,
        u32,
        u64,
        u64,
        u64,
        Vec<u8>,
        String,
        Vec<String>,
        Vec<u8>,
    )> = (|| {
        let mut br = BufReader::with_capacity(buf_cap as usize, Cursor::new(data));
        let cap = u32::try_from(br.capacity()).unwrap_or(u32::MAX);
        let mut head2 = [0u8; 2];
        br.read_exact(&mut head2)?;
        let buffered_after_read = u32::try_from(br.buffer().len()).unwrap_or(u32::MAX);
        let inner_pos_before_seek = br.get_ref().position();

        // バッファ範囲内シークでは下位カーソルの位置が変化しないことを検証
        let new_pos = br.seek(SeekFrom::Current(-1))?;
        let inner_pos_after_inbuf_seek = br.get_ref().position();

        let mut br_lines: Lines<BufReader<Cursor<&[u8]>>> =
            BufReader::with_capacity(buf_cap as usize, Cursor::new(data)).lines();
        let mut first_line_via_iter = String::new();
        if let Some(item) = br_lines.next() {
            first_line_via_iter = item?;
        }
        let _cap_via_lines = br_lines.get_ref().capacity();
        let _ = br_lines.get_mut().fill_buf()?;
        let mut rest_via_into_inner = Vec::new();
        let _ = br_lines
            .into_inner()
            .read_to_end(&mut rest_via_into_inner)?;

        // AsyncRead バイパス読み取り (buf.len() >= capacity)
        let mut br_async = BufReader::with_capacity(4, Cursor::new(data));
        let async_all = block_on(async {
            let mut out = Vec::new();
            let mut big = vec![0u8; data.len().max(4)];
            let n = br_async.read_async(&mut big).await?;
            if let Some(sl) = big.get(..n) {
                out.extend_from_slice(sl);
            }
            let _ = br_async.read_to_end_async(&mut out).await?;
            Ok::<Vec<u8>, dotrs::System::IO::IoError>(out)
        })?;

        let mut br_line = BufReader::with_capacity(buf_cap as usize, Cursor::new(data));
        let mut raw_line = String::new();
        let _ = br_line.read_line(&mut raw_line)?;

        let _ = br.get_mut().position();
        let _ = br.into_inner();

        Ok((
            cap,
            buffered_after_read,
            inner_pos_before_seek,
            new_pos,
            inner_pos_after_inbuf_seek,
            head2.to_vec(),
            raw_line,
            vec![first_line_via_iter],
            async_all,
        ))
    })();

    match res {
        Ok((
            cap,
            buffered_after_read,
            inner_pos_before_seek,
            new_pos,
            inner_pos_after_inbuf_seek,
            head2,
            raw_line,
            first_line,
            async_all,
        )) => RpcOutcome::ok_with(|w| {
            w.write_u32(cap);
            w.write_u32(buffered_after_read);
            w.write_u64(inner_pos_before_seek);
            w.write_u64(new_pos);
            w.write_u64(inner_pos_after_inbuf_seek);
            w.write_bytes(&head2);
            w.write_str(&raw_line);
            w.write_string_array(&first_line);
            w.write_bytes(&async_all);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_buf_writer_buffered_write_and_bypass(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let buf_cap = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunks = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seek_pos = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let patch = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<Vec<u8>> = (|| {
        let mut bw = BufWriter::with_capacity(buf_cap as usize, Cursor::new(Vec::new()));
        for chunk in &chunks {
            bw.write_all(chunk)?;
        }
        let _ = bw.seek(SeekFrom::Start(seek_pos))?;
        bw.write_all(patch)?;
        let cur = bw.into_inner()?;
        Ok(cur.into_inner())
    })();

    match res {
        Ok(out) => RpcOutcome::ok_with(|w| w.write_bytes(&out)),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_buf_writer_zero_capacity_clamp(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut bw = BufWriter::with_capacity(0, Vec::new());
    let cap = bw.capacity();
    let res: IoResult<Vec<u8>> = (|| {
        bw.write_all(data)?;
        bw.flush()?;
        bw.into_inner()
    })();

    match res {
        Ok(out) => RpcOutcome::ok_with(|w| {
            w.write_u32(u32::try_from(cap).unwrap_or(u32::MAX));
            w.write_bytes(&out);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_buf_writer_dotrs_internals_and_async(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
    )> = (|| {
        let mut bw = BufWriter::with_capacity(7, Cursor::new(Vec::new()));
        let cap = u32::try_from(bw.capacity()).unwrap_or(u32::MAX);

        bw.write_all(b"ABC")?;
        let b1 = u32::try_from(bw.buffer().len()).unwrap_or(u32::MAX);
        let i1 = u32::try_from(bw.get_ref().get_ref().len()).unwrap_or(u32::MAX);

        bw.write_all(b"DEF")?;
        let b2 = u32::try_from(bw.buffer().len()).unwrap_or(u32::MAX);
        let i2 = u32::try_from(bw.get_ref().get_ref().len()).unwrap_or(u32::MAX);

        // 合計 6 + 4 > 7 のため "ABCDEF" が先にフラッシュされ "GHIJ" がバッファに残る
        bw.write_all(b"GHIJ")?;
        let b3 = u32::try_from(bw.buffer().len()).unwrap_or(u32::MAX);
        let i3 = u32::try_from(bw.get_ref().get_ref().len()).unwrap_or(u32::MAX);

        // 容量 7 以上は先行フラッシュ後に直接書込
        bw.write_all(b"0123456789")?;
        let b4 = u32::try_from(bw.buffer().len()).unwrap_or(u32::MAX);
        let i4 = u32::try_from(bw.get_ref().get_ref().len()).unwrap_or(u32::MAX);

        bw.write_all(b"Z")?;
        bw.flush_buf()?;
        bw.get_mut().write_all(b"!")?;
        let sync_out = bw.into_inner()?.into_inner();

        // AsyncWrite
        let async_out = block_on(async {
            let mut abw = BufWriter::with_capacity(5, Vec::new());
            let _ = abw.write_async(b"ab").await?;
            abw.write_all_async(b"CDEFGH").await?;
            abw.write_all_async(b"ij").await?;
            abw.flush_async().await?;
            abw.into_inner()
        })?;

        // Drop 自動フラッシュ検証 (TempDirectory + File)
        let tmp = TempDirectory::create()?;
        let file_path = tmp.path().join("drop_flush.bin");
        {
            let file = File::create(&file_path)?;
            let mut dbw = BufWriter::with_capacity(16, file);
            dbw.write_all(b"AUTO_DROP_FLUSH")?;
        }
        let drop_out = File::read_all_bytes(&file_path)?;

        Ok((
            cap, b1, i1, b2, i2, b3, i3, b4, i4, sync_out, async_out, drop_out,
        ))
    })();

    match res {
        Ok((cap, b1, i1, b2, i2, b3, i3, b4, i4, sync_out, async_out, drop_out)) => {
            RpcOutcome::ok_with(|w| {
                w.write_u32(cap);
                w.write_u32(b1);
                w.write_u32(i1);
                w.write_u32(b2);
                w.write_u32(i2);
                w.write_u32(b3);
                w.write_u32(i3);
                w.write_u32(b4);
                w.write_u32(i4);
                w.write_bytes(&sync_out);
                w.write_bytes(&async_out);
                w.write_bytes(&drop_out);
            })
        }
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_stream_copy_sync(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut src = Cursor::new(data);
    let mut dst = Vec::new();
    match copy(&mut src, &mut dst) {
        Ok(copied) => RpcOutcome::ok_with(|w| {
            w.write_u64(copied);
            w.write_bytes(&dst);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_stream_copy_async(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut src = Cursor::new(data);
    let mut dst = Vec::new();
    match block_on(copy_async(&mut src, &mut dst)) {
        Ok(copied) => RpcOutcome::ok_with(|w| {
            w.write_u64(copied);
            w.write_bytes(&dst);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_stream_copy_dotrs_take_and_buf_writer(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let limit = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(u64, Vec<u8>)> = (|| {
        let mut src = Cursor::new(data).take(limit);
        let mut bw = BufWriter::with_capacity(13, Vec::new());
        let copied = copy(&mut src, &mut bw)?;
        let out = bw.into_inner()?;
        Ok((copied, out))
    })();

    match res {
        Ok((copied, out)) => RpcOutcome::ok_with(|w| {
            w.write_u64(copied);
            w.write_bytes(&out);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}
