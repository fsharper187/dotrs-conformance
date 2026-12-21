use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::{
    AsyncRead, AsyncWrite, BufRead, Cursor, IoResult, Read, Seek, SeekFrom, SliceCursor, Take,
    Write,
};
use dotrs::prelude::block_on;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.IO` カーソル系（`Cursor`, `SliceCursor`）ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    // Cursor
    reg.register(
        "System.IO.Cursor.WriteSeekOverwriteRead",
        handle_cursor_write_seek_overwrite_read,
    );
    reg.register(
        "System.IO.Cursor.WritePastEndZeroFill",
        handle_cursor_write_past_end_zero_fill,
    );
    reg.register(
        "System.IO.Cursor.SeekNegativeError",
        handle_cursor_seek_negative_error,
    );
    reg.register(
        "System.IO.Cursor.ReadExactAndUtf8",
        handle_cursor_read_exact_and_utf8,
    );
    reg.register(
        "System.IO.Cursor.BufReadLines",
        handle_cursor_buf_read_lines,
    );
    reg.register(
        "System.IO.Cursor.AsyncReadWrite",
        handle_cursor_async_read_write,
    );
    reg.register(
        "System.IO.Cursor.DotrsTraitsAndTake",
        handle_cursor_dotrs_traits_and_take,
    );

    // SliceCursor
    reg.register(
        "System.IO.SliceCursor.ReadPrimitivesLe",
        handle_slice_cursor_read_primitives_le,
    );
    reg.register(
        "System.IO.SliceCursor.ReadPrimitivesBe",
        handle_slice_cursor_read_primitives_be,
    );
    reg.register(
        "System.IO.SliceCursor.ShortReadError",
        handle_slice_cursor_short_read_error,
    );
    reg.register(
        "System.IO.SliceCursor.DotrsZeroCopyAndRollback",
        handle_slice_cursor_dotrs_zero_copy_and_rollback,
    );
}

fn handle_cursor_write_seek_overwrite_read(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let start_pos = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let patch1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let end_offset = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let patch2 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let cur_offset = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let patch3 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(u64, u64, u64, Vec<u8>)> = (|| {
        let mut cur = Cursor::new(Vec::new());
        cur.write_all(initial)?;
        let p1 = cur.seek(SeekFrom::Start(start_pos))?;
        cur.write_all(patch1)?;
        let p2 = cur.seek(SeekFrom::End(end_offset))?;
        cur.write_all(patch2)?;
        let p3 = cur.seek(SeekFrom::Current(cur_offset))?;
        cur.write_all(patch3)?;
        cur.flush()?;
        cur.rewind()?;
        let mut full = Vec::new();
        let _ = cur.read_to_end(&mut full)?;
        Ok((p1, p2, p3, full))
    })();

    match res {
        Ok((p1, p2, p3, full)) => RpcOutcome::ok_with(|w| {
            w.write_u64(p1);
            w.write_u64(p2);
            w.write_u64(p3);
            w.write_bytes(&full);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_cursor_write_past_end_zero_fill(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let gap_pos = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let tail = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let read_pos = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(usize, Vec<u8>)> = (|| {
        let mut cur = Cursor::new(Vec::new());
        cur.write_all(initial)?;
        cur.set_position(gap_pos);
        cur.write_all(tail)?;
        cur.set_position(read_pos);
        let mut probe = [0u8; 8];
        let n = cur.read(&mut probe)?;
        Ok((n, cur.into_inner()))
    })();

    match res {
        Ok((n, all)) => RpcOutcome::ok_with(|w| {
            w.write_u32(u32::try_from(n).unwrap_or(u32::MAX));
            w.write_bytes(&all);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_cursor_seek_negative_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let origin_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let offset = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut cur = Cursor::new(initial.to_vec());
    let seek_from = match origin_kind {
        0 => {
            if offset < 0 {
                return RpcOutcome::expected_error("SeekFrom::Start に負オフセットは指定不可");
            }
            SeekFrom::Start(offset as u64)
        }
        1 => SeekFrom::Current(offset),
        2 => SeekFrom::End(offset),
        _ => return RpcOutcome::expected_error("未知のシーク基準種別"),
    };

    match cur.seek(seek_from) {
        Ok(pos) => RpcOutcome::ok_with(|w| w.write_u64(pos)),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_cursor_read_exact_and_utf8(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let exact_len = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(Vec<u8>, String)> = (|| {
        let mut cur = Cursor::new(data);
        let mut exact_buf = vec![0u8; exact_len as usize];
        cur.read_exact(&mut exact_buf)?;
        let mut rest = String::new();
        let _ = cur.read_to_string(&mut rest)?;
        Ok((exact_buf, rest))
    })();

    match res {
        Ok((exact_buf, rest)) => RpcOutcome::ok_with(|w| {
            w.write_bytes(&exact_buf);
            w.write_str(&rest);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_cursor_buf_read_lines(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cur = Cursor::new(data);
    let lines_res: IoResult<Vec<String>> = cur.lines().collect();
    match lines_res {
        Ok(lines) => RpcOutcome::ok_with(|w| w.write_string_array(&lines)),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_cursor_async_read_write(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let chunk1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunk2 = match reader.read_bytes() {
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
    let exact_len = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(Vec<u8>, String)> = block_on(async {
        let mut cur = Cursor::new(Vec::new());
        let _ = cur.write_async(chunk1).await?;
        cur.write_all_async(chunk2).await?;
        cur.flush_async().await?;
        let _ = cur.seek(SeekFrom::Start(seek_pos))?;
        cur.write_all_async(patch).await?;
        cur.rewind()?;

        let mut head = vec![0u8; exact_len as usize];
        cur.read_exact_async(&mut head).await?;
        let mut rest = String::new();
        let _ = cur.read_to_string_async(&mut rest).await?;
        Ok((head, rest))
    });

    match res {
        Ok((head, rest)) => RpcOutcome::ok_with(|w| {
            w.write_bytes(&head);
            w.write_str(&rest);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_cursor_dotrs_traits_and_take(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let take_limit1 = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let take_limit2 = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let consume_amt = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let delim = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(
        u32,
        String,
        u32,
        Vec<u8>,
        u32,
        u64,
        Vec<u8>,
        u64,
        Vec<u8>,
        u64,
        Vec<u8>,
    )> = (|| {
        let mut cur: Cursor<Vec<u8>> = Cursor::default();
        cur.get_mut().extend_from_slice(data);
        let init_len = u32::try_from(cur.get_ref().len()).unwrap_or(u32::MAX);

        let mut line1 = String::new();
        let line1_n = u32::try_from(cur.read_line(&mut line1)?).unwrap_or(u32::MAX);

        let mut until_buf = Vec::new();
        let _ = cur.read_until(delim, &mut until_buf)?;

        let avail_len = u32::try_from(cur.fill_buf()?.len()).unwrap_or(u32::MAX);
        cur.consume(consume_amt as usize);

        let mut taken: Take<Cursor<Vec<u8>>> = cur.take(take_limit1);
        let lim_before = taken.limit();
        let mut part1 = Vec::new();
        let _ = taken.read_to_end(&mut part1)?;
        let lim_after = taken.limit();

        taken.set_limit(take_limit2);
        let mut part2 = Vec::new();
        let _ = block_on(taken.read_to_end_async(&mut part2))?;
        let inner_pos = taken.get_ref().position();
        let _ = taken.get_mut().seek(SeekFrom::Start(0))?;
        let mut inner = taken.into_inner();
        let mut rest_after_rewind = Vec::new();
        let _ = inner.read_to_end(&mut rest_after_rewind)?;

        Ok((
            init_len,
            line1,
            line1_n,
            until_buf,
            avail_len,
            lim_before,
            part1,
            lim_after,
            part2,
            inner_pos,
            rest_after_rewind,
        ))
    })();

    match res {
        Ok((
            init_len,
            line1,
            line1_n,
            until_buf,
            avail_len,
            lim_before,
            part1,
            lim_after,
            part2,
            inner_pos,
            rest_after_rewind,
        )) => RpcOutcome::ok_with(|w| {
            w.write_u32(init_len);
            w.write_str(&line1);
            w.write_u32(line1_n);
            w.write_bytes(&until_buf);
            w.write_u32(avail_len);
            w.write_u64(lim_before);
            w.write_bytes(&part1);
            w.write_u64(lim_after);
            w.write_bytes(&part2);
            w.write_u64(inner_pos);
            w.write_bytes(&rest_after_rewind);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_slice_cursor_read_primitives_le(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut cur = SliceCursor::new(data);
    let res: IoResult<_> = (|| {
        let u8_v = cur.read_u8()?;
        let i8_v = cur.read_i8()?;
        let u16_v = cur.read_u16_le()?;
        let i16_v = cur.read_i16_le()?;
        let u32_v = cur.read_u32_le()?;
        let i32_v = cur.read_i32_le()?;
        let u64_v = cur.read_u64_le()?;
        let i64_v = cur.read_i64_le()?;
        let u128_v = cur.read_u128_le()?;
        let i128_v = cur.read_i128_le()?;
        let f32_v = cur.read_f32_le()?;
        let f64_v = cur.read_f64_le()?;
        Ok((
            u8_v, i8_v, u16_v, i16_v, u32_v, i32_v, u64_v, i64_v, u128_v, i128_v, f32_v, f64_v,
        ))
    })();

    match res {
        Ok((
            u8_v,
            i8_v,
            u16_v,
            i16_v,
            u32_v,
            i32_v,
            u64_v,
            i64_v,
            u128_v,
            i128_v,
            f32_v,
            f64_v,
        )) => RpcOutcome::ok_with(|w| {
            w.write_u8(u8_v);
            w.write_u8(i8_v as u8);
            w.write_u16(u16_v);
            w.write_u16(i16_v as u16);
            w.write_u32(u32_v);
            w.write_i32(i32_v);
            w.write_u64(u64_v);
            w.write_i64(i64_v);
            w.write_u128(u128_v);
            w.write_i128(i128_v);
            w.write_f32(f32_v);
            w.write_f64(f64_v);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_slice_cursor_read_primitives_be(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut cur = SliceCursor::new(data);
    let res: IoResult<_> = (|| {
        let u16_v = cur.read_u16_be()?;
        let i16_v = cur.read_i16_be()?;
        let u32_v = cur.read_u32_be()?;
        let i32_v = cur.read_i32_be()?;
        let u64_v = cur.read_u64_be()?;
        let i64_v = cur.read_i64_be()?;
        let u128_v = cur.read_u128_be()?;
        let i128_v = cur.read_i128_be()?;
        let f32_v = cur.read_f32_be()?;
        let f64_v = cur.read_f64_be()?;
        Ok((
            u16_v, i16_v, u32_v, i32_v, u64_v, i64_v, u128_v, i128_v, f32_v, f64_v,
        ))
    })();

    match res {
        Ok((u16_v, i16_v, u32_v, i32_v, u64_v, i64_v, u128_v, i128_v, f32_v, f64_v)) => {
            RpcOutcome::ok_with(|w| {
                w.write_u16(u16_v);
                w.write_u16(i16_v as u16);
                w.write_u32(u32_v);
                w.write_i32(i32_v);
                w.write_u64(u64_v);
                w.write_i64(i64_v);
                w.write_u128(u128_v);
                w.write_i128(i128_v);
                w.write_f32(f32_v);
                w.write_f64(f64_v);
            })
        }
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_slice_cursor_short_read_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let request_bytes = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut cur = SliceCursor::new(data);
    match cur.read_exact_slice(request_bytes as usize) {
        Ok(slice) => RpcOutcome::ok_with(|w| w.write_bytes(slice)),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_slice_cursor_dotrs_zero_copy_and_rollback(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let exact_len = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let skip_len = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let delim = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let oob_pos = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let def_empty = SliceCursor::default().is_empty();
    let mut cur = SliceCursor::new(data);
    let total_len = u32::try_from(cur.len()).unwrap_or(u32::MAX);
    let peek1 = cur.peek_u8();
    let peek3 = cur.peek_slice(3).map(|s| s.to_vec());
    let pos_after_peek = u32::try_from(cur.position()).unwrap_or(u32::MAX);

    let exact_slice = match cur.read_exact_slice(exact_len as usize) {
        Ok(s) => s.to_vec(),
        Err(e) => return RpcOutcome::expected_error(&format!("{e}")),
    };
    let skipped_ok = cur.skip(skip_len as usize).is_ok();
    let until_opt = cur.read_until(delim).map(|s| s.to_vec());
    let pos_before_fail = cur.position();

    let fail_u128_err = cur.read_u128_le().is_err();
    let pos_eq_1 = cur.position() == pos_before_fail;
    let fail_exact_err = cur.read_exact_slice(usize::MAX).is_err();
    let pos_eq_2 = cur.position() == pos_before_fail;
    let fail_skip_err = cur.skip(usize::MAX).is_err();
    let pos_eq_3 = cur.position() == pos_before_fail;
    let fail_setpos_err = cur.set_position(oob_pos as usize).is_err();
    let pos_eq_4 = cur.position() == pos_before_fail;
    let fail_until_none = cur.read_until(0xFF).is_none();
    let pos_eq_5 = cur.position() == pos_before_fail;

    let all_rollback_ok = fail_u128_err
        && pos_eq_1
        && fail_exact_err
        && pos_eq_2
        && fail_skip_err
        && pos_eq_3
        && fail_setpos_err
        && pos_eq_4
        && fail_until_none
        && pos_eq_5;

    let rem_bytes = cur.remaining_slice().to_vec();
    let rem_count = u32::try_from(cur.remaining()).unwrap_or(u32::MAX);
    let as_slice_len = u32::try_from(cur.as_slice().len()).unwrap_or(u32::MAX);

    let mut async_cur = SliceCursor::new(data);
    let mut async_all = Vec::new();
    let async_ok =
        block_on(async_cur.read_to_end_async(&mut async_all)).is_ok() && async_all == data;

    let mut buf_cur = SliceCursor::new(data);
    let buf_avail = buf_cur.fill_buf().map(|s| s.len()).unwrap_or(0);
    buf_cur.consume(1);
    let buf_rem_after_consume = u32::try_from(buf_cur.remaining()).unwrap_or(u32::MAX);

    RpcOutcome::ok_with(|w| {
        w.write_bool(def_empty);
        w.write_u32(total_len);
        w.write_option(peek1.as_ref(), |pw, v| pw.write_u8(*v));
        w.write_option(peek3.as_ref(), |pw, v| pw.write_bytes(v));
        w.write_u32(pos_after_peek);
        w.write_bytes(&exact_slice);
        w.write_bool(skipped_ok);
        w.write_option(until_opt.as_ref(), |pw, v| pw.write_bytes(v));
        w.write_bool(all_rollback_ok);
        w.write_bytes(&rem_bytes);
        w.write_u32(rem_count);
        w.write_u32(as_slice_len);
        w.write_bool(async_ok);
        w.write_u32(u32::try_from(buf_avail).unwrap_or(u32::MAX));
        w.write_u32(buf_rem_after_consume);
    })
}
