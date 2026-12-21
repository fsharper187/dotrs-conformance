use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

pub(super) fn expect_ok<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(out) if out.status == RpcStatus::Ok => Ok(out),
        Ok(out) => {
            let detail = String::from_utf8_lossy(&out.payload);
            Err(format!(
                "[{env}] Ok(0) を期待しましたが {:?} でした: {detail}",
                out.status
            ))
        }
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn expect_err(env: &str, res: &Result<RpcOutcome, String>) -> Result<(), String> {
    match res {
        Ok(out) if out.status == RpcStatus::ExpectedError => Ok(()),
        Ok(out) => Err(format!(
            "[{env}] ExpectedError(1) を期待しましたが {:?} でした",
            out.status
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn expect_dotrs_ok<'a>(resp: &'a FourEnvResponses) -> Result<&'a [u8], String> {
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    if g.payload != w.payload {
        return Err(format!(
            "[dotrs-glibc] win とペイロードが一致しません (win={}B, glibc={}B)",
            w.payload.len(),
            g.payload.len()
        ));
    }
    if m.payload != w.payload {
        return Err(format!(
            "[dotrs-musl] win とペイロードが一致しません (win={}B, musl={}B)",
            w.payload.len(),
            m.payload.len()
        ));
    }
    Ok(&w.payload)
}

pub(super) fn read_opt_string(r: &mut PayloadReader<'_>) -> Result<Option<String>, String> {
    r.read_option(|inner| inner.read_string())
}

// =============================================================================
// Stream 系 Verifiers
// =============================================================================

pub fn verify_cursor_dotrs_traits_and_take(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = expect_dotrs_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let init_len = r.read_u32()?;
    let line1 = r.read_string()?;
    let line1_n = r.read_u32()?;
    let until_buf = r.read_bytes()?;
    let avail_len = r.read_u32()?;
    let lim_before = r.read_u64()?;
    let part1 = r.read_bytes()?;
    let lim_after = r.read_u64()?;
    let part2 = r.read_bytes()?;
    let inner_pos = r.read_u64()?;
    let rest_after_rewind = r.read_bytes()?;
    r.ensure_exhausted()?;

    let expected = b"line1\r\nkey:SKIP_PAYLOAD_REST";
    if init_len != expected.len() as u32 {
        return Err(format!("init_len 不一致: actual={init_len}"));
    }
    if line1 != "line1\r\n" || line1_n != 7 {
        return Err(format!(
            "read_line 改行保持不正: line1={line1:?}, n={line1_n}"
        ));
    }
    if until_buf != b"key:" {
        return Err(format!("read_until 不一致: {until_buf:?}"));
    }
    if avail_len != 17 {
        return Err(format!("fill_buf 残量不一致: actual={avail_len}"));
    }
    if lim_before != 7 || part1 != b"PAYLOAD" || lim_after != 0 {
        return Err(format!(
            "take(7) 不一致: before={lim_before}, part1={part1:?}, after={lim_after}"
        ));
    }
    if part2 != b"_REST" || inner_pos != expected.len() as u64 {
        return Err(format!(
            "set_limit/async 不一致: part2={part2:?}, inner_pos={inner_pos}"
        ));
    }
    if rest_after_rewind != expected {
        return Err(String::from(
            "into_inner 後 rewind 読み取り結果が不一致です",
        ));
    }
    Ok(())
}

pub fn verify_slice_cursor_dotrs_rollback(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = expect_dotrs_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let def_empty = r.read_bool()?;
    let total_len = r.read_u32()?;
    let peek1 = r.read_option(|ir| ir.read_u8())?;
    let peek3 = r.read_option(|ir| ir.read_bytes().map(|s| s.to_vec()))?;
    let pos_after_peek = r.read_u32()?;
    let exact_slice = r.read_bytes()?;
    let skipped_ok = r.read_bool()?;
    let until_opt = r.read_option(|ir| ir.read_bytes().map(|s| s.to_vec()))?;
    let all_rollback_ok = r.read_bool()?;
    let rem_bytes = r.read_bytes()?;
    let rem_count = r.read_u32()?;
    let as_slice_len = r.read_u32()?;
    let async_ok = r.read_bool()?;
    let buf_avail = r.read_u32()?;
    let buf_rem_after_consume = r.read_u32()?;
    r.ensure_exhausted()?;

    if !def_empty || total_len != 18 || as_slice_len != 18 {
        return Err(format!(
            "基本属性不一致: def_empty={def_empty}, total={total_len}, as_slice={as_slice_len}"
        ));
    }
    if peek1 != Some(b'M') || peek3.as_deref() != Some(b"MAG".as_slice()) || pos_after_peek != 0 {
        return Err(String::from(
            "peek_u8 / peek_slice で位置または値が不正です",
        ));
    }
    if exact_slice != b"MAGIC" || !skipped_ok || until_opt.as_deref() != Some(b"KEY".as_slice()) {
        return Err(String::from(
            "read_exact_slice / skip / read_until が不一致です",
        ));
    }
    if !all_rollback_ok {
        return Err(String::from(
            "失敗時の Atomic Rollback（position 不変）に違反しました",
        ));
    }
    if rem_bytes != b"VALUE" || rem_count != 5 || !async_ok {
        return Err(format!(
            "残余スライスまたは async 読み取り不一致: rem={rem_bytes:?}, count={rem_count}, async_ok={async_ok}"
        ));
    }
    if buf_avail != 18 || buf_rem_after_consume != 17 {
        return Err(format!(
            "BufRead 動作不一致: avail={buf_avail}, rem_after={buf_rem_after_consume}"
        ));
    }
    Ok(())
}

pub fn verify_buf_reader_zero_capacity(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    expect_err("csharp", orig)?;

    let payload = expect_dotrs_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let cap = r.read_u32()?;
    let out = r.read_bytes()?;
    r.ensure_exhausted()?;

    if cap != 1 {
        return Err(format!(
            "BufReader::with_capacity(0) は 1 へクランプされるべきです: actual={cap}"
        ));
    }
    if out != b"clamp_test_data" {
        return Err(format!("読み取りデータ不一致: {out:?}"));
    }
    Ok(())
}

pub fn verify_buf_reader_dotrs_internals(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = expect_dotrs_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let cap = r.read_u32()?;
    let buffered_after_read = r.read_u32()?;
    let inner_pos_before_seek = r.read_u64()?;
    let new_pos = r.read_u64()?;
    let inner_pos_after_inbuf_seek = r.read_u64()?;
    let head2 = r.read_bytes()?;
    let raw_line = r.read_string()?;
    let first_line = r.read_string_array()?;
    let async_all = r.read_bytes()?;
    r.ensure_exhausted()?;

    let expected_data = b"0123456\r\n89ABCDEF_END";
    if cap != 7 || buffered_after_read != 5 || head2 != b"01" {
        return Err(format!(
            "バッファ状態不正: cap={cap}, buffered={buffered_after_read}, head2={head2:?}"
        ));
    }
    if inner_pos_before_seek != 7 || new_pos != 1 || inner_pos_after_inbuf_seek != 7 {
        return Err(format!(
            "バッファ内 SeekFrom::Current 最適化が機能していません: before={inner_pos_before_seek}, new_pos={new_pos}, after={inner_pos_after_inbuf_seek}"
        ));
    }
    if raw_line != "0123456\r\n" || first_line != [String::from("0123456")] {
        return Err(format!(
            "read_line / lines 差異不正: raw={raw_line:?}, first={first_line:?}"
        ));
    }
    if async_all != expected_data {
        return Err(String::from(
            "BufReader AsyncRead バイパス読み取り結果が不一致です",
        ));
    }
    Ok(())
}

pub fn verify_buf_writer_zero_capacity(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    expect_err("csharp", orig)?;

    let payload = expect_dotrs_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let cap = r.read_u32()?;
    let out = r.read_bytes()?;
    r.ensure_exhausted()?;

    if cap != 1 {
        return Err(format!(
            "BufWriter::with_capacity(0) は 1 へクランプされるべきです: actual={cap}"
        ));
    }
    if out != b"write_clamp_payload" {
        return Err(format!("書き込みデータ不一致: {out:?}"));
    }
    Ok(())
}

pub fn verify_buf_writer_dotrs_internals(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = expect_dotrs_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let cap = r.read_u32()?;
    let b1 = r.read_u32()?;
    let i1 = r.read_u32()?;
    let b2 = r.read_u32()?;
    let i2 = r.read_u32()?;
    let b3 = r.read_u32()?;
    let i3 = r.read_u32()?;
    let b4 = r.read_u32()?;
    let i4 = r.read_u32()?;
    let sync_out = r.read_bytes()?;
    let async_out = r.read_bytes()?;
    let drop_out = r.read_bytes()?;
    r.ensure_exhausted()?;

    if cap != 7
        || b1 != 3
        || i1 != 0
        || b2 != 6
        || i2 != 0
        || b3 != 4
        || i3 != 6
        || b4 != 0
        || i4 != 20
    {
        return Err(format!(
            "BufWriter バッファ推移不正: cap={cap}, (b1,i1)=({b1},{i1}), (b2,i2)=({b2},{i2}), (b3,i3)=({b3},{i3}), (b4,i4)=({b4},{i4})"
        ));
    }
    if sync_out != b"ABCDEFGHIJ0123456789Z!" {
        return Err(format!("sync_out 不一致: {sync_out:?}"));
    }
    if async_out != b"abCDEFGHij" {
        return Err(format!("async_out 不一致: {async_out:?}"));
    }
    if drop_out != b"AUTO_DROP_FLUSH" {
        return Err(format!("Drop 自動フラッシュ不一致: {drop_out:?}"));
    }
    Ok(())
}

pub fn verify_stream_copy_dotrs_take_bufwriter(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = expect_dotrs_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let copied = r.read_u64()?;
    let out = r.read_bytes()?;
    r.ensure_exhausted()?;

    if copied != 11 || out != b"HEADER_BODY" {
        return Err(format!(
            "Take+BufWriter コピー不正: copied={copied}, out={out:?}"
        ));
    }
    Ok(())
}
