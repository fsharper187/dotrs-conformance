use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::{IoError, IoErrorKind, IoResult, Read, SliceCursor, Write};

/// 1 フレーム本文の最大許容サイズ（64 MiB）です。
pub const MAX_BODY_LEN: usize = 64 * 1024 * 1024;

/// RPC レスポンスのステータス種別です。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RpcStatus {
    Ok = 0,
    ExpectedError = 1,
    Fatal = 2,
}

impl RpcStatus {
    /// 生の `u8` 値から `RpcStatus` へ変換します。
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::ExpectedError),
            2 => Some(Self::Fatal),
            _ => None,
        }
    }
}

/// ハンドラの実行結果を表します。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcOutcome {
    pub status: RpcStatus,
    pub payload: Vec<u8>,
}

impl RpcOutcome {
    /// 正常応答（`Status = 0`）を生成します。
    pub fn ok(payload: Vec<u8>) -> Self {
        Self {
            status: RpcStatus::Ok,
            payload,
        }
    }

    /// ライター関数を用いて正常応答（`Status = 0`）を生成します。
    pub fn ok_with<F>(build: F) -> Self
    where
        F: FnOnce(&mut PayloadWriter),
    {
        let mut writer = PayloadWriter::new();
        build(&mut writer);
        Self {
            status: RpcStatus::Ok,
            payload: writer.into_vec(),
        }
    }

    /// 想定内ドメインエラー（`Status = 1`）を生成します。
    pub fn expected_error(detail: &str) -> Self {
        Self {
            status: RpcStatus::ExpectedError,
            payload: detail.as_bytes().to_vec(),
        }
    }

    /// 致命的エラー・未登録・プロトコル違反（`Status = 2`）を生成します。
    pub fn fatal(detail: &str) -> Self {
        Self {
            status: RpcStatus::Fatal,
            payload: detail.as_bytes().to_vec(),
        }
    }
}

/// Little-Endian 固定のバイナリ引数リーダーです。
pub struct PayloadReader<'a> {
    cursor: SliceCursor<'a>,
}

impl<'a> PayloadReader<'a> {
    /// バイトスライスからリーダーを生成します。
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            cursor: SliceCursor::new(bytes),
        }
    }

    /// 未読の残りバイト数を返します。
    pub const fn remaining(&self) -> usize {
        self.cursor.remaining()
    }

    /// `bool`（`0` または `1`）を読み取ります。
    pub fn read_bool(&mut self) -> Result<bool, String> {
        let b = self.read_u8()?;
        match b {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(format!("bool 値が不正です: {b}")),
        }
    }

    /// `u8` を読み取ります。
    pub fn read_u8(&mut self) -> Result<u8, String> {
        self.cursor
            .read_u8()
            .map_err(|_| String::from("u8 読み取り時に終端超過しました"))
    }

    /// `u16`（LE）を読み取ります。
    pub fn read_u16(&mut self) -> Result<u16, String> {
        self.cursor
            .read_u16_le()
            .map_err(|_| String::from("u16 読み取り時に終端超過しました"))
    }

    /// `i32`（LE）を読み取ります。
    pub fn read_i32(&mut self) -> Result<i32, String> {
        self.cursor
            .read_i32_le()
            .map_err(|_| String::from("i32 読み取り時に終端超過しました"))
    }

    /// `u32`（LE）を読み取ります。
    pub fn read_u32(&mut self) -> Result<u32, String> {
        self.cursor
            .read_u32_le()
            .map_err(|_| String::from("u32 読み取り時に終端超過しました"))
    }

    /// `i64`（LE）を読み取ります。
    pub fn read_i64(&mut self) -> Result<i64, String> {
        self.cursor
            .read_i64_le()
            .map_err(|_| String::from("i64 読み取り時に終端超過しました"))
    }

    /// `u64`（LE）を読み取ります。
    pub fn read_u64(&mut self) -> Result<u64, String> {
        self.cursor
            .read_u64_le()
            .map_err(|_| String::from("u64 読み取り時に終端超過しました"))
    }

    /// `i128`（LE）を読み取ります。
    pub fn read_i128(&mut self) -> Result<i128, String> {
        self.cursor
            .read_i128_le()
            .map_err(|_| String::from("i128 読み取り時に終端超過しました"))
    }

    /// `u128`（LE）を読み取ります。
    pub fn read_u128(&mut self) -> Result<u128, String> {
        self.cursor
            .read_u128_le()
            .map_err(|_| String::from("u128 読み取り時に終端超過しました"))
    }

    /// `f32`（IEEE 754 LE）を読み取ります。
    pub fn read_f32(&mut self) -> Result<f32, String> {
        self.cursor
            .read_f32_le()
            .map_err(|_| String::from("f32 読み取り時に終端超過しました"))
    }

    /// `f64`（IEEE 754 LE）を読み取ります。
    pub fn read_f64(&mut self) -> Result<f64, String> {
        self.cursor
            .read_f64_le()
            .map_err(|_| String::from("f64 読み取り時に終端超過しました"))
    }

    /// 長さ付きバイト列（`[Len: u32 LE][Bytes...]`）を読み取ります。
    pub fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_u32()? as usize;
        if len > self.remaining() {
            return Err(format!(
                "バイト列長が残余サイズを超過しています: len={len}, remaining={}",
                self.remaining()
            ));
        }
        self.cursor
            .read_exact_slice(len)
            .map_err(|_| String::from("バイト列読み取り時に終端超過しました"))
    }

    /// 長さ付き UTF-8 文字列を読み取ります。
    pub fn read_str(&mut self) -> Result<&'a str, String> {
        let bytes = self.read_bytes()?;
        core::str::from_utf8(bytes).map_err(|_| String::from("文字列が有効な UTF-8 ではありません"))
    }

    /// 長さ付き UTF-8 文字列を所有型 `String` として読み取ります。
    pub fn read_string(&mut self) -> Result<String, String> {
        self.read_str().map(ToString::to_string)
    }

    /// `Option<T>`（`[HasValue: bool][Value...]`）を読み取ります。
    pub fn read_option<T, F>(&mut self, read_some: F) -> Result<Option<T>, String>
    where
        F: FnOnce(&mut Self) -> Result<T, String>,
    {
        if self.read_bool()? {
            Ok(Some(read_some(self)?))
        } else {
            Ok(None)
        }
    }

    /// 汎用配列（`[Count: u32 LE][Elem...]`）を読み取ります。
    pub fn read_array<T, F>(&mut self, mut read_elem: F) -> Result<Vec<T>, String>
    where
        F: FnMut(&mut Self) -> Result<T, String>,
    {
        let count = self.read_u32()? as usize;
        if count > self.remaining() {
            return Err(format!(
                "配列要素数が残余バイト数を超過しています: count={count}, remaining={}",
                self.remaining()
            ));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(read_elem(self)?);
        }
        Ok(out)
    }

    /// バイト列の配列を読み取ります。
    pub fn read_bytes_array(&mut self) -> Result<Vec<Vec<u8>>, String> {
        self.read_array(|r| r.read_bytes().map(|s| s.to_vec()))
    }

    /// 文字列配列を読み取ります。
    pub fn read_string_array(&mut self) -> Result<Vec<String>, String> {
        self.read_array(|r| r.read_string())
    }

    /// `i32` 配列を読み取ります。
    pub fn read_i32_array(&mut self) -> Result<Vec<i32>, String> {
        let count = self.read_u32()? as usize;
        let needed = count
            .checked_mul(4)
            .ok_or_else(|| String::from("i32 配列サイズ計算がオーバーフローしました"))?;
        if needed > self.remaining() {
            return Err(format!(
                "i32 配列サイズが残余バイト数を超過しています: count={count}, remaining={}",
                self.remaining()
            ));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_i32()?);
        }
        Ok(out)
    }

    /// 未読の余剰バイトが残っていないことを検証します。
    pub fn ensure_exhausted(&self) -> Result<(), String> {
        let rem = self.remaining();
        if rem != 0 {
            return Err(format!(
                "リクエスト末尾に未読の余剰バイトが {rem} バイト残っています"
            ));
        }
        Ok(())
    }
}

/// Little-Endian 固定のバイナリペイロードライターです。
#[derive(Clone, Debug, Default)]
pub struct PayloadWriter {
    buf: Vec<u8>,
}

impl PayloadWriter {
    /// 空のライターを生成します。
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// 書き込まれたバイト列を消費して返します。
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// 書き込まれたバイト列のスライスを返します。
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// `bool`（`0` / `1`）を書き込みます。
    pub fn write_bool(&mut self, value: bool) {
        self.buf.push(if value { 1 } else { 0 });
    }

    /// `u8` を書き込みます。
    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    /// `u16`（LE）を書き込みます。
    pub fn write_u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// `i32`（LE）を書き込みます。
    pub fn write_i32(&mut self, value: i32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// `u32`（LE）を書き込みます。
    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// `i64`（LE）を書き込みます。
    pub fn write_i64(&mut self, value: i64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// `u64`（LE）を書き込みます。
    pub fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// `i128`（LE）を書き込みます。
    pub fn write_i128(&mut self, value: i128) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// `u128`（LE）を書き込みます。
    pub fn write_u128(&mut self, value: u128) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// `f32`（IEEE 754 LE）を書き込みます。
    pub fn write_f32(&mut self, value: f32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// `f64`（IEEE 754 LE）を書き込みます。
    pub fn write_f64(&mut self, value: f64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// 長さ付きバイト列（`[Len: u32 LE][Bytes...]`）を書き込みます。
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
    }

    /// 長さ付き UTF-8 文字列を書き込みます。
    pub fn write_str(&mut self, text: &str) {
        self.write_bytes(text.as_bytes());
    }

    /// `Option<T>` を書き込みます。
    pub fn write_option<T: ?Sized, F>(&mut self, opt: Option<&T>, write_some: F)
    where
        F: FnOnce(&mut Self, &T),
    {
        match opt {
            Some(val) => {
                self.write_bool(true);
                write_some(self, val);
            }
            None => self.write_bool(false),
        }
    }

    /// 汎用配列を書き込みます。
    pub fn write_array<T, F>(&mut self, items: &[T], mut write_elem: F)
    where
        F: FnMut(&mut Self, &T),
    {
        let count = u32::try_from(items.len()).unwrap_or(u32::MAX);
        self.write_u32(count);
        for item in items {
            write_elem(self, item);
        }
    }

    /// バイト列スライスの配列を書き込みます。
    pub fn write_bytes_array(&mut self, items: &[Vec<u8>]) {
        self.write_array(items, |w, item| w.write_bytes(item));
    }

    /// 文字列スライスの配列を書き込みます。
    pub fn write_str_array(&mut self, items: &[&str]) {
        self.write_array(items, |w, item| w.write_str(item));
    }

    /// 所有型文字列の配列を書き込みます。
    pub fn write_string_array(&mut self, items: &[String]) {
        self.write_array(items, |w, item| w.write_str(item));
    }

    /// `i32` 配列を書き込みます。
    pub fn write_i32_array(&mut self, items: &[i32]) {
        self.write_array(items, |w, item| w.write_i32(*item));
    }
}

/// リクエストフレームを構築します（`[BodyLen][ReqId][ApiIdLen][ApiId][Args]`）。
pub fn build_request_frame(req_id: u32, api_id: &str, args: &[u8]) -> Result<Vec<u8>, String> {
    let api_bytes = api_id.as_bytes();
    let api_len = u16::try_from(api_bytes.len()).map_err(|_| String::from("ApiId が長すぎます"))?;
    let body_len = 4usize
        .checked_add(2)
        .and_then(|n| n.checked_add(api_bytes.len()))
        .and_then(|n| n.checked_add(args.len()))
        .ok_or_else(|| String::from("リクエストフレーム長がオーバーフローしました"))?;
    if body_len > MAX_BODY_LEN {
        return Err(String::from(
            "リクエストフレーム長が上限 64 MiB を超過しました",
        ));
    }
    let body_len_u32 =
        u32::try_from(body_len).map_err(|_| String::from("BodyLen が u32 を超過しました"))?;

    let mut frame = Vec::with_capacity(4usize.saturating_add(body_len));
    frame.extend_from_slice(&body_len_u32.to_le_bytes());
    frame.extend_from_slice(&req_id.to_le_bytes());
    frame.extend_from_slice(&api_len.to_le_bytes());
    frame.extend_from_slice(api_bytes);
    frame.extend_from_slice(args);
    Ok(frame)
}

/// レスポンスフレームを構築します（`[BodyLen][ReqId][Status][Payload]`）。
pub fn build_response_frame(req_id: u32, outcome: &RpcOutcome) -> Result<Vec<u8>, String> {
    let body_len = 4usize
        .checked_add(1)
        .and_then(|n| n.checked_add(outcome.payload.len()))
        .ok_or_else(|| String::from("レスポンスフレーム長がオーバーフローしました"))?;
    if body_len > MAX_BODY_LEN {
        return Err(String::from(
            "レスポンスフレーム長が上限 64 MiB を超過しました",
        ));
    }
    let body_len_u32 =
        u32::try_from(body_len).map_err(|_| String::from("BodyLen が u32 を超過しました"))?;

    let mut frame = Vec::with_capacity(4usize.saturating_add(body_len));
    frame.extend_from_slice(&body_len_u32.to_le_bytes());
    frame.extend_from_slice(&req_id.to_le_bytes());
    frame.push(outcome.status as u8);
    frame.extend_from_slice(&outcome.payload);
    Ok(frame)
}

/// リクエストフレーム本文を `(req_id, api_id, args)` に分解します。
pub fn parse_request_body(body: &[u8]) -> Result<(u32, &str, &[u8]), String> {
    let mut cursor = SliceCursor::new(body);
    let req_id = cursor
        .read_u32_le()
        .map_err(|_| String::from("ReqId の読み取りに失敗しました"))?;
    let api_len = cursor
        .read_u16_le()
        .map_err(|_| String::from("ApiIdLen の読み取りに失敗しました"))? as usize;
    let api_bytes = cursor
        .read_exact_slice(api_len)
        .map_err(|_| String::from("ApiId がフレーム本文長を超過しています"))?;
    let api_id = core::str::from_utf8(api_bytes)
        .map_err(|_| String::from("ApiId が有効な UTF-8 ではありません"))?;
    let args = cursor.remaining_slice();
    Ok((req_id, api_id, args))
}

/// レスポンスフレーム本文を `(req_id, RpcOutcome)` に分解します。
pub fn parse_response_body(body: &[u8]) -> Result<(u32, RpcOutcome), String> {
    let mut cursor = SliceCursor::new(body);
    let req_id = cursor
        .read_u32_le()
        .map_err(|_| String::from("レスポンス ReqId の読み取りに失敗しました"))?;
    let raw_status = cursor
        .read_u8()
        .map_err(|_| String::from("レスポンス Status の読み取りに失敗しました"))?;
    let status = RpcStatus::from_u8(raw_status)
        .ok_or_else(|| format!("未知のレスポンス Status です: {raw_status}"))?;
    let payload = cursor.remaining_slice().to_vec();
    Ok((req_id, RpcOutcome { status, payload }))
}

/// ストリームから 1 フレーム分のボディを読み取ります。正常 EOF 時は `Ok(None)` を返します。
pub fn read_frame_body<R: Read>(reader: &mut R) -> IoResult<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read_len = 0usize;
    while read_len < 4 {
        let Some(dst) = len_buf.get_mut(read_len..) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "長さバッファ範囲不正",
            ));
        };
        match reader.read(dst) {
            Ok(0) => {
                if read_len == 0 {
                    return Ok(None);
                }
                return Err(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "フレーム長ヘッダの途中で EOF に到達しました",
                ));
            }
            Ok(n) => {
                if n > dst.len() {
                    return Err(IoError::new(
                        IoErrorKind::InvalidData,
                        "read が要求サイズを超えるバイト数を返しました",
                    ));
                }
                read_len = read_len.saturating_add(n);
            }
            Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    let body_len = u32::from_le_bytes(len_buf) as usize;
    if body_len < 4 || body_len > MAX_BODY_LEN {
        return Err(IoError::new(
            IoErrorKind::InvalidData,
            "フレームボディ長が許容範囲外です",
        ));
    }

    let mut body = Vec::new();
    body.resize(body_len, 0);
    let mut total = 0usize;
    while total < body_len {
        let Some(dst) = body.get_mut(total..) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "ボディバッファ範囲不正",
            ));
        };
        match reader.read(dst) {
            Ok(0) => {
                return Err(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "フレーム本文の途中で EOF に到達しました",
                ));
            }
            Ok(n) => {
                if n > dst.len() {
                    return Err(IoError::new(
                        IoErrorKind::InvalidData,
                        "read が要求サイズを超えるバイト数を返しました",
                    ));
                }
                total = total.saturating_add(n);
            }
            Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    Ok(Some(body))
}

/// ストリームへフレーム全体を書き込みフラッシュします。
pub fn write_frame_all<W: Write>(writer: &mut W, frame: &[u8]) -> IoResult<()> {
    let mut written = 0usize;
    while written < frame.len() {
        let Some(rest) = frame.get(written..) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "送信スライス範囲不正",
            ));
        };
        match writer.write(rest) {
            Ok(0) => {
                return Err(IoError::new(
                    IoErrorKind::WriteZero,
                    "フレーム送信中に WriteZero が発生しました",
                ));
            }
            Ok(n) => {
                if n > rest.len() {
                    return Err(IoError::new(
                        IoErrorKind::InvalidData,
                        "write が残り長を超えるバイト数を返しました",
                    ));
                }
                written = written.saturating_add(n);
            }
            Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    writer.flush()
}
