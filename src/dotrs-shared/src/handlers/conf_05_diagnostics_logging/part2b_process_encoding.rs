use alloc::format;
use dotrs::System::Diagnostics::{ExitStatus, ProcessEncoding, ProcessOutput};
use dotrs::System::IO::IoErrorKind;
use dotrs::System::Text::Encoding;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `ProcessOutput` および `ProcessEncoding` のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Diagnostics.ProcessOutput.Methods",
        handle_process_output_methods,
    );
    reg.register(
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        handle_process_encoding_encode_decode,
    );
    reg.register(
        "System.Diagnostics.ProcessEncoding.LossyAndConversion",
        handle_process_encoding_lossy_and_conversion,
    );
}

fn handle_process_output_methods(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let ok_out = ProcessOutput {
        status: ExitStatus::from_raw(0),
        stdout: b"\xEF\xBB\xBFhello_BOM".to_vec(),
        stderr: b"\xEF\xBB\xBFwarn_BOM".to_vec(),
    };
    let bom_ok = ok_out.success()
        && ok_out.exit_code() == 0
        && ok_out.stdout_str().ok() == Some("hello_BOM")
        && ok_out.stderr_str().ok() == Some("warn_BOM");

    let sjis_bytes = alloc::vec![0x93u8, 0xFA, 0x96, 0x7B, 0x8C, 0xEA]; // "日本語"
    let sjis_out = ProcessOutput {
        status: ExitStatus::from_raw(7),
        stdout: sjis_bytes,
        stderr: b"E\x00R\x00R\x00".to_vec(), // UTF-16LE "ERR"
    };
    let enc_ok = !sjis_out.success()
        && sjis_out.exit_code() == 7
        && sjis_out
            .stdout_string(ProcessEncoding::SHIFT_JIS)
            .ok()
            .as_deref()
            == Some("日本語")
        && sjis_out
            .stderr_string(ProcessEncoding::Utf16Le)
            .ok()
            .as_deref()
            == Some("ERR");

    let bad_out = ProcessOutput {
        status: ExitStatus::from_raw(1),
        stdout: b"ok\xFFend".to_vec(),
        stderr: b"err\xFE!".to_vec(),
    };
    let invalid_stdout_err = matches!(
        bad_out.stdout_str(),
        Err(e) if e.kind() == IoErrorKind::InvalidUtf8
    );
    let invalid_stderr_err = matches!(
        bad_out.stderr_str(),
        Err(e) if e.kind() == IoErrorKind::InvalidUtf8
    );
    let lossy_out = bad_out.stdout_string_lossy(ProcessEncoding::Utf8);
    let lossy_err = bad_out.stderr_string_lossy(ProcessEncoding::Utf8);
    let lossy_ok = lossy_out == "ok\u{FFFD}end" && lossy_err == "err\u{FFFD}!";

    RpcOutcome::ok_with(|w| {
        w.write_bool(bom_ok);
        w.write_bool(enc_ok);
        w.write_bool(invalid_stdout_err && invalid_stderr_err);
        w.write_bool(lossy_ok);
    })
}

fn resolve_process_encoding(code_page: i32) -> ProcessEncoding {
    match code_page {
        65001 => ProcessEncoding::Utf8,
        1200 => ProcessEncoding::Utf16Le,
        1201 => ProcessEncoding::Utf16Be,
        932 => ProcessEncoding::SHIFT_JIS,
        20127 => ProcessEncoding::ASCII,
        28591 => ProcessEncoding::LATIN1,
        51932 => ProcessEncoding::EUC_JP,
        50220 => ProcessEncoding::ISO_2022_JP,
        930 => ProcessEncoding::CP930,
        939 => ProcessEncoding::CP939,
        cp => ProcessEncoding::CodePage(u32::try_from(cp).unwrap_or(0)),
    }
}

fn handle_process_encoding_encode_decode(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let code_page = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_encode = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let text_input = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let bytes_input = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let pe = resolve_process_encoding(code_page);
    if is_encode {
        match pe.encode(text_input) {
            Ok(encoded) => RpcOutcome::ok_with(|w| w.write_bytes(&encoded)),
            Err(e) => RpcOutcome::expected_error(&format!("encode 失敗: {e}")),
        }
    } else {
        match pe.decode(bytes_input) {
            Ok(decoded) => RpcOutcome::ok_with(|w| w.write_str(&decoded)),
            Err(e) => RpcOutcome::expected_error(&format!("decode 失敗: {e}")),
        }
    }
}

fn handle_process_encoding_lossy_and_conversion(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const EUC: ProcessEncoding = ProcessEncoding::from_encoding(Encoding::EucJp);
    let jis: ProcessEncoding = Encoding::Iso2022Jp.into();
    let from_enc_ok = EUC == ProcessEncoding::EUC_JP && jis == ProcessEncoding::ISO_2022_JP;

    let to_enc_ok = ProcessEncoding::SHIFT_JIS.to_encoding() == Some(Encoding::ShiftJis)
        && ProcessEncoding::CodePage(50930).to_encoding() == Some(Encoding::Cp930)
        && ProcessEncoding::CodePage(850).to_encoding().is_none();

    let try_from_ok = Encoding::try_from(ProcessEncoding::CP939) == Ok(Encoding::Cp939)
        && matches!(
            Encoding::try_from(ProcessEncoding::CodePage(850)),
            Err(e) if e.kind() == IoErrorKind::InvalidInput
        );

    // BOM 除去確認 (Utf8 / Utf16Le / Utf16Be)
    let bom_utf8 = ProcessEncoding::Utf8.decode(b"\xEF\xBB\xBFabc").ok();
    let bom_u16le = ProcessEncoding::Utf16Le
        .decode(b"\xFF\xFEA\x00B\x00")
        .ok();
    let bom_u16be = ProcessEncoding::Utf16Be
        .decode(b"\xFE\xFF\x00A\x00B")
        .ok();
    let bom_strip_ok = bom_utf8.as_deref() == Some("abc")
        && bom_u16le.as_deref() == Some("AB")
        && bom_u16be.as_deref() == Some("AB");

    // lossy エンコード/デコード確認
    let lossy_enc_ok = ProcessEncoding::ASCII.encode_lossy("AあB") == b"A?B";
    let lossy_dec_ok = ProcessEncoding::Utf8.decode_lossy(b"ok:\xFF\xFE!") == "ok:\u{FFFD}\u{FFFD}!";

    // CP930 / CP939 往復確認
    let cp930_roundtrip = match ProcessEncoding::CP930.encode("ABC日本") {
        Ok(b) => ProcessEncoding::CP930.decode(&b).ok().as_deref() == Some("ABC日本"),
        Err(_) => false,
    };
    let cp939_roundtrip = match ProcessEncoding::CP939.encode("abc日本") {
        Ok(b) => ProcessEncoding::CP939.decode(&b).ok().as_deref() == Some("abc日本"),
        Err(_) => false,
    };

    // Console バリアント確認（ASCII はどの OS コードページでも共通）
    let console_ok = ProcessEncoding::Console.decode_lossy(b"console_ok") == "console_ok"
        && ProcessEncoding::default() == ProcessEncoding::Utf8;

    RpcOutcome::ok_with(|w| {
        w.write_bool(from_enc_ok);
        w.write_bool(to_enc_ok);
        w.write_bool(try_from_ok);
        w.write_bool(bom_strip_ok);
        w.write_bool(lossy_enc_ok && lossy_dec_ok);
        w.write_bool(cp930_roundtrip && cp939_roundtrip);
        w.write_bool(console_ok);
    })
}
