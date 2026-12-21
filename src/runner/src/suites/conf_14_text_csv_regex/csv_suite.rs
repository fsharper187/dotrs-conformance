use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::check_dotrs_three_eq_err;
use super::check_dotrs_three_eq_ok;

const NS_CSV: &str = "System.Text.Csv";

pub fn register(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_rfc4180_basic",
        CompareMode::DotrsOnly,
        "RFC 4180 基本 CSV（ヘッダ, CRLF, 二重引用符エスケープ, クォート内改行）",
        |w| {
            write_parse_args(
                w,
                b',',
                true,
                false,
                false,
                0,
                true,
                b"id,name,memo\r\n1,\"Alice, Bob\",\"\"\"hi\"\"\r\nline2\"\r\n2,Carol,plain\r\n",
            );
        },
        verify_csv_rfc4180_basic,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_utf8_bom_removal",
        CompareMode::DotrsOnly,
        "UTF-8 BOM 自動除去＋マルチバイト UTF-8",
        |w| {
            let mut data = vec![0xEF, 0xBB, 0xBF];
            data.extend_from_slice("列A,列B\n値1,🚀日本語\n".as_bytes());
            write_parse_args(w, b',', true, false, false, 0, true, &data);
        },
        verify_csv_bom_removal,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_bom_only_empty",
        CompareMode::DotrsOnly,
        "UTF-8 BOM のみの入力（ヘッダ None, 空データ）",
        |w| write_parse_args(w, b',', true, false, false, 0, true, &[0xEF, 0xBB, 0xBF]),
        verify_csv_empty_none,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_completely_empty",
        CompareMode::DotrsOnly,
        "完全空入力（ヘッダ None, 空データ）",
        |w| write_parse_args(w, b',', true, false, false, 0, true, b""),
        verify_csv_empty_none,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_short_non_bom",
        CompareMode::DotrsOnly,
        "3バイト未満の非BOM先頭入力",
        |w| write_parse_args(w, b',', true, false, false, 0, true, b"ab\n12"),
        verify_csv_short_non_bom,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_cr_lf_empty_line_no_trailing_nl",
        CompareMode::DotrsOnly,
        "CR/LF 混在・空行・末尾改行なし（flexible=true）",
        |w| {
            write_parse_args(
                w,
                b',',
                true,
                false,
                true,
                0,
                true,
                b"h1,h2\ra,b\n\n\"c\r\nd\",e",
            );
        },
        verify_csv_cr_lf_empty_line,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_trailing_newline_no_extra_record",
        CompareMode::DotrsOnly,
        "末尾改行後の余分な空レコード非生成",
        |w| write_parse_args(w, b',', true, false, false, 0, true, b"a,b\r\n1,2\r\n"),
        verify_csv_trailing_newline,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_trim_whitespace_and_quotes",
        CompareMode::DotrsOnly,
        "trim_whitespace=true（クォート外空白除去・クォート内保持）",
        |w| {
            write_parse_args(
                w,
                b',',
                false,
                true,
                false,
                0,
                true,
                b" \t a \t , \"  b  \" \t \n1,2\n",
            );
        },
        verify_csv_trim_whitespace,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_tsv_preset_behavior",
        CompareMode::DotrsOnly,
        "TSV（タブ区切り, has_headers=false）",
        |w| {
            write_parse_args(
                w,
                b'\t',
                false,
                false,
                false,
                0,
                true,
                b"k1\tv1\nk2\t\"v\t2\"\n",
            )
        },
        verify_csv_tsv_parse,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_chunked_1byte_bom_utf8_quote",
        CompareMode::DotrsOnly,
        "1バイト分割 Read による BOM・UTF-8・エスケープ境界跨ぎ",
        |w| {
            let mut data = vec![0xEF, 0xBB, 0xBF];
            data.extend_from_slice("名前,メモ\r\n\"太郎\",\"\"\"こんにちは\"\"\r\n🚀\"".as_bytes());
            write_parse_args(w, b',', true, false, false, 1, true, &data);
        },
        verify_csv_chunked_1byte,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_4096_buffer_boundary_chunked_3byte",
        CompareMode::DotrsOnly,
        "4096B バッファ跨ぎ長フィールド・長行（3バイト分割 Read）",
        |w| {
            let long_a = "A".repeat(4500);
            let long_b = "あ".repeat(1500);
            let payload = format!("c1,c2\n{long_a},{long_b}\n");
            write_parse_args(w, b',', true, false, false, 2, true, payload.as_bytes());
        },
        verify_csv_4096_boundary,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_from_str_slice_long_row",
        CompareMode::DotrsOnly,
        "CsvReader::from_str_slice による 4096B 超え長行",
        |w| {
            let long_a = "A".repeat(4500);
            let long_b = "あ".repeat(1500);
            let payload = format!("c1,c2\n{long_a},{long_b}\n");
            write_parse_args(w, b',', true, false, false, 3, true, payload.as_bytes());
        },
        verify_csv_4096_boundary,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.RecordOps",
        "csv_reader_record_ops_and_into_inner",
        CompareMode::DotrsOnly,
        "read_record_into / CsvRecord 全メソッド / into_inner",
        |w| w.write_str("id,name,role\n10,Alice,admin\n20,Bob,user\n"),
        verify_csv_record_ops,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_err_unclosed_quote",
        CompareMode::DotrsOnly,
        "閉じ引用符欠落 (UnexpectedEofInQuote)",
        |w| {
            write_parse_args(
                w,
                b',',
                true,
                false,
                false,
                0,
                true,
                b"a,b\n1,\"unclosed\nline3",
            )
        },
        verify_csv_err_unclosed_quote,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_err_invalid_quote_in_unquoted",
        CompareMode::DotrsOnly,
        "非引用フィールド内引用符 (InvalidQuote)",
        |w| write_parse_args(w, b',', true, false, false, 0, true, b"a,b\n1,x\"y"),
        verify_csv_err_invalid_quote,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_err_invalid_quote_after_close",
        CompareMode::DotrsOnly,
        "閉じ引用符直後の不正文字 (InvalidQuote)",
        |w| write_parse_args(w, b',', true, false, false, 0, true, b"a,b\n\"ok\"bad,2"),
        verify_csv_err_invalid_quote,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_err_column_mismatch_headers",
        CompareMode::DotrsOnly,
        "ヘッダ基準での列数不一致 (ColumnCountMismatch)",
        |w| write_parse_args(w, b',', true, false, false, 0, true, b"a,b,c\n1,2"),
        verify_csv_err_col_mismatch_3_2,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_err_column_mismatch_no_headers",
        CompareMode::DotrsOnly,
        "データ1行目基準での列数不一致 (ColumnCountMismatch)",
        |w| write_parse_args(w, b',', false, false, false, 0, false, b"1,2\n3,4,5"),
        verify_csv_err_col_mismatch_2_3,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_err_invalid_utf8",
        CompareMode::DotrsOnly,
        "不正 UTF-8 バイト列拒否 (InvalidUtf8)",
        |w| write_parse_args(w, b',', true, false, false, 0, true, b"a,b\n1,\xff\xfe"),
        verify_csv_err_invalid_utf8,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvReader.Parse",
        "csv_reader_err_io_read_overflow",
        CompareMode::DotrsOnly,
        "下位 Read のバッファ長超過戻り値防御 (Io(InvalidData))",
        |w| write_parse_args(w, b',', true, false, false, 4, true, b""),
        verify_csv_err_io_invalid_data,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvWriter.Write",
        "csv_writer_auto_quote_and_crlf",
        CompareMode::DotrsOnly,
        "自動クォート（カンマ/引用符/改行/前後空白タブ）＋CRLF",
        |w| {
            let hdr = vec![String::from("id"), String::from("note")];
            let rows = vec![
                vec![String::from("1"), String::from("a,b")],
                vec![String::from("2"), String::from("x\"y")],
                vec![String::from("3"), String::from("l1\nl2")],
                vec![String::from("4"), String::from(" lead")],
                vec![String::from("5"), String::from("trail ")],
                vec![String::from("6"), String::from("\ttab")],
                vec![String::from("7"), String::from("plain")],
            ];
            write_writer_args(
                w,
                b',',
                true,
                false,
                false,
                false,
                u32::MAX,
                Some(&hdr),
                &rows,
            );
        },
        verify_csv_writer_auto_quote,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvWriter.Write",
        "csv_writer_bom_delayed_buf_writer_lf",
        CompareMode::DotrsOnly,
        "遅延 BOM 付与＋LF 切替＋BufWriter flush",
        |w| {
            let hdr = vec![String::from("k"), String::from("v")];
            let rows = vec![vec![String::from("A"), String::from("日本語")]];
            write_writer_args(
                w,
                b',',
                false,
                true,
                false,
                true,
                u32::MAX,
                Some(&hdr),
                &rows,
            );
        },
        verify_csv_writer_bom_lf,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvWriter.Write",
        "csv_writer_bom_delayed_empty_skipped",
        CompareMode::DotrsOnly,
        "0件書込時は write_utf8_bom=true でも BOM 非出力 (write_to_string)",
        |w| write_writer_args(w, b',', false, true, true, false, u32::MAX, None, &[]),
        verify_csv_writer_empty,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvWriter.Write",
        "csv_writer_tsv_and_empty_record",
        CompareMode::DotrsOnly,
        "TSV 出力＋空フィールド列イテレータ",
        |w| {
            let rows = vec![vec![], vec![String::from("k"), String::from("v\tw")]];
            write_writer_args(w, b'\t', false, false, false, false, u32::MAX, None, &rows);
        },
        verify_csv_writer_tsv_empty_rec,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvWriter.Write",
        "csv_writer_io_error_propagation",
        CompareMode::DotrsOnly,
        "下位 Write 失敗時の CsvErrorKind::Io と record_number",
        |w| {
            let rows = vec![
                vec![String::from("row1"), String::from("abc")],
                vec![String::from("row2"), String::from("def")],
            ];
            write_writer_args(w, b',', false, false, false, false, 5, None, &rows);
        },
        verify_csv_writer_io_err,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvWriter.RoundTrip",
        "csv_writer_reader_roundtrip_complex",
        CompareMode::DotrsOnly,
        "CsvWriter → CsvReader 完全往復（4500B長行, BOM, 改行, 引用符, 空白, 絵文字）",
        |w| {
            let hdr = vec![String::from("col1"), String::from("col2")];
            let long_field = "X".repeat(4500);
            let rows = vec![
                vec![
                    String::from("  lead & trail\t"),
                    String::from("a,\"b\"\r\nc"),
                ],
                vec![long_field, String::from("🚀日本語\n改行")],
                vec![String::from(""), String::from("")],
            ];
            w.write_u8(b',');
            w.write_bool(true);
            w.write_bool(false);
            w.write_bool(true);
            w.write_option(Some(&hdr), |pw, h| pw.write_string_array(h));
            w.write_array(&rows, |pw, r| pw.write_string_array(r));
        },
        verify_csv_roundtrip_complex,
    );

    reg.add_with_verifier(
        NS_CSV,
        "System.Text.Csv.CsvError.Inspect",
        "csv_error_and_options_inspect",
        CompareMode::DotrsOnly,
        "CsvError::new / From<IoError> / CsvOptions / CsvRecord 既定値",
        |_| {},
        verify_csv_error_inspect,
    );
}

#[allow(clippy::too_many_arguments)]
fn write_parse_args(
    w: &mut PayloadWriter,
    delimiter: u8,
    has_headers: bool,
    trim_whitespace: bool,
    flexible_column_count: bool,
    reader_mode: u8,
    read_headers_first: bool,
    input: &[u8],
) {
    w.write_u8(delimiter);
    w.write_bool(has_headers);
    w.write_bool(trim_whitespace);
    w.write_bool(flexible_column_count);
    w.write_u8(reader_mode);
    w.write_bool(read_headers_first);
    w.write_bytes(input);
}

#[allow(clippy::too_many_arguments)]
fn write_writer_args(
    w: &mut PayloadWriter,
    delimiter: u8,
    write_crlf: bool,
    write_utf8_bom: bool,
    use_write_to_string: bool,
    use_buf_writer: bool,
    fail_after_bytes: u32,
    headers: Option<&Vec<String>>,
    rows: &[Vec<String>],
) {
    w.write_u8(delimiter);
    w.write_bool(write_crlf);
    w.write_bool(write_utf8_bom);
    w.write_bool(use_write_to_string);
    w.write_bool(use_buf_writer);
    w.write_u32(fail_after_bytes);
    w.write_option(headers, |pw, h| pw.write_string_array(h));
    w.write_array(rows, |pw, r| pw.write_string_array(r));
}

fn decode_parsed_csv(payload: &[u8]) -> Result<(Option<Vec<String>>, Vec<Vec<String>>), String> {
    let mut r = PayloadReader::new(payload);
    let hdr = r.read_option(|pr| pr.read_string_array())?;
    let rows = r.read_array(|pr| pr.read_string_array())?;
    r.ensure_exhausted()?;
    Ok((hdr, rows))
}

fn expect_parsed_csv(
    resp: &FourEnvResponses,
    exp_hdr: Option<&[&str]>,
    exp_rows: &[&[&str]],
) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let (hdr, rows) = decode_parsed_csv(&out.payload)?;
    let exp_hdr_vec: Option<Vec<String>> =
        exp_hdr.map(|s| s.iter().map(|x| String::from(*x)).collect());
    if hdr != exp_hdr_vec {
        return Err(format!(
            "ヘッダ不一致: actual={hdr:?}, expected={exp_hdr_vec:?}"
        ));
    }
    let exp_rows_vec: Vec<Vec<String>> = exp_rows
        .iter()
        .map(|row| row.iter().map(|x| String::from(*x)).collect())
        .collect();
    if rows != exp_rows_vec {
        return Err(format!(
            "データ行不一致: actual_len={}, expected_len={}",
            rows.len(),
            exp_rows_vec.len()
        ));
    }
    Ok(())
}

fn verify_csv_rfc4180_basic(resp: &FourEnvResponses) -> Result<(), String> {
    expect_parsed_csv(
        resp,
        Some(&["id", "name", "memo"]),
        &[
            &["1", "Alice, Bob", "\"hi\"\r\nline2"],
            &["2", "Carol", "plain"],
        ],
    )
}

fn verify_csv_bom_removal(resp: &FourEnvResponses) -> Result<(), String> {
    expect_parsed_csv(resp, Some(&["列A", "列B"]), &[&["値1", "🚀日本語"]])
}

fn verify_csv_empty_none(resp: &FourEnvResponses) -> Result<(), String> {
    expect_parsed_csv(resp, None, &[])
}

fn verify_csv_short_non_bom(resp: &FourEnvResponses) -> Result<(), String> {
    expect_parsed_csv(resp, Some(&["ab"]), &[&["12"]])
}

fn verify_csv_cr_lf_empty_line(resp: &FourEnvResponses) -> Result<(), String> {
    expect_parsed_csv(
        resp,
        Some(&["h1", "h2"]),
        &[&["a", "b"], &[""], &["c\r\nd", "e"]],
    )
}

fn verify_csv_trailing_newline(resp: &FourEnvResponses) -> Result<(), String> {
    expect_parsed_csv(resp, Some(&["a", "b"]), &[&["1", "2"]])
}

fn verify_csv_trim_whitespace(resp: &FourEnvResponses) -> Result<(), String> {
    expect_parsed_csv(resp, None, &[&["a", "  b  "], &["1", "2"]])
}

fn verify_csv_tsv_parse(resp: &FourEnvResponses) -> Result<(), String> {
    expect_parsed_csv(resp, None, &[&["k1", "v1"], &["k2", "v\t2"]])
}

fn verify_csv_chunked_1byte(resp: &FourEnvResponses) -> Result<(), String> {
    expect_parsed_csv(
        resp,
        Some(&["名前", "メモ"]),
        &[&["太郎", "\"こんにちは\"\r\n🚀"]],
    )
}

fn verify_csv_4096_boundary(resp: &FourEnvResponses) -> Result<(), String> {
    let long_a = "A".repeat(4500);
    let long_b = "あ".repeat(1500);
    let out = check_dotrs_three_eq_ok(resp)?;
    let (hdr, rows) = decode_parsed_csv(&out.payload)?;
    if hdr != Some(vec![String::from("c1"), String::from("c2")]) {
        return Err(String::from("4096B テストのヘッダが不一致です"));
    }
    let Some(first) = rows.first() else {
        return Err(String::from("4096B テストのデータ行が不足しています"));
    };
    if rows.len() != 1 || first.first() != Some(&long_a) || first.get(1) != Some(&long_b) {
        return Err(String::from("4096B 境界の長フィールド内容が不一致です"));
    }
    Ok(())
}

fn verify_csv_record_ops(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let initial_empty = r.read_bool()?;
    let cleared_empty = r.read_bool()?;
    let cursor_pos = r.read_u64()?;
    let hdr = r.read_string_array()?;
    let count = r.read_u32()? as usize;
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        let len = r.read_u32()?;
        let empty = r.read_bool()?;
        let first = r.read_string()?;
        let by_name = r.read_string()?;
        let flags = r.read_bool()?;
        let slice_ok = r.read_bool()?;
        rows.push((len, empty, first, by_name, flags, slice_ok));
    }
    r.ensure_exhausted()?;

    if !initial_empty || !cleared_empty {
        return Err(String::from("CsvRecord の初期空/clear 状態が不正です"));
    }
    if cursor_pos != "id,name,role\n10,Alice,admin\n20,Bob,user\n".len() as u64 {
        return Err(format!("Cursor 位置が不一致です: {cursor_pos}"));
    }
    if hdr
        != vec![
            String::from("id"),
            String::from("name"),
            String::from("role"),
        ]
    {
        return Err(String::from("ヘッダ配列が不一致です"));
    }
    let expected = [
        (3u32, false, "10", "Alice", true, true),
        (3u32, false, "20", "Bob", true, true),
    ];
    if rows.len() != expected.len() {
        return Err(String::from("RecordOps 行数が不一致です"));
    }
    for (idx, exp) in expected.iter().enumerate() {
        let Some(act) = rows.get(idx) else {
            return Err(String::from("RecordOps 行取得失敗"));
        };
        if act.0 != exp.0
            || act.1 != exp.1
            || act.2 != exp.2
            || act.3 != exp.3
            || act.4 != exp.4
            || act.5 != exp.5
        {
            return Err(format!("RecordOps 行 {idx} が不一致です"));
        }
    }
    Ok(())
}

fn verify_csv_err_unclosed_quote(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "UnexpectedEofInQuote|rec=2|")
}

fn verify_csv_err_invalid_quote(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "InvalidQuote|rec=2|line=2")
}

fn verify_csv_err_col_mismatch_3_2(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "ColumnCountMismatch(3,2)|rec=2|line=2")
}

fn verify_csv_err_col_mismatch_2_3(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "ColumnCountMismatch(2,3)|rec=2|line=2")
}

fn verify_csv_err_invalid_utf8(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "InvalidUtf8|rec=2|line=2")
}

fn verify_csv_err_io_invalid_data(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "Io(InvalidData)|")
}

fn decode_written_bytes(payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut r = PayloadReader::new(payload);
    let b = r.read_bytes()?.to_vec();
    r.ensure_exhausted()?;
    Ok(b)
}

fn verify_csv_writer_auto_quote(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let bytes = decode_written_bytes(&out.payload)?;
    let expected = concat!(
        "id,note\r\n",
        "1,\"a,b\"\r\n",
        "2,\"x\"\"y\"\r\n",
        "3,\"l1\nl2\"\r\n",
        "4,\" lead\"\r\n",
        "5,\"trail \"\r\n",
        "6,\"\ttab\"\r\n",
        "7,plain\r\n"
    )
    .as_bytes();
    if bytes != expected {
        return Err(format!(
            "CsvWriter 自動クォート出力不一致: actual={}",
            String::from_utf8_lossy(&bytes)
        ));
    }
    Ok(())
}

fn verify_csv_writer_bom_lf(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let bytes = decode_written_bytes(&out.payload)?;
    let mut expected = vec![0xEF, 0xBB, 0xBF];
    expected.extend_from_slice("k,v\nA,日本語\n".as_bytes());
    if bytes != expected {
        return Err(String::from("CsvWriter BOM + LF 出力が不一致です"));
    }
    Ok(())
}

fn verify_csv_writer_empty(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let bytes = decode_written_bytes(&out.payload)?;
    if !bytes.is_empty() {
        return Err(format!(
            "空出力を期待しましたが {} bytes 出力されました",
            bytes.len()
        ));
    }
    Ok(())
}

fn verify_csv_writer_tsv_empty_rec(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let bytes = decode_written_bytes(&out.payload)?;
    if bytes != b"\nk\t\"v\tw\"\n" {
        return Err(String::from("CsvWriter TSV + 空レコード出力が不一致です"));
    }
    Ok(())
}

fn verify_csv_writer_io_err(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "Io(WriteZero)|rec=1|line=0")
}

fn verify_csv_roundtrip_complex(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let raw = r.read_bytes()?;
    let hdr = r.read_option(|pr| pr.read_string_array())?;
    let rows = r.read_array(|pr| pr.read_string_array())?;
    r.ensure_exhausted()?;

    if !raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(String::from("往復出力先頭に UTF-8 BOM がありません"));
    }
    let long_field = "X".repeat(4500);
    if hdr != Some(vec![String::from("col1"), String::from("col2")]) {
        return Err(String::from("往復ヘッダが不一致です"));
    }
    let exp_rows = vec![
        vec![
            String::from("  lead & trail\t"),
            String::from("a,\"b\"\r\nc"),
        ],
        vec![long_field, String::from("🚀日本語\n改行")],
        vec![String::from(""), String::from("")],
    ];
    if rows != exp_rows {
        return Err(String::from("往復後のレコード内容が元の入力と不一致です"));
    }
    Ok(())
}

fn verify_csv_error_inspect(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let sample_kind_ok = r.read_bool()?;
    let sample_rec = r.read_u32()?;
    let sample_line = r.read_u32()?;
    let sample_display = r.read_string()?;
    let io_kind_ok = r.read_bool()?;
    let io_rec = r.read_u32()?;
    let io_line = r.read_u32()?;
    let opts_ok = r.read_bool()?;
    let rec_ok = r.read_bool()?;
    r.ensure_exhausted()?;

    if !sample_kind_ok
        || sample_rec != 4
        || sample_line != 5
        || !sample_display.contains("record 4, line 5")
        || !io_kind_ok
        || io_rec != 0
        || io_line != 0
        || !opts_ok
        || !rec_ok
    {
        return Err(format!(
            "CsvError/CsvOptions/CsvRecord 検査結果が不正です: display={sample_display}"
        ));
    }
    Ok(())
}
