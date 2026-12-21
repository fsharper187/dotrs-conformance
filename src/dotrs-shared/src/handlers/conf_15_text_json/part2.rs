use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Collections::{Dictionary, HashSet, OrderedDictionary};
use dotrs::System::IO::{Cursor, IoError, IoErrorKind, IoResult, Path, PathBuf, Read, Write};
use dotrs::System::Text::Json::{
    JsonDeserialize, JsonError, JsonErrorKind, JsonObject, JsonOptions, JsonResult, JsonSerialize,
    JsonSerializer, JsonValue, extract_object_field, extract_object_field_or_else,
    extract_object_field_with_options,
};
use dotrs::System::Threading::block_on;
use dotrs::System::{
    DateOnly, Guid, JstDateTime, OffsetDateTime, SemVer, TimeOnly, TimeSpan, UtcDateTime, Version,
};
use dotrs::json;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Text.Json.JsonSerializer.StreamAndAsync",
        handle_stream_and_async,
    );
    reg.register(
        "System.Text.Json.JsonTraits.BuiltinsRoundTrip",
        handle_builtins_roundtrip,
    );
    reg.register(
        "System.Text.Json.JsonTraits.HelpersAndErrors",
        handle_helpers_and_errors,
    );
    reg.register(
        "System.Text.Json.JsonError.Inspect",
        handle_json_error_inspect,
    );
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> IoResult<usize> {
        Err(IoError::new(IoErrorKind::BrokenPipe, "書込失敗テスト"))
    }

    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

struct FailingReader;

impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> IoResult<usize> {
        Err(IoError::new(IoErrorKind::Other, "読取失敗テスト"))
    }
}

pub(super) fn check(cond: bool, msg: &str) -> Result<(), String> {
    if cond { Ok(()) } else { Err(String::from(msg)) }
}

fn handle_stream_and_async(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = (|| {
        // serialize_to_vec / deserialize_bytes
        let pair = (String::from("dotrs"), true);
        let vec_bytes = JsonSerializer::serialize_to_vec(&pair).map_err(|e| format!("{e}"))?;
        check(vec_bytes == br#"["dotrs",true]"#, "serialize_to_vec 不一致")?;
        let dec_pair: (String, bool) =
            JsonSerializer::deserialize_bytes(&vec_bytes).map_err(|e| format!("{e}"))?;
        check(dec_pair == pair, "deserialize_bytes 往復不一致")?;

        // serialize_to_writer / serialize_to_writer_with_options
        let mut dict: OrderedDictionary<String, Option<i32>> = OrderedDictionary::new();
        let _ = dict.insert(String::from("a"), Some(1));
        let _ = dict.insert(String::from("b"), None);
        let mut cur = Cursor::new(Vec::new());
        JsonSerializer::serialize_to_writer(&mut cur, &dict).map_err(|e| format!("{e}"))?;
        check(
            cur.into_inner() == br#"{"a":1,"b":null}"#,
            "serialize_to_writer 不一致",
        )?;

        let ignore_opts = JsonOptions::new().with_ignore_null_fields(true);
        let mut out_vec = Vec::new();
        JsonSerializer::serialize_to_writer_with_options(&mut out_vec, &dict, &ignore_opts)
            .map_err(|e| format!("{e}"))?;
        check(
            out_vec == br#"{"a":1}"#,
            "serialize_to_writer_with_options 不一致",
        )?;

        // write_line / write_line_with_options（pretty 指定でも 1 行強制）
        let mut ndjson = Vec::new();
        JsonSerializer::write_line(&mut ndjson, &(1u32, "one")).map_err(|e| format!("{e}"))?;
        let mut obj = JsonObject::new();
        let _ = obj.insert("k", 2);
        let _ = obj.insert("drop", JsonValue::Null);
        let pretty_ignore = JsonOptions::pretty().with_ignore_null_fields(true);
        JsonSerializer::write_line_with_options(&mut ndjson, &obj, &pretty_ignore)
            .map_err(|e| format!("{e}"))?;
        check(
            ndjson == b"[1,\"one\"]\n{\"k\":2}\n",
            "write_line / write_line_with_options 不一致",
        )?;

        // 非同期 serialize / deserialize / write_line
        let async_ok: JsonResult<bool> = block_on(async {
            let mut a_out = Vec::new();
            let arr = vec![10u32, 20u32];
            JsonSerializer::serialize_to_writer_async(&mut a_out, &arr).await?;
            let mut a_cur = Cursor::new(a_out);
            let dec_arr: Vec<u32> =
                JsonSerializer::deserialize_from_reader_async(&mut a_cur).await?;

            let mut p_out = Vec::new();
            JsonSerializer::serialize_to_writer_with_options_async(
                &mut p_out,
                &obj,
                &pretty_ignore,
            )
            .await?;
            let bom_payload = "\u{FEFF}// comment\n[\"x\", \"y\",]";
            let mut bom_cur = Cursor::new(bom_payload.as_bytes());
            let jsonc_opts = JsonOptions::new()
                .with_allow_comments(true)
                .with_allow_trailing_commas(true);
            let dec_tags: Vec<String> = JsonSerializer::deserialize_from_reader_with_options_async(
                &mut bom_cur,
                &jsonc_opts,
            )
            .await?;

            let mut line_out = Vec::new();
            JsonSerializer::write_line_async(&mut line_out, &json!({"a": 1})).await?;
            JsonSerializer::write_line_with_options_async(&mut line_out, &obj, &pretty_ignore)
                .await?;

            Ok(dec_arr == vec![10u32, 20u32]
                && p_out == b"{\n  \"k\": 2\n}"
                && dec_tags == vec![String::from("x"), String::from("y")]
                && line_out == b"{\"a\":1}\n{\"k\":2}\n")
        });
        check(
            async_ok.map_err(|e| format!("{e}"))?,
            "非同期 I/O 往復不一致",
        )?;

        // IoError 伝播確認
        let w_err = JsonSerializer::serialize_to_writer(&mut FailingWriter, &123i32);
        check(
            matches!(w_err, Err(ref e) if matches!(e.kind(), JsonErrorKind::Io(_))),
            "Writer IoError 伝播失敗",
        )?;
        let r_err = JsonSerializer::deserialize_from_reader::<JsonValue, _>(&mut FailingReader);
        check(
            matches!(r_err, Err(ref e) if matches!(e.kind(), JsonErrorKind::Io(_))),
            "Reader IoError 伝播失敗",
        )?;

        Ok(())
    })();

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

fn roundtrip_eq<T>(val: &T) -> Result<(), String>
where
    T: JsonSerialize + JsonDeserialize + PartialEq,
{
    let encoded = JsonSerializer::serialize(val).map_err(|e| format!("直列化失敗: {e}"))?;
    let decoded: T = JsonSerializer::deserialize(&encoded).map_err(|e| format!("復元失敗: {e}"))?;
    if &decoded == val {
        Ok(())
    } else {
        Err(format!("往復値が不一致: {encoded}"))
    }
}

fn handle_builtins_roundtrip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = (|| {
        roundtrip_eq(&true)?;
        roundtrip_eq(&'あ')?;
        roundtrip_eq(&i8::MIN)?;
        roundtrip_eq(&i16::MIN)?;
        roundtrip_eq(&i32::MIN)?;
        roundtrip_eq(&i64::MIN)?;
        roundtrip_eq(&isize::MIN)?;
        roundtrip_eq(&u8::MAX)?;
        roundtrip_eq(&u16::MAX)?;
        roundtrip_eq(&u32::MAX)?;
        roundtrip_eq(&u64::MAX)?;
        roundtrip_eq(&usize::MAX)?;
        roundtrip_eq(&12.5f32)?;
        roundtrip_eq(&-0.125f64)?;
        roundtrip_eq(&String::from("UTF-8🚀日本語"))?;
        roundtrip_eq(&Box::new(42i32))?;
        roundtrip_eq(&Arc::new(String::from("arc")))?;

        let mut deq = VecDeque::new();
        deq.push_back(1i32);
        deq.push_back(2i32);
        roundtrip_eq(&deq)?;

        let mut bset = BTreeSet::new();
        let _ = bset.insert(10i32);
        let _ = bset.insert(20i32);
        roundtrip_eq(&bset)?;

        let mut hset = HashSet::new();
        let _ = hset.insert(3i32);
        let _ = hset.insert(7i32);
        let hset_json = JsonSerializer::serialize(&hset).map_err(|e| format!("{e}"))?;
        let hset_dec: HashSet<i32> =
            JsonSerializer::deserialize(&hset_json).map_err(|e| format!("{e}"))?;
        check(
            hset_dec.len() == 2 && hset_dec.contains(&3) && hset_dec.contains(&7),
            "HashSet 往復不一致",
        )?;

        let mut bmap = BTreeMap::new();
        let _ = bmap.insert(String::from("a"), 1i32);
        let _ = bmap.insert(String::from("b"), 2i32);
        roundtrip_eq(&bmap)?;

        let mut dict = Dictionary::new();
        let _ = dict.insert(String::from("k1"), 100i32);
        let _ = dict.insert(String::from("k2"), 200i32);
        let dict_json = JsonSerializer::serialize(&dict).map_err(|e| format!("{e}"))?;
        let dict_dec: Dictionary<String, i32> =
            JsonSerializer::deserialize(&dict_json).map_err(|e| format!("{e}"))?;
        check(
            dict_dec.get("k1") == Some(&100) && dict_dec.get("k2") == Some(&200),
            "Dictionary 往復不一致",
        )?;

        let mut odict = OrderedDictionary::new();
        let _ = odict.insert(String::from("second"), 2i32);
        let _ = odict.insert(String::from("first"), 1i32);
        roundtrip_eq(&odict)?;
        let odict_json = JsonSerializer::serialize(&odict).map_err(|e| format!("{e}"))?;
        check(
            odict_json == r#"{"second":2,"first":1}"#,
            "OrderedDictionary 順序不一致",
        )?;

        roundtrip_eq(&(1i32, String::from("two")))?;
        roundtrip_eq(&(1i32, true, String::from("three")))?;
        roundtrip_eq(&(1i32, 2u64, false, String::from("four")))?;

        // 識別子・日時・期間・バージョン・パス
        let guid = JsonSerializer::deserialize::<Guid>(r#""01234567-89ab-cdef-0123-456789abcdef""#)
            .map_err(|e| format!("{e}"))?;
        roundtrip_eq(&guid)?;
        let utc = JsonSerializer::deserialize::<UtcDateTime>(r#""2026-03-15T12:34:56Z""#)
            .map_err(|e| format!("{e}"))?;
        roundtrip_eq(&utc)?;
        let date_only = JsonSerializer::deserialize::<DateOnly>(r#""2026-03-15""#)
            .map_err(|e| format!("{e}"))?;
        roundtrip_eq(&date_only)?;
        let time_only =
            JsonSerializer::deserialize::<TimeOnly>(r#""12:34:56""#).map_err(|e| format!("{e}"))?;
        roundtrip_eq(&time_only)?;
        let jst = JsonSerializer::deserialize::<JstDateTime>(r#""2026-03-15 21:00:00""#)
            .map_err(|e| format!("{e}"))?;
        roundtrip_eq(&jst)?;
        let offset =
            JsonSerializer::deserialize::<OffsetDateTime>(r#""2026-03-15T21:00:00+09:00""#)
                .map_err(|e| format!("{e}"))?;
        roundtrip_eq(&offset)?;
        let ts =
            JsonSerializer::deserialize::<TimeSpan>(r#""01:02:03""#).map_err(|e| format!("{e}"))?;
        roundtrip_eq(&ts)?;
        let ver =
            JsonSerializer::deserialize::<Version>(r#""1.2.3.4""#).map_err(|e| format!("{e}"))?;
        roundtrip_eq(&ver)?;
        let semver = JsonSerializer::deserialize::<SemVer>(r#""1.2.3-alpha.1+build.9""#)
            .map_err(|e| format!("{e}"))?;
        roundtrip_eq(&semver)?;
        let pbuf = PathBuf::from("dir/sub/file.json");
        roundtrip_eq(&pbuf)?;

        let path_ref = Path::new("folder/item.txt");
        let path_json = JsonSerializer::serialize(&path_ref).map_err(|e| format!("{e}"))?;
        check(
            path_json == r#""folder/item.txt""#,
            "Path<'_> シリアライズ不一致",
        )?;

        let fixed_arr: [i32; 3] = [7, 8, 9];
        let fixed_json = JsonSerializer::serialize(&fixed_arr).map_err(|e| format!("{e}"))?;
        check(fixed_json == "[7,8,9]", "固定長配列シリアライズ不一致")?;

        Ok(())
    })();

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

fn handle_helpers_and_errors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = (|| {
        // is_json_null / to_json_value / missing_field_value
        let none_opt: Option<i32> = None;
        let some_opt: Option<i32> = Some(5);
        let box_null: Box<Option<i32>> = Box::new(None);
        let arc_null: Arc<JsonValue> = Arc::new(JsonValue::Null);
        check(none_opt.is_json_null(), "Option::None is_json_null 失敗")?;
        check(!some_opt.is_json_null(), "Option::Some is_json_null 失敗")?;
        check(
            box_null.is_json_null(),
            "Box<Option::None> is_json_null 失敗",
        )?;
        check(arc_null.is_json_null(), "Arc<Null> is_json_null 失敗")?;
        check(
            <Option<String> as JsonDeserialize>::missing_field_value() == Some(None),
            "Option missing_field_value 失敗",
        )?;
        check(
            <u32 as JsonDeserialize>::missing_field_value().is_none(),
            "u32 missing_field_value 失敗",
        )?;

        let jv = (String::from("k"), 10u32)
            .to_json_value()
            .map_err(|e| format!("{e}"))?;
        check(jv == json!(["k", 10u32]), "to_json_value 不一致")?;

        // extract_object_field*
        let mut obj = JsonObject::new();
        let _ = obj.insert("Port", 8080u16);
        check(
            extract_object_field::<Option<String>>(&obj, "note").map_err(|e| format!("{e}"))?
                == None,
            "extract_object_field Option 不一致",
        )?;
        check(
            matches!(
                extract_object_field::<u16>(&obj, "port"),
                Err(ref e) if *e.kind() == JsonErrorKind::MissingField("port")
            ),
            "extract_object_field 大文字小文字区別 MissingField 失敗",
        )?;
        let ci_opts = JsonOptions::new().with_property_name_case_insensitive(true);
        check(
            extract_object_field_with_options::<u16>(&obj, "port", &ci_opts)
                .map_err(|e| format!("{e}"))?
                == 8080,
            "extract_object_field_with_options case-insensitive 失敗",
        )?;
        check(
            extract_object_field_or_else(&obj, "timeout", &ci_opts, || 5000u32)
                .map_err(|e| format!("{e}"))?
                == 5000,
            "extract_object_field_or_else 既定値失敗",
        )?;

        // 境界エラー群
        check(
            matches!(
                JsonSerializer::deserialize::<char>(r#""""#),
                Err(ref e) if matches!(e.kind(), JsonErrorKind::InvalidValue(_))
            ),
            "空 char 拒否失敗",
        )?;
        check(
            matches!(
                JsonSerializer::deserialize::<char>(r#""ab""#),
                Err(ref e) if matches!(e.kind(), JsonErrorKind::InvalidValue(_))
            ),
            "2文字 char 拒否失敗",
        )?;
        check(
            matches!(
                JsonSerializer::deserialize::<u8>("256"),
                Err(ref e) if matches!(e.kind(), JsonErrorKind::InvalidValue(_))
            ),
            "u8 範囲外 256 拒否失敗",
        )?;
        check(
            matches!(
                JsonSerializer::deserialize::<u8>("-1"),
                Err(ref e)
                    if matches!(
                        e.kind(),
                        JsonErrorKind::InvalidValue(_) | JsonErrorKind::TypeMismatch { .. }
                    )
            ),
            "u8 負数 -1 拒否失敗",
        )?;
        check(
            matches!(
                JsonSerializer::deserialize::<f32>("1e40"),
                Err(ref e) if matches!(e.kind(), JsonErrorKind::InvalidValue(_))
            ),
            "f32 オーバーフロー拒否失敗",
        )?;
        check(
            matches!(
                JsonSerializer::deserialize::<(i32, i32)>("[1,2,3]"),
                Err(ref e) if matches!(e.kind(), JsonErrorKind::InvalidValue(_))
            ),
            "タプル要素数不一致拒否失敗",
        )?;

        Ok(())
    })();

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

fn handle_json_error_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = (|| {
        const BUILT: JsonError = JsonError::new(JsonErrorKind::ExpectedColon, 12, 2, 5);
        check(*BUILT.kind() == JsonErrorKind::ExpectedColon, "kind 不一致")?;
        check(BUILT.offset() == 12, "offset 不一致")?;
        check(BUILT.line() == 2, "line 不一致")?;
        check(BUILT.column() == 5, "column 不一致")?;
        let built_disp = format!("{BUILT}");
        check(
            built_disp.contains("(line 2, column 5)"),
            "Display 行列番号付与不一致",
        )?;

        let sem = JsonError::semantic(JsonErrorKind::NonFiniteNumber);
        check(
            sem.offset() == 0 && sem.line() == 0 && sem.column() == 0,
            "semantic 位置ゼロ不一致",
        )?;
        check(
            !format!("{sem}").contains("(line "),
            "semantic Display に不要な line 付与",
        )?;

        let tm = JsonError::type_mismatch("object");
        let mf = JsonError::missing_field("id");
        let iv = JsonError::invalid_value("range");
        check(
            *tm.kind() == JsonErrorKind::TypeMismatch { expected: "object" }
                && *mf.kind() == JsonErrorKind::MissingField("id")
                && *iv.kind() == JsonErrorKind::InvalidValue("range"),
            "ヘルパーエラーコンストラクタ不一致",
        )?;

        let io_err: JsonError = IoError::new(IoErrorKind::UnexpectedEof, "eof").into();
        check(
            matches!(io_err.kind(), JsonErrorKind::Io(_)),
            "From<IoError> 失敗",
        )?;

        // 構文エラー種別網羅
        check(
            matches!(JsonValue::parse("["), Err(ref e) if *e.kind() == JsonErrorKind::UnexpectedEof),
            "UnexpectedEof 失敗",
        )?;
        check(
            matches!(JsonValue::parse("@"), Err(ref e) if *e.kind() == JsonErrorKind::UnexpectedToken('@')),
            "UnexpectedToken 失敗",
        )?;
        check(
            matches!(JsonValue::parse("\"a\x01b\""), Err(ref e) if *e.kind() == JsonErrorKind::UnexpectedControlChar),
            "UnexpectedControlChar 失敗",
        )?;
        check(
            matches!(JsonValue::parse("{} 1"), Err(ref e) if *e.kind() == JsonErrorKind::TrailingCharacters),
            "TrailingCharacters 失敗",
        )?;
        check(
            matches!(JsonValue::parse("[1,]"), Err(ref e) if *e.kind() == JsonErrorKind::TrailingComma),
            "TrailingComma 失敗",
        )?;
        check(
            matches!(JsonValue::parse("{\"k\" 1}"), Err(ref e) if *e.kind() == JsonErrorKind::ExpectedColon),
            "ExpectedColon 失敗",
        )?;
        check(
            matches!(JsonValue::parse("{1:2}"), Err(ref e) if *e.kind() == JsonErrorKind::ExpectedPropertyName),
            "ExpectedPropertyName 失敗",
        )?;
        check(
            matches!(JsonValue::parse("[1 2]"), Err(ref e) if *e.kind() == JsonErrorKind::ExpectedCommaOrEnd),
            "ExpectedCommaOrEnd 失敗",
        )?;
        check(
            matches!(JsonValue::parse(r#""\x""#), Err(ref e) if *e.kind() == JsonErrorKind::InvalidEscape),
            "InvalidEscape 失敗",
        )?;
        check(
            matches!(JsonValue::parse(r#""\uD800""#), Err(ref e) if *e.kind() == JsonErrorKind::InvalidUnicodeEscape),
            "InvalidUnicodeEscape 失敗",
        )?;
        check(
            matches!(JsonValue::parse("01"), Err(ref e) if *e.kind() == JsonErrorKind::InvalidNumber),
            "InvalidNumber 失敗",
        )?;
        check(
            matches!(JsonValue::parse("1e9999"), Err(ref e) if *e.kind() == JsonErrorKind::NonFiniteNumber),
            "NonFiniteNumber 失敗",
        )?;
        let depth_opts = JsonOptions::new().with_max_depth(1);
        check(
            matches!(JsonValue::parse_with_options("[[]]", &depth_opts), Err(ref e) if *e.kind() == JsonErrorKind::MaxDepthExceeded),
            "MaxDepthExceeded 失敗",
        )?;
        let bad_utf8: &[u8] = &[0xFF, 0xFE];
        check(
            matches!(JsonValue::parse_bytes(bad_utf8), Err(ref e) if *e.kind() == JsonErrorKind::InvalidUtf8),
            "InvalidUtf8 失敗",
        )?;

        // 複数行エラーの line / column 検証
        let multi = "{\n  \"ok\": true,\n  \"bad\": 01\n}";
        let err = JsonValue::parse(multi)
            .err()
            .ok_or_else(|| String::from("エラー期待"))?;
        check(
            err.line() == 3 && err.column() >= 9,
            "複数行エラー行番号/列番号不一致",
        )?;

        Ok(())
    })();

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}
