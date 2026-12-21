use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::Cursor;
use dotrs::System::Text::Json::{
    JsonObject, JsonOptions, JsonSerializer, JsonValue, JsonValueKind, JsonWriter,
};
use dotrs::impl_json_struct;

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Text.Json.JsonSerializer.ParseValue",
        handle_parse_value,
    );
    reg.register(
        "System.Text.Json.JsonSerializer.ParseWithOptions",
        handle_parse_with_options,
    );
    reg.register(
        "System.Text.Json.JsonSerializer.ParseBytes",
        handle_parse_bytes,
    );
    reg.register(
        "System.Text.Json.JsonSerializer.SerializePrimitives",
        handle_serialize_primitives,
    );
    reg.register(
        "System.Text.Json.JsonSerializer.SerializeFormat",
        handle_serialize_format,
    );
    reg.register(
        "System.Text.Json.JsonSerializer.DeserializeStruct",
        handle_deserialize_struct,
    );
    reg.register(
        "System.Text.Json.JsonSerializer.DuplicateKeys",
        handle_duplicate_keys,
    );
    reg.register(
        "System.Text.Json.JsonSerializer.ReaderBom",
        handle_reader_bom,
    );
    reg.register(
        "System.Text.Json.JsonValue.NumberPrecision",
        handle_number_precision,
    );
    reg.register(
        "System.Text.Json.JsonValue.KindClassification",
        handle_kind_classification,
    );
    reg.register("System.Text.Json.JsonValue.SafeIndex", handle_safe_index);
    reg.register(
        "System.Text.Json.JsonObject.OrderAndMutation",
        handle_object_order_and_mutation,
    );
    reg.register(
        "System.Text.Json.JsonWriter.WriteDocument",
        handle_writer_write_document,
    );
    reg.register(
        "System.Text.Json.JsonWriter.RejectNonFinite",
        handle_writer_reject_non_finite,
    );
    reg.register(
        "System.Text.Json.JsonWriter.ControlEscapes",
        handle_writer_control_escapes,
    );
}

struct FormatSampleModel {
    name: String,
    note: Option<String>,
    tags: Vec<String>,
    extra: Option<i32>,
}

impl_json_struct!(FormatSampleModel {
    name: String,
    note: Option<String>,
    tags: Vec<String>,
    extra: Option<i32>,
});

struct ConfigSampleModel {
    host: String,
    port: u16,
    enabled: bool,
    note: Option<String>,
}

impl_json_struct!(ConfigSampleModel {
    host: String,
    port: u16,
    enabled: bool,
    note: Option<String>,
});

pub(super) fn write_normalized_value(w: &mut PayloadWriter, val: &JsonValue) {
    match val {
        JsonValue::Null => w.write_u8(0),
        JsonValue::Bool(b) => {
            w.write_u8(1);
            w.write_bool(*b);
        }
        JsonValue::Number(n) => {
            if let Some(u) = n.as_u64() {
                w.write_u8(2);
                w.write_u64(u);
            } else if let Some(i) = n.as_i64() {
                w.write_u8(3);
                w.write_i64(i);
            } else {
                w.write_u8(4);
                w.write_f64(n.as_f64());
            }
        }
        JsonValue::String(s) => {
            w.write_u8(5);
            w.write_str(s);
        }
        JsonValue::Array(arr) => {
            w.write_u8(6);
            w.write_u32(u32::try_from(arr.len()).unwrap_or(u32::MAX));
            for item in arr {
                write_normalized_value(w, item);
            }
        }
        JsonValue::Object(obj) => {
            w.write_u8(7);
            w.write_u32(u32::try_from(obj.len()).unwrap_or(u32::MAX));
            for (k, v) in obj.iter() {
                w.write_str(k);
                write_normalized_value(w, v);
            }
        }
    }
}

fn handle_parse_value(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let json = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match JsonValue::parse(json) {
        Ok(val) => RpcOutcome::ok_with(|w| write_normalized_value(w, &val)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_parse_with_options(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let json = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let allow_comments = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let allow_trailing_commas = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_depth = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let opts = JsonOptions::new()
        .with_allow_comments(allow_comments)
        .with_allow_trailing_commas(allow_trailing_commas)
        .with_max_depth(max_depth);

    match JsonValue::parse_with_options(json, &opts) {
        Ok(val) => RpcOutcome::ok_with(|w| write_normalized_value(w, &val)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_parse_bytes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match JsonValue::parse_bytes(bytes) {
        Ok(val) => RpcOutcome::ok_with(|w| write_normalized_value(w, &val)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_serialize_primitives(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let bool_val = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let i64_val = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let u64_val = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let f64_val = match reader.read_f64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let str_val = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match kind {
        0 => JsonSerializer::serialize(&bool_val),
        1 => JsonSerializer::serialize(&i64_val),
        2 => JsonSerializer::serialize(&u64_val),
        3 => JsonSerializer::serialize(&f64_val),
        4 => JsonSerializer::serialize(str_val),
        _ => return RpcOutcome::expected_error("未知のプリミティブ種別です"),
    };

    match res {
        Ok(encoded) => RpcOutcome::ok_with(|w| w.write_str(&encoded)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_serialize_format(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pretty = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ignore_null = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let name = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let opt_note = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let tags = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let opt_num = match reader.read_option(|r| r.read_i32()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let model = FormatSampleModel {
        name,
        note: opt_note,
        tags,
        extra: opt_num,
    };
    let opts = JsonOptions::new()
        .with_write_indented(pretty)
        .with_ignore_null_fields(ignore_null);

    match JsonSerializer::serialize_with_options(&model, &opts) {
        Ok(encoded) => RpcOutcome::ok_with(|w| w.write_str(&encoded)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_deserialize_struct(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let json = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let case_insensitive = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let allow_comments = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let allow_trailing_commas = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let opts = JsonOptions::new()
        .with_property_name_case_insensitive(case_insensitive)
        .with_allow_comments(allow_comments)
        .with_allow_trailing_commas(allow_trailing_commas);

    match JsonSerializer::deserialize_with_options::<ConfigSampleModel>(json, &opts) {
        Ok(model) => RpcOutcome::ok_with(|w| {
            w.write_str(&model.host);
            w.write_u16(model.port);
            w.write_bool(model.enabled);
            w.write_option(model.note.as_ref(), |pw, s| pw.write_str(s.as_str()));
        }),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_duplicate_keys(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let json = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let val = match JsonValue::parse(json) {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
    };
    let Some(obj) = val.as_object() else {
        return RpcOutcome::expected_error("オブジェクトではありません");
    };
    let Some(a_val) = obj.get("a").and_then(JsonValue::as_i64) else {
        return RpcOutcome::expected_error("キー 'a' が整数として取得できません");
    };
    let Some(b_val) = obj.get("b").and_then(JsonValue::as_i64) else {
        return RpcOutcome::expected_error("キー 'b' が整数として取得できません");
    };

    RpcOutcome::ok_with(|w| {
        w.write_u32(u32::try_from(obj.len()).unwrap_or(u32::MAX));
        w.write_i64(a_val);
        w.write_i64(b_val);
    })
}

fn handle_reader_bom(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let with_options = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut cursor = Cursor::new(bytes);
    let res = if with_options {
        JsonSerializer::deserialize_from_reader_with_options::<JsonValue, _>(
            &mut cursor,
            &JsonOptions::new(),
        )
    } else {
        JsonSerializer::deserialize_from_reader::<JsonValue, _>(&mut cursor)
    };

    match res {
        Ok(val) => RpcOutcome::ok_with(|w| write_normalized_value(w, &val)),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_number_precision(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let json = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let val = match JsonValue::parse(json) {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
    };
    let Some(f_val) = val.as_f64() else {
        return RpcOutcome::expected_error("数値ではありません");
    };
    let i_opt = val.as_i64();
    let u_opt = val.as_u64();

    RpcOutcome::ok_with(|w| {
        w.write_bool(i_opt.is_some());
        w.write_i64(i_opt.unwrap_or(0));
        w.write_bool(u_opt.is_some());
        w.write_u64(u_opt.unwrap_or(0));
        w.write_f64(f_val);
    })
}

fn handle_kind_classification(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let json = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let val = match JsonValue::parse(json) {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
    };
    let kind_str = match val.kind() {
        JsonValueKind::Null => "Null",
        JsonValueKind::Bool => "Bool",
        JsonValueKind::Number => "Number",
        JsonValueKind::String => "String",
        JsonValueKind::Array => "Array",
        JsonValueKind::Object => "Object",
    };

    RpcOutcome::ok_with(|w| w.write_str(kind_str))
}

fn handle_safe_index(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let json = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key1 = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key2 = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let idx = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let val = match JsonValue::parse(json) {
        Ok(v) => v,
        Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
    };

    let target: &JsonValue = match op {
        0 => core::ops::Index::index(&val, key1),
        1 => core::ops::Index::index(&val, idx),
        2 => {
            let v1 = core::ops::Index::index(&val, key1);
            let v2 = core::ops::Index::index(v1, key2);
            core::ops::Index::index(v2, idx)
        }
        _ => return RpcOutcome::expected_error("未知のインデックス操作です"),
    };

    let is_null = target.is_null();
    let i64_val = target.as_i64();

    RpcOutcome::ok_with(|w| {
        w.write_bool(is_null);
        w.write_option(i64_val.as_ref(), |pw, v| pw.write_i64(*v));
    })
}

fn handle_object_order_and_mutation(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut obj = JsonObject::new();
    let _ = obj.insert("third", 3i64);
    let _ = obj.insert("first", 1i64);
    let _ = obj.insert("second", 2i64);
    let _ = obj.insert("first", 100i64);
    let _ = obj.remove("third");
    let _ = obj.insert("fourth", 4i64);

    let mut keys: Vec<String> = Vec::with_capacity(obj.len());
    let mut vals: Vec<i64> = Vec::with_capacity(obj.len());
    for (k, v) in obj.iter() {
        keys.push(k.clone());
        vals.push(v.as_i64().unwrap_or(0));
    }

    let json_text = match JsonSerializer::serialize(&obj) {
        Ok(s) => s,
        Err(err) => return RpcOutcome::expected_error(&format!("{err}")),
    };

    RpcOutcome::ok_with(|w| {
        w.write_u32(u32::try_from(obj.len()).unwrap_or(u32::MAX));
        w.write_string_array(&keys);
        w.write_array(&vals, |pw, v| pw.write_i64(*v));
        w.write_str(&json_text);
    })
}

fn handle_writer_write_document(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pretty = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let case_id = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut writer = JsonWriter::new(pretty);
    let res: Result<(), String> = match case_id {
        0 => {
            writer.begin_object();
            let empty_arr: Vec<i32> = Vec::new();
            let empty_obj = JsonObject::new();
            writer
                .write_object_field("arr", &empty_arr)
                .and_then(|()| writer.write_object_field("obj", &empty_obj))
                .map(|()| writer.end_object())
                .map_err(|e| format!("{e}"))
        }
        1 => {
            writer.begin_object();
            let items = vec![1i64, 2i64];
            let empty_arr: Vec<i32> = Vec::new();
            let empty_obj = JsonObject::new();
            writer
                .write_object_field("name", &"dotrs")
                .and_then(|()| writer.write_object_field("count", &42i64))
                .and_then(|()| writer.write_object_field("neg", &-7i64))
                .and_then(|()| writer.write_object_field("u64max", &u64::MAX))
                .and_then(|()| writer.write_object_field("i64min", &i64::MIN))
                .and_then(|()| writer.write_object_field("flag", &true))
                .and_then(|()| writer.write_object_field("none", &JsonValue::Null))
                .and_then(|()| writer.write_object_field("items", &items))
                .and_then(|()| writer.write_object_field("empty_arr", &empty_arr))
                .and_then(|()| writer.write_object_field("empty_obj", &empty_obj))
                .map(|()| writer.end_object())
                .map_err(|e| format!("{e}"))
        }
        2 => {
            writer.begin_object();
            writer
                .write_object_field(
                    "text",
                    &"quote\"backslash\\line\ncr\rtab\tslash/日本語テスト",
                )
                .map(|()| writer.end_object())
                .map_err(|e| format!("{e}"))
        }
        3 => {
            writer.begin_object();
            writer
                .write_object_field("emoji", &"🚀")
                .map(|()| writer.end_object())
                .map_err(|e| format!("{e}"))
        }
        _ => Err(String::from("未知の case_id です")),
    };

    match res {
        Ok(()) => {
            let bytes = writer.into_bytes();
            RpcOutcome::ok_with(|w| w.write_bytes(&bytes))
        }
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

fn handle_writer_reject_non_finite(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let val = match kind {
        0 => f64::NAN,
        1 => f64::INFINITY,
        2 => f64::NEG_INFINITY,
        _ => return RpcOutcome::expected_error("未知の種別です"),
    };

    let mut writer = JsonWriter::new(false);
    match writer.write_f64(val) {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bytes(&writer.into_bytes())),
        Err(err) => RpcOutcome::expected_error(&format!("{err}")),
    }
}

fn handle_writer_control_escapes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut writer = JsonWriter::new(false);
    writer.write_str(text);
    let out = writer.into_string();
    RpcOutcome::ok_with(|w| w.write_str(&out))
}
