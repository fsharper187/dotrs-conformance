use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Text::Json::{JsonNumber, JsonObject, JsonOptions, JsonValue, JsonWriter};
use dotrs::json;

use super::part2::check;
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Text.Json.JsonValue.AccessorsAndConversions",
        handle_value_accessors_and_conversions,
    );
    reg.register(
        "System.Text.Json.JsonValue.PointerAndMergePatch",
        handle_pointer_and_merge_patch,
    );
    reg.register(
        "System.Text.Json.JsonNumber.Operations",
        handle_json_number_operations,
    );
    reg.register(
        "System.Text.Json.JsonObject.Operations",
        handle_json_object_operations,
    );
    reg.register(
        "System.Text.Json.JsonWriter.OptionsAndHelpers",
        handle_writer_options_and_helpers,
    );
}

fn handle_value_accessors_and_conversions(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = (|| {
        check(JsonValue::default().is_null(), "Default が Null でない")?;
        check(
            JsonValue::from(f64::NAN).is_null(),
            "From<NAN> が Null でない",
        )?;
        check(
            JsonValue::from(f32::INFINITY).is_null(),
            "From<Inf> が Null でない",
        )?;
        check(
            JsonValue::from(true).is_bool() && JsonValue::from(true).as_bool() == Some(true),
            "bool 判定失敗",
        )?;
        check(
            JsonValue::from(42i32).is_number() && JsonValue::from(42i32).as_i64() == Some(42),
            "number 判定失敗",
        )?;
        check(
            JsonValue::from("abc").is_string() && JsonValue::from("abc").as_str() == Some("abc"),
            "str 判定失敗",
        )?;

        let mut arr_val = json!([10, 20]);
        check(arr_val.is_array(), "is_array 失敗")?;
        check(
            arr_val.get_index(1).and_then(JsonValue::as_i64) == Some(20),
            "get_index 失敗",
        )?;
        check(arr_val.get_index(99).is_none(), "get_index 範囲外失敗")?;
        if let Some(v) = arr_val.as_array_mut() {
            v.push(JsonValue::from(30));
        }
        check(
            arr_val.as_array().map_or(0, <[JsonValue]>::len) == 3,
            "as_array_mut 失敗",
        )?;

        let mut obj_val = json!({"a": 1});
        check(obj_val.is_object(), "is_object 失敗")?;
        check(
            obj_val.get("a").and_then(JsonValue::as_i64) == Some(1),
            "get 失敗",
        )?;
        if let Some(o) = obj_val.as_object_mut() {
            let _ = o.insert("b", 2);
        }
        check(
            obj_val.to_json_string() == r#"{"a":1,"b":2}"#,
            "to_json_string 不一致",
        )?;
        check(format!("{obj_val}") == r#"{"a":1,"b":2}"#, "Display 不一致")?;
        check(
            obj_val.to_string_pretty() == "{\n  \"a\": 1,\n  \"b\": 2\n}",
            "to_string_pretty 不一致",
        )?;

        let opt_none: Option<i32> = None;
        let opt_some: Option<i32> = Some(7);
        check(JsonValue::from(opt_none).is_null(), "From<None> 失敗")?;
        check(
            JsonValue::from(opt_some).as_i64() == Some(7),
            "From<Some> 失敗",
        )?;
        check(
            JsonValue::from((1i32, "x")) == json!([1, "x"]),
            "From<Tuple2> 失敗",
        )?;

        Ok(())
    })();

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

fn handle_pointer_and_merge_patch(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = (|| {
        let mut doc = json!({
            "items": [
                { "name": "alpha" },
                { "name": "beta" }
            ],
            "~/": "slash-tilde",
            "~1": "tilde-one",
            "": "empty-key"
        });

        check(doc.pointer("") == Some(&doc), "pointer ルート不一致")?;
        check(
            doc.pointer("/items/1/name").and_then(JsonValue::as_str) == Some("beta"),
            "pointer 配列参照不一致",
        )?;
        check(
            doc.pointer("/~0~1").and_then(JsonValue::as_str) == Some("slash-tilde"),
            "pointer ~0~1 エスケープ不一致",
        )?;
        check(
            doc.pointer("/~01").and_then(JsonValue::as_str) == Some("tilde-one"),
            "pointer ~01 評価順不一致",
        )?;
        check(
            doc.pointer("/").and_then(JsonValue::as_str) == Some("empty-key"),
            "pointer 空キー不一致",
        )?;
        check(
            doc.pointer("/items/01/name").is_none(),
            "pointer 先頭ゼロ拒否失敗",
        )?;
        check(doc.pointer("/~2").is_none(), "pointer 不正 ~2 拒否失敗")?;
        check(doc.pointer("/~").is_none(), "pointer 末尾単独 ~ 拒否失敗")?;
        check(
            doc.pointer("items/0").is_none(),
            "pointer 先頭スラッシュなし拒否失敗",
        )?;

        if let Some(target) = doc.pointer_mut("/items/0/name") {
            *target = JsonValue::from("updated");
        } else {
            return Err(String::from("pointer_mut 取得失敗"));
        }
        check(
            doc.pointer("/items/0/name").and_then(JsonValue::as_str) == Some("updated"),
            "pointer_mut 書換失敗",
        )?;

        let mut mp = json!({
            "title": "Old",
            "author": {
                "givenName": "Taro",
                "familyName": "Yamada"
            },
            "tags": ["a", "b"]
        });
        let patch = json!({
            "title": "New",
            "author": {
                "familyName": null,
                "country": "JP"
            },
            "tags": ["c"]
        });
        mp.merge_patch(&patch);
        check(
            mp.pointer("/title").and_then(JsonValue::as_str) == Some("New")
                && mp.pointer("/author/givenName").and_then(JsonValue::as_str) == Some("Taro")
                && mp.pointer("/author/familyName").is_none()
                && mp.pointer("/author/country").and_then(JsonValue::as_str) == Some("JP")
                && mp.pointer("/tags") == Some(&json!(["c"])),
            "merge_patch オブジェクト更新不一致",
        )?;

        let mut scalar = json!(123);
        scalar.merge_patch(&json!({"a": 1, "b": null}));
        check(
            scalar == json!({"a": 1}),
            "非オブジェクトへのオブジェクトパッチ失敗",
        )?;
        scalar.merge_patch(&json!([1, 2]));
        check(scalar == json!([1, 2]), "配列パッチ全体置換失敗")?;

        let mut deep_target = json!({});
        let mut deep_patch = json!("leaf");
        for _ in 0..70 {
            let mut o = JsonObject::new();
            let _ = o.insert("n", deep_patch);
            deep_patch = JsonValue::Object(o);
        }
        deep_target.merge_patch(&deep_patch);
        check(
            deep_target.is_object(),
            "深さ上限 merge_patch 安全性確認失敗",
        )?;

        Ok(())
    })();

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

fn handle_json_number_operations(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = (|| {
        const MAX_U64: JsonNumber = JsonNumber::from_u64(u64::MAX);
        const MIN_I64: JsonNumber = JsonNumber::from_i64(i64::MIN);
        const POS_ONE_I: JsonNumber = JsonNumber::from_i64(1);
        const POS_ONE_U: JsonNumber = JsonNumber::from_u64(1);
        const FLT_THREE: Option<JsonNumber> = JsonNumber::from_f64(3.0);
        const FLT_NAN: Option<JsonNumber> = JsonNumber::from_f64(f64::NAN);
        const FLT_INF: Option<JsonNumber> = JsonNumber::from_f64(f64::INFINITY);
        const FLT_NINF: Option<JsonNumber> = JsonNumber::from_f64(f64::NEG_INFINITY);

        check(
            MAX_U64.is_u64() && !MAX_U64.is_i64() && !MAX_U64.is_f64(),
            "u64::MAX 判定失敗",
        )?;
        check(
            MAX_U64.as_u64() == Some(u64::MAX) && MAX_U64.as_i64().is_none(),
            "u64::MAX 取得失敗",
        )?;
        check(
            !MIN_I64.is_u64() && MIN_I64.is_i64() && !MIN_I64.is_f64(),
            "i64::MIN 判定失敗",
        )?;
        check(
            MIN_I64.as_i64() == Some(i64::MIN) && MIN_I64.as_u64().is_none(),
            "i64::MIN 取得失敗",
        )?;
        check(POS_ONE_I == POS_ONE_U, "非負 i64 と u64 の等価性失敗")?;
        check(
            FLT_NAN.is_none() && FLT_INF.is_none() && FLT_NINF.is_none(),
            "非有限 from_f64 失敗",
        )?;

        let f3 = FLT_THREE.ok_or_else(|| String::from("3.0 生成失敗"))?;
        check(f3.is_f64() && !f3.is_i64() && !f3.is_u64(), "f64 判定失敗")?;
        check(
            f3 != JsonNumber::from_i64(3),
            "表現種別を区別する PartialEq 失敗",
        )?;
        check(format!("{f3}") == "3.0", "整数同値 Display .0 補正失敗")?;
        check(JsonNumber::from_i64(25).as_f64() == 25.0, "as_f64 変換失敗")?;

        Ok(())
    })();

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

fn handle_json_object_operations(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = (|| {
        let mut obj = JsonObject::with_capacity(4);
        check(
            obj.is_empty() && obj.len() == 0 && obj.count() == 0,
            "空 JsonObject 判定失敗",
        )?;

        let prev1 = obj.insert("Content-Type", "application/json");
        let _ = obj.insert("remark", JsonValue::Null);
        let prev2 = obj.insert("Content-Type", "text/plain");
        check(prev1.is_none(), "新規 insert 戻り値失敗")?;
        check(
            prev2.as_ref().and_then(JsonValue::as_str) == Some("application/json"),
            "上書き insert 戻り値失敗",
        )?;
        check(obj.len() == 2 && obj.count() == 2, "len/count 不一致")?;
        check(
            obj.contains_key("remark") && !obj.contains_key("missing"),
            "contains_key 失敗",
        )?;
        check(
            obj.get_ignore_case("content-type")
                .and_then(JsonValue::as_str)
                == Some("text/plain"),
            "get_ignore_case 失敗",
        )?;

        let _ = obj.insert("日本語Key", 10);
        check(
            obj.get_ignore_case("日本語key").and_then(JsonValue::as_i64) == Some(10),
            "非ASCII混在キー失敗",
        )?;

        if let Some(v) = obj.get_mut("日本語Key") {
            *v = JsonValue::from(20);
        }
        check(
            core::ops::Index::index(&obj, "日本語Key").as_i64() == Some(20)
                && core::ops::Index::index(&obj, "non_existent").is_null(),
            "JsonObject Index<&str> 失敗",
        )?;

        let mut iter_keys: Vec<String> = Vec::new();
        for (k, _) in &obj {
            iter_keys.push(k.clone());
        }
        check(
            iter_keys
                == vec![
                    String::from("Content-Type"),
                    String::from("remark"),
                    String::from("日本語Key"),
                ],
            "JsonObject 挿入順・上書き位置保持失敗",
        )?;

        for (k, v) in obj.iter_mut() {
            if k == "日本語Key" {
                *v = JsonValue::from(30);
            }
        }
        check(
            obj.get("日本語Key").and_then(JsonValue::as_i64) == Some(30),
            "iter_mut 失敗",
        )?;

        let mut o1 = JsonObject::new();
        let _ = o1.insert("a", 1);
        let _ = o1.insert("b", 2);
        let mut o2 = JsonObject::new();
        let _ = o2.insert("b", 2);
        let _ = o2.insert("a", 1);
        check(o1 == o2, "順序非依存 PartialEq 失敗")?;
        let _ = o2.insert("b", 3);
        check(o1 != o2, "値不一致 PartialEq 失敗")?;

        let owned_count = o1.into_iter().count();
        check(owned_count == 2, "IntoIterator 失敗")?;
        obj.clear();
        check(obj.is_empty(), "clear 失敗")?;

        Ok(())
    })();

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

fn handle_writer_options_and_helpers(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: Result<(), String> = (|| {
        const OPTS: JsonOptions = JsonOptions::pretty().with_ignore_null_fields(true);
        let mut writer = JsonWriter::with_options(&OPTS);
        let opt_none: Option<&str> = None;
        let arr_with_null = vec![Some(1i32), None, Some(3i32)];

        writer.begin_object();
        writer
            .write_object_field("keep", &"yes")
            .map_err(|e| format!("{e}"))?;
        writer
            .write_object_field("drop_opt", &opt_none)
            .map_err(|e| format!("{e}"))?;
        writer
            .write_object_field("drop_val", &JsonValue::Null)
            .map_err(|e| format!("{e}"))?;
        writer
            .write_object_field("arr", &arr_with_null)
            .map_err(|e| format!("{e}"))?;
        writer.end_object();

        let expected = "{\n  \"keep\": \"yes\",\n  \"arr\": [\n    1,\n    null,\n    3\n  ]\n}";
        check(writer.as_str() == expected, "ignore_null_fields 出力不一致")?;
        check(writer.into_string() == expected, "into_string 不一致")?;

        let mut w2 = JsonWriter::new(false);
        w2.begin_array();
        w2.write_array_element(&JsonValue::Null)
            .map_err(|e| format!("{e}"))?;
        w2.write_array_element(&JsonNumber::from_i64(-99))
            .map_err(|e| format!("{e}"))?;
        w2.end_array();
        check(
            w2.into_string() == "[null,-99]",
            "array write_array_element 不一致",
        )?;

        let mut w3 = JsonWriter::new(false);
        w3.write_f64(3.0).map_err(|e| format!("{e}"))?;
        check(
            w3.into_string() == "3.0",
            "write_f64(3.0) フォーマット不一致",
        )?;

        let mut w4 = JsonWriter::new(false);
        w4.write_null();
        w4.write_bool(false);
        w4.write_u64(1u64);
        w4.write_i64(-2i64);
        w4.write_number(&JsonNumber::from_i64(5));
        check(
            w4.into_string() == "nullfalse1-25",
            "プリミティブ直接書込不一致",
        )?;

        let mut w5 = JsonWriter::new(false);
        w5.end_array();
        w5.end_object();
        check(
            w5.into_bytes() == b"]}",
            "空スコープ end_* 非パニック不一致",
        )?;

        Ok(())
    })();

    match res {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_str("ok")),
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}
