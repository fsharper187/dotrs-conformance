use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error as CoreError;
use dotrs::System::{Convert, ConvertError, Guid, Random, UtcDateTime};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `Guid`、`Random`、`Convert` の各ハンドラを登録します。
pub(super) fn register(reg: &mut HandlerRegistry) {
    // System.Guid
    reg.register("System.Guid.Empty", handle_guid_empty);
    reg.register("System.Guid.ParseAndFormat", handle_guid_parse_and_format);
    reg.register(
        "System.Guid.FromStrAndOrder",
        handle_guid_from_str_and_order,
    );
    reg.register("System.Guid.BytesEndianness", handle_guid_bytes_endianness);
    reg.register("System.Guid.CreateV4", handle_guid_create_v4);
    reg.register("System.Guid.CreateV7", handle_guid_create_v7);
    reg.register(
        "System.Guid.CreateV7WithTimestamp",
        handle_guid_create_v7_with_timestamp,
    );

    // System.Random
    reg.register("System.Random.FromSeedSuite", handle_random_from_seed_suite);
    reg.register("System.Random.DefaultAndNew", handle_random_default_and_new);
    reg.register("System.Random.NextI32Range", handle_random_next_i32_range);
    reg.register("System.Random.NextI64Range", handle_random_next_i64_range);
    reg.register("System.Random.TryNext", handle_random_try_next);
    reg.register("System.Random.GetString", handle_random_get_string);
    reg.register("System.Random.FillSecure", handle_random_fill_secure);

    // System.Convert
    reg.register("System.Convert.ToBase64", handle_convert_to_base64);
    reg.register("System.Convert.FromBase64", handle_convert_from_base64);
    reg.register("System.Convert.ToBase64Url", handle_convert_to_base64_url);
    reg.register(
        "System.Convert.FromBase64Url",
        handle_convert_from_base64_url,
    );
    reg.register("System.Convert.ToHex", handle_convert_to_hex);
    reg.register("System.Convert.FromHex", handle_convert_from_hex);
    reg.register("System.Convert.ErrorKinds", handle_convert_error_kinds);
}

fn handle_guid_empty(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let empty = Guid::EMPTY;
    RpcOutcome::ok_with(|w| {
        w.write_str(&empty.to_string());
        w.write_str(&empty.to_string_n());
        w.write_str(&empty.to_string_b());
        w.write_bool(empty.is_empty());
        w.write_u8(empty.version());
        w.write_bytes(&empty.to_bytes());
    })
}

fn handle_guid_parse_and_format(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let Some(parsed) = Guid::try_parse(text) else {
        return RpcOutcome::expected_error("GuidParseError");
    };
    RpcOutcome::ok_with(|w| {
        w.write_str(&parsed.to_string());
        w.write_str(&parsed.to_string_n());
        w.write_str(&parsed.to_string_b());
    })
}

fn handle_guid_from_str_and_order(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let ok_parse = "00112233-4455-6677-8899-aabbccddeeff"
        .parse::<Guid>()
        .is_ok();
    let err_parse = "invalid-guid".parse::<Guid>().is_err();
    let default_empty = Guid::default() == Guid::EMPTY;
    let empty_ts_none = Guid::EMPTY.timestamp_millis_v7().is_none();

    let v4_ts_none = match Guid::create() {
        Ok(g) => g.timestamp_millis_v7().is_none(),
        Err(_) => false,
    };

    let g_small = Guid::from_bytes([0x00; 16]);
    let g_mid = Guid::from_bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ]);
    let g_large = Guid::from_bytes([0xFF; 16]);
    let order_ok = g_small < g_mid && g_mid < g_large && g_mid.as_bytes() == &g_mid.to_bytes();

    RpcOutcome::ok_with(|w| {
        w.write_bool(ok_parse);
        w.write_bool(err_parse);
        w.write_bool(default_empty);
        w.write_bool(empty_ts_none);
        w.write_bool(v4_ts_none);
        w.write_bool(order_ok);
    })
}

fn handle_guid_bytes_endianness(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let _big_endian_mode = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let Some(g) = Guid::try_parse(text) else {
        return RpcOutcome::expected_error("GuidParseError");
    };
    let bytes = g.to_bytes();
    let roundtrip = Guid::from_bytes(bytes);

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&bytes);
        w.write_str(&roundtrip.to_string());
    })
}

fn handle_guid_create_v4(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let g1 = match Guid::create() {
        Ok(g) => g,
        Err(e) => return RpcOutcome::expected_error(&format!("Guid::create 失敗: {e}")),
    };
    let g2 = match Guid::create() {
        Ok(g) => g,
        Err(e) => return RpcOutcome::expected_error(&format!("Guid::create 失敗: {e}")),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bytes(g1.as_bytes());
        w.write_bytes(g2.as_bytes());
        w.write_u8(g1.version());
        w.write_u8(g2.version());
        w.write_bool(g1.is_empty());
        w.write_bool(g1 != g2);
    })
}

fn handle_guid_create_v7(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut ids = Vec::with_capacity(8);
    for _ in 0..8 {
        match Guid::create_v7() {
            Ok(g) => ids.push(g),
            Err(e) => return RpcOutcome::expected_error(&format!("Guid::create_v7 失敗: {e}")),
        }
    }

    let mut all_v7 = true;
    let mut all_variant = true;
    let mut all_has_ts = true;
    for g in &ids {
        if g.version() != 7 {
            all_v7 = false;
        }
        let var_bits = g.as_bytes().get(8).copied().unwrap_or(0) >> 6;
        if var_bits != 0b10 {
            all_variant = false;
        }
        if g.timestamp_millis_v7().is_none() {
            all_has_ts = false;
        }
    }

    let mut strictly_increasing = true;
    let mut string_increasing = true;
    for idx in 0..ids.len().saturating_sub(1) {
        let Some(a) = ids.get(idx) else {
            break;
        };
        let Some(b) = ids.get(idx + 1) else {
            break;
        };
        if !(a < b) {
            strictly_increasing = false;
        }
        if !(a.to_string() < b.to_string()) {
            string_increasing = false;
        }
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_v7);
        w.write_bool(all_variant);
        w.write_bool(all_has_ts);
        w.write_bool(strictly_increasing);
        w.write_bool(string_increasing);
    })
}

fn handle_guid_create_v7_with_timestamp(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let unix_millis = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let utc = UtcDateTime::from_unix_millis(unix_millis);
    let g = match Guid::create_v7_with_timestamp(utc) {
        Ok(v) => v,
        Err(e) => {
            return RpcOutcome::expected_error(&format!("create_v7_with_timestamp 失敗: {e}"));
        }
    };
    let variant_bits = g.as_bytes().get(8).copied().unwrap_or(0) >> 6;
    let extracted_ms = g.timestamp_millis_v7().unwrap_or(0);

    RpcOutcome::ok_with(|w| {
        w.write_u8(g.version());
        w.write_u8(variant_bits);
        w.write_u64(extracted_ms);
    })
}

fn handle_random_from_seed_suite(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let seed = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut r1 = Random::from_seed(seed);
    let mut r2 = Random::from_seed(seed);
    let mut r3 = r1.clone();

    let u64_1 = r1.next_u64();
    let u64_2 = r2.next_u64();
    let u64_3 = r3.next_u64();
    let reproducible = u64_1 == u64_2 && u64_1 == u64_3;

    let u32_val = r1.next_u32();
    let i32_val = r1.next_i32(-50, 50);
    let i64_val = r1.next_i64(-1_000_000, 1_000_000);
    let f64_val = r1.next_f64();
    let f64_in_range = f64_val >= 0.0 && f64_val < 1.0;

    let mut empty_buf = [];
    r1.fill_bytes(&mut empty_buf);
    let mut buf = [0u8; 16];
    r1.fill_bytes(&mut buf);

    let mut empty_arr: [i32; 0] = [];
    r1.shuffle(&mut empty_arr);
    let mut one_arr = [7i32];
    r1.shuffle(&mut one_arr);
    let mut deck = [1i32, 2, 3, 4, 5, 6, 7, 8];
    r1.shuffle(&mut deck);

    let choose_empty = r1.choose(&empty_arr).is_none();
    let chosen_val = r1.choose(&deck).copied().unwrap_or(-1);
    let mut mut_arr = [10i32, 20, 30];
    if let Some(slot) = r1.choose_mut(&mut mut_arr) {
        *slot += 100;
    }
    let choose_mut_ok = mut_arr.iter().sum::<i32>() == 160;

    let hex_zero = r1.get_hex_string(0, true);
    let hex_odd_upper = r1.get_hex_string(15, false);
    let hex_even_lower = r1.get_hex_string(16, true);
    let choices = ['あ', 'い', '🚀', 'Z'];
    let str_zero = r1.get_string(&[], 0);
    let str_none = r1.get_string(&[], 3);
    let str_jp = r1.get_string(&choices, 10).unwrap_or_default();

    RpcOutcome::ok_with(|w| {
        w.write_bool(reproducible);
        w.write_u64(u64_1);
        w.write_u32(u32_val);
        w.write_i32(i32_val);
        w.write_i64(i64_val);
        w.write_bool(f64_in_range);
        w.write_f64(f64_val);
        w.write_bytes(&buf);
        w.write_i32_array(&deck);
        w.write_bool(choose_empty);
        w.write_i32(chosen_val);
        w.write_bool(choose_mut_ok);
        w.write_str(&hex_zero);
        w.write_str(&hex_odd_upper);
        w.write_str(&hex_even_lower);
        w.write_option(str_zero.as_ref(), |pw, s| pw.write_str(s));
        w.write_option(str_none.as_ref(), |pw, s| pw.write_str(s));
        w.write_str(&str_jp);
    })
}

fn handle_random_default_and_new(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let mut r1 = Random::new();
    let mut r2 = Random::default();
    let f1 = r1.next_f64();
    let f2 = r2.next_f64();
    let i1 = r1.next_i32(-100, 100);
    let i2 = r2.next_i64(-1000, 1000);
    let ok = f1 >= 0.0
        && f1 < 1.0
        && f2 >= 0.0
        && f2 < 1.0
        && (-100..100).contains(&i1)
        && (-1000..1000).contains(&i2);

    RpcOutcome::ok_with(|w| w.write_bool(ok))
}

fn handle_random_next_i32_range(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let min = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let mut rng = Random::from_seed(123);
    let val = rng.next_i32(min, max);
    RpcOutcome::ok_with(|w| w.write_i32(val))
}

fn handle_random_next_i64_range(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let min = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let mut rng = Random::from_seed(123);
    let val = rng.next_i64(min, max);
    RpcOutcome::ok_with(|w| w.write_i64(val))
}

fn handle_random_try_next(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let min_i32 = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_i32 = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let min_i64 = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_i64 = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut rng = Random::from_seed(42);
    let res_i32 = rng.try_next_i32(min_i32, max_i32);
    let res_i64 = rng.try_next_i64(min_i64, max_i64);
    RpcOutcome::ok_with(|w| {
        w.write_option(res_i32.as_ref(), |pw, v| pw.write_i32(*v));
        w.write_option(res_i64.as_ref(), |pw, v| pw.write_i64(*v));
    })
}

fn handle_random_get_string(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let choices_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let length = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    if length < 0 {
        return RpcOutcome::expected_error("負の長さは不正です");
    }

    let chars: Vec<char> = choices_str.chars().collect();
    let mut rng = Random::new();
    let res = rng.get_string(&chars, length as usize);
    RpcOutcome::ok_with(|w| w.write_option(res.as_ref(), |pw, s| pw.write_str(s)))
}

fn handle_random_fill_secure(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let byte_len = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hex_len = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let lowercase = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut buf = vec![0u8; byte_len as usize];
    let ok = Random::fill_secure_bytes(&mut buf);
    let hex = match Random::create_secure_hex_string(hex_len as usize, lowercase) {
        Ok(s) => s,
        Err(e) => {
            return RpcOutcome::expected_error(&format!("create_secure_hex_string 失敗: {e}"));
        }
    };
    RpcOutcome::ok_with(|w| {
        w.write_bool(ok);
        w.write_bytes(&buf);
        w.write_str(&hex);
    })
}

fn handle_convert_to_base64(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let encoded = Convert::to_base64_string(data);
    RpcOutcome::ok_with(|w| w.write_str(&encoded))
}

fn handle_convert_from_base64(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    match Convert::from_base64(text) {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(err) => RpcOutcome::expected_error(&format!("{err:?}: {err}")),
    }
}

fn handle_convert_to_base64_url(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let encoded = Convert::to_base64_url_string(data);
    RpcOutcome::ok_with(|w| w.write_str(&encoded))
}

fn handle_convert_from_base64_url(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    match Convert::from_base64_url(text) {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(err) => RpcOutcome::expected_error(&format!("{err:?}: {err}")),
    }
}

fn handle_convert_to_hex(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let lowercase = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let hex = if lowercase {
        Convert::to_hex_string_lower(data)
    } else {
        Convert::to_hex_string(data)
    };
    RpcOutcome::ok_with(|w| w.write_str(&hex))
}

fn handle_convert_from_hex(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    match Convert::from_hex(text) {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(err) => RpcOutcome::expected_error(&format!("{err:?}: {err}")),
    }
}

fn handle_convert_error_kinds(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let b64_len = Convert::from_base64("Zm9vCg=") == Err(ConvertError::InvalidLength);
    let b64_char = Convert::from_base64("SGVs!G8=") == Err(ConvertError::InvalidCharacter);
    let b64_pad_bits = Convert::from_base64("AB==") == Err(ConvertError::InvalidPadding);
    let b64_pad_bits2 = Convert::from_base64("AAB=") == Err(ConvertError::InvalidPadding);
    let b64_pad_pos = Convert::from_base64("AA=A") == Err(ConvertError::InvalidPadding);

    let url_len = Convert::from_base64_url("A") == Err(ConvertError::InvalidLength);
    let url_char = Convert::from_base64_url("SGVs+G8") == Err(ConvertError::InvalidCharacter);
    let url_space = Convert::from_base64_url("SGVs G8") == Err(ConvertError::InvalidCharacter);
    let url_pad_len = Convert::from_base64_url("YQ=") == Err(ConvertError::InvalidPadding);
    let url_pad_bits = Convert::from_base64_url("AB==") == Err(ConvertError::InvalidPadding);

    let hex_len = Convert::from_hex("0") == Err(ConvertError::InvalidLength);
    let hex_char = Convert::from_hex("0G") == Err(ConvertError::InvalidCharacter);
    let hex_prefix = Convert::from_hex("0x0A") == Err(ConvertError::InvalidCharacter);

    let err_len_ref: &dyn CoreError = &ConvertError::InvalidLength;
    let display_ok = ConvertError::InvalidLength.to_string() == "変換元データの長さが不正です"
        && ConvertError::InvalidCharacter.to_string()
            == "変換元に許可されていない文字が含まれています"
        && ConvertError::InvalidPadding.to_string() == "Base64 パディングの形式が不正です"
        && err_len_ref.source().is_none();

    RpcOutcome::ok_with(|w| {
        w.write_bool(b64_len && b64_char && b64_pad_bits && b64_pad_bits2 && b64_pad_pos);
        w.write_bool(url_len && url_char && url_space && url_pad_len && url_pad_bits);
        w.write_bool(hex_len && hex_char && hex_prefix);
        w.write_bool(display_ok);
    })
}
