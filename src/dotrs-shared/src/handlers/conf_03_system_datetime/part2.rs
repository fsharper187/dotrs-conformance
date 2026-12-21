use alloc::format;
use core::cmp::Ordering;
use core::hash::{Hash, Hasher};
use dotrs::System::{
    JstDateTime, OffsetDateTime, TimeSpan, UtcDateTime, local_utc_offset, local_utc_offset_minutes,
};

use super::helpers::{finish, read_i32, read_i64, read_i128, read_string, read_u8, read_u32};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.JstDateTime.BasicAndConvert",
        handle_jst_basic_and_convert,
    );
    reg.register(
        "System.JstDateTime.FromYmdHmsNano",
        handle_jst_from_ymd_hms_nano,
    );
    reg.register("System.JstDateTime.Arithmetic", handle_jst_arithmetic);
    reg.register("System.JstDateTime.Parse", handle_jst_parse);

    reg.register(
        "System.OffsetDateTime.FromUtcAndComponents",
        handle_odt_from_utc,
    );
    reg.register(
        "System.OffsetDateTime.FromYmdHmsOffset",
        handle_odt_from_ymd_hms,
    );
    reg.register(
        "System.OffsetDateTime.CompareAndWithOffset",
        handle_odt_compare_and_with_offset,
    );
    reg.register("System.OffsetDateTime.Iso8601", handle_odt_iso8601);
    reg.register("System.OffsetDateTime.Arithmetic", handle_odt_arithmetic);
    reg.register("System.OffsetDateTime.LocalOffset", handle_local_offset);
    reg.register("System.OffsetDateTime.DotrsExtras", handle_odt_dotrs_extras);
}

struct Fnv1aHasher(u64);

impl Fnv1aHasher {
    const fn new() -> Self {
        Self(0xcbf29ce484222325)
    }

    fn hash_of<T: Hash>(val: &T) -> u64 {
        let mut h = Self::new();
        val.hash(&mut h);
        h.finish()
    }
}

impl Hasher for Fnv1aHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
}

fn handle_jst_basic_and_convert(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let unix_nanos = match read_i128(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    if op == 1 {
        let now = JstDateTime::now();
        let ok = now.year() >= 2024 && now.unix_secs() > 1_700_000_000;
        return RpcOutcome::ok_with(|w| w.write_bool(ok));
    }

    let utc = UtcDateTime::from_unix_nanos(unix_nanos);
    let jst = JstDateTime::from_utc(utc);
    let via_utc = utc.to_jst();
    let roundtrip_ok = jst == via_utc && jst.to_utc() == utc;
    let odt = jst.to_offset_date_time();
    let def = JstDateTime::default();
    let (y, m, d, h, min, s) = jst.to_ymd_hms();
    if y != jst.year()
        || m != jst.month()
        || d != jst.day()
        || h != jst.hour()
        || min != jst.minute()
        || s != jst.second()
    {
        return RpcOutcome::fatal("JstDateTime 要素アクセサが to_ymd_hms と一致しません");
    }

    RpcOutcome::ok_with(|w| {
        w.write_i32(i32::from(JstDateTime::OFFSET_MINUTES));
        w.write_i128(def.unix_nanos());
        w.write_i32(y);
        w.write_u8(m);
        w.write_u8(d);
        w.write_u8(h);
        w.write_u8(min);
        w.write_u8(s);
        w.write_u8(jst.day_of_week().number_from_sunday());
        w.write_u8(jst.day_of_week().iso_weekday_number());
        w.write_u16(jst.day_of_year());
        w.write_bool(roundtrip_ok);
        w.write_i32(i32::from(odt.offset_minutes()));
        w.write_str(&jst.to_iso8601());
    })
}

fn handle_jst_from_ymd_hms_nano(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let year = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let month = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let day = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let hour = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let minute = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let second = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let nano = match read_u32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let jst = if nano == 0 {
        JstDateTime::from_ymd_hms(year, month, day, hour, minute, second)
    } else {
        JstDateTime::from_ymd_hms_nano(year, month, day, hour, minute, second, nano)
    };
    let Some(jst) = jst else {
        return RpcOutcome::expected_error("無効な JstDateTime です");
    };

    RpcOutcome::ok_with(|w| {
        w.write_i64(jst.unix_secs());
        w.write_i64(jst.unix_millis());
        w.write_i128(jst.unix_nanos());
        w.write_u32(jst.subsec_nanos());
        w.write_u16(jst.subsec_millis());
        w.write_str(&jst.date().to_iso8601());
        w.write_str(&jst.time().to_iso8601());
        w.write_str(&jst.to_iso8601());
    })
}

fn handle_jst_arithmetic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let base_millis = match read_i64(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let op = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let arg = match read_i64(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let jst = JstDateTime::from_utc(UtcDateTime::from_unix_millis(base_millis));
    if op == 7 {
        let other = JstDateTime::from_utc(UtcDateTime::from_unix_millis(arg));
        let diff = jst - other;
        return RpcOutcome::ok_with(|w| {
            w.write_i128(i128::from(diff.total_millis()));
            w.write_str(&format!("{diff}"));
        });
    }
    if op == 8 {
        let max_jst = JstDateTime::from_utc(UtcDateTime::from_unix_nanos(i128::MAX)).add_days(1);
        let min_jst = JstDateTime::from_utc(UtcDateTime::from_unix_nanos(i128::MIN)).add_days(-1);
        return RpcOutcome::ok_with(|w| {
            w.write_i128(max_jst.unix_nanos());
            w.write_str(if min_jst.unix_nanos() == i128::MIN {
                "sat-ok"
            } else {
                "sat-ng"
            });
        });
    }

    let res = match op {
        0 => jst.add_days(arg),
        1 => jst.add_hours(arg),
        2 => jst.add_minutes(arg),
        3 => jst.add_secs(arg),
        4 => jst.add_millis(arg),
        5 => jst + TimeSpan::from_millis(arg),
        6 => jst - TimeSpan::from_millis(arg),
        _ => return RpcOutcome::expected_error("未知の JstDateTime 演算です"),
    };

    RpcOutcome::ok_with(|w| {
        w.write_i128(res.unix_nanos());
        w.write_str(&res.to_iso8601());
    })
}

fn handle_jst_parse(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let text = match read_string(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let parsed = match mode {
        0 => JstDateTime::parse_iso8601(&text),
        1 => JstDateTime::parse_local_jst(&text),
        2 => text.parse::<JstDateTime>().ok(),
        _ => return RpcOutcome::expected_error("未知の JstDateTime パースモードです"),
    };

    match parsed {
        Some(jst) => {
            let iso = jst.to_iso8601();
            if format!("{jst}") != iso {
                return RpcOutcome::fatal("JstDateTime Display と to_iso8601 が一致しません");
            }
            RpcOutcome::ok_with(|w| {
                w.write_i128(jst.unix_nanos());
                w.write_str(&iso);
            })
        }
        None => RpcOutcome::expected_error("JstDateTime パース失敗"),
    }
}

fn handle_odt_from_utc(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let unix_millis = match read_i64(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let offset_i32 = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let Ok(offset_min) = i16::try_from(offset_i32) else {
        return RpcOutcome::expected_error("オフセットが i16 範囲外です");
    };
    let utc = UtcDateTime::from_unix_millis(unix_millis);
    let Some(odt) = OffsetDateTime::from_utc(utc, offset_min) else {
        return RpcOutcome::expected_error("OffsetDateTime オフセット範囲外です");
    };

    let (y, m, d, h, min, s) = odt.to_ymd_hms();
    if y != odt.year()
        || m != odt.month()
        || d != odt.day()
        || h != odt.hour()
        || min != odt.minute()
        || s != odt.second()
    {
        return RpcOutcome::fatal("OffsetDateTime 要素アクセサが to_ymd_hms と一致しません");
    }
    if odt.to_utc() != utc {
        return RpcOutcome::fatal("OffsetDateTime::to_utc が元値と一致しません");
    }

    RpcOutcome::ok_with(|w| {
        w.write_i32(i32::from(odt.offset_minutes()));
        w.write_i128(odt.offset().total_nanos());
        w.write_i64(odt.unix_secs());
        w.write_i64(odt.unix_millis());
        w.write_u16(odt.subsec_millis());
        w.write_i32(y);
        w.write_u8(m);
        w.write_u8(d);
        w.write_u8(h);
        w.write_u8(min);
        w.write_u8(s);
        w.write_u8(odt.day_of_week().number_from_sunday());
        w.write_u16(odt.day_of_year());
    })
}

fn handle_odt_from_ymd_hms(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let year = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let month = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let day = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let hour = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let minute = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let second = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let nano = match read_u32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let offset_i32 = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let Ok(offset_min) = i16::try_from(offset_i32) else {
        return RpcOutcome::expected_error("オフセットが i16 範囲外です");
    };

    let odt = if nano == 0 {
        OffsetDateTime::from_ymd_hms_offset(year, month, day, hour, minute, second, offset_min)
    } else {
        OffsetDateTime::from_ymd_hms_nano_offset(
            year, month, day, hour, minute, second, nano, offset_min,
        )
    };
    let Some(odt) = odt else {
        return RpcOutcome::expected_error("無効な OffsetDateTime です");
    };

    RpcOutcome::ok_with(|w| {
        w.write_i64(odt.unix_secs());
        w.write_i64(odt.unix_millis());
        w.write_i128(odt.unix_nanos());
        w.write_u32(odt.subsec_nanos());
        w.write_i32(i32::from(odt.offset_minutes()));
    })
}

fn handle_odt_compare_and_with_offset(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a_iso = match read_string(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let b_iso = match read_string(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let new_offset_i32 = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let (Some(a), Some(b)) = (
        OffsetDateTime::parse_iso8601(&a_iso),
        OffsetDateTime::parse_iso8601(&b_iso),
    ) else {
        return RpcOutcome::expected_error("OffsetDateTime パース失敗");
    };

    let Ok(new_offset) = i16::try_from(new_offset_i32) else {
        return RpcOutcome::expected_error("new_offset が i16 範囲外です");
    };
    let Some(shifted) = a.with_offset(new_offset) else {
        return RpcOutcome::expected_error("with_offset オフセット範囲外です");
    };

    let eq = a == b;
    if eq && Fnv1aHasher::hash_of(&a) != Fnv1aHasher::hash_of(&b) {
        return RpcOutcome::fatal("OffsetDateTime 等価時に Hash が一致しません");
    }

    let cmp = match a.cmp(&b) {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    };
    let diff = a - b;
    let (sy, sm, sd, sh, _, _) = shifted.to_ymd_hms();

    RpcOutcome::ok_with(|w| {
        w.write_bool(eq);
        w.write_i32(cmp);
        w.write_bool(a.exact_eq(&b));
        w.write_i64(diff.total_millis());
        w.write_i32(sy);
        w.write_u8(sm);
        w.write_u8(sd);
        w.write_u8(sh);
        w.write_i32(i32::from(shifted.offset_minutes()));
    })
}

fn handle_odt_iso8601(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let text = match read_string(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let parsed = OffsetDateTime::parse_iso8601(&text);
    if parsed != text.parse::<OffsetDateTime>().ok() {
        return RpcOutcome::fatal("OffsetDateTime::parse_iso8601 と FromStr が一致しません");
    }
    let Some(odt) = parsed else {
        return RpcOutcome::expected_error("OffsetDateTime ISO8601 パース失敗");
    };

    if mode == 0 {
        let (y, m, d, h, min, s) = odt.to_ymd_hms();
        return RpcOutcome::ok_with(|w| {
            w.write_i64(odt.unix_millis());
            w.write_u32(odt.subsec_nanos());
            w.write_i32(i32::from(odt.offset_minutes()));
            w.write_i32(y);
            w.write_u8(m);
            w.write_u8(d);
            w.write_u8(h);
            w.write_u8(min);
            w.write_u8(s);
        });
    }

    let iso = odt.to_iso8601();
    if format!("{odt}") != iso {
        return RpcOutcome::fatal("OffsetDateTime Display と to_iso8601 が一致しません");
    }
    RpcOutcome::ok_with(|w| w.write_str(&iso))
}

fn handle_odt_arithmetic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let base_millis = match read_i64(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let offset_i32 = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let op = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let arg = match read_i64(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let Ok(offset_min) = i16::try_from(offset_i32) else {
        return RpcOutcome::expected_error("オフセットが i16 範囲外です");
    };
    let Some(odt) =
        OffsetDateTime::from_utc(UtcDateTime::from_unix_millis(base_millis), offset_min)
    else {
        return RpcOutcome::expected_error("OffsetDateTime オフセット範囲外です");
    };

    let res = match op {
        0 => odt.add_days(arg),
        1 => odt.add_hours(arg),
        2 => odt.add_minutes(arg),
        3 => odt.add_secs(arg),
        4 => odt.add_millis(arg),
        5 => odt + TimeSpan::from_millis(arg),
        6 => odt - TimeSpan::from_millis(arg),
        _ => return RpcOutcome::expected_error("未知の OffsetDateTime 演算です"),
    };

    let (y, m, d, h, min, s) = res.to_ymd_hms();
    RpcOutcome::ok_with(|w| {
        w.write_i64(res.unix_millis());
        w.write_i32(i32::from(res.offset_minutes()));
        w.write_i32(y);
        w.write_u8(m);
        w.write_u8(d);
        w.write_u8(h);
        w.write_u8(min);
        w.write_u8(s);
    })
}

fn handle_local_offset(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(o) = finish(reader) {
        return o;
    }

    let mins = local_utc_offset_minutes();
    let span = local_utc_offset();
    let utc_now = OffsetDateTime::now_utc();
    let local_now = OffsetDateTime::now_local();
    let local_from_utc = UtcDateTime::now().to_local();

    let utc_ok = utc_now.offset_minutes() == 0 && utc_now.year() >= 2024;
    let local_eq = span == TimeSpan::from_minutes(i64::from(mins))
        && (-840..=840).contains(&local_now.offset_minutes())
        && (-840..=840).contains(&local_from_utc.offset_minutes());

    RpcOutcome::ok_with(|w| {
        w.write_i32(i32::from(mins));
        w.write_i128(span.total_nanos());
        w.write_bool(utc_ok);
        w.write_bool(local_eq);
    })
}

fn handle_odt_dotrs_extras(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(o) = finish(reader) {
        return o;
    }

    let def = OffsetDateTime::default();
    let Some(ny) = OffsetDateTime::parse_iso8601("2026-11-30T19:00:00-0500") else {
        return RpcOutcome::fatal("OffsetDateTime ±HHMM パース失敗");
    };
    let jst = ny.to_jst();
    let sat_max = OffsetDateTime::from_utc(UtcDateTime::from_unix_nanos(i128::MAX), 540)
        .map(|o| o.add_days(1).unix_nanos() == i128::MAX)
        .unwrap_or(false);

    RpcOutcome::ok_with(|w| {
        w.write_i32(i32::from(OffsetDateTime::MIN_OFFSET_MINUTES));
        w.write_i32(i32::from(OffsetDateTime::MAX_OFFSET_MINUTES));
        w.write_str(&def.to_iso8601());
        w.write_str(&ny.date().to_iso8601());
        w.write_str(&ny.time().to_iso8601());
        w.write_str(&jst.to_iso8601());
        w.write_bool(sat_max);
    })
}
