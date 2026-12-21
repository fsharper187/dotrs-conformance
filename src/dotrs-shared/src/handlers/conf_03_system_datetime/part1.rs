use alloc::format;
use core::cmp::Ordering;
use core::time::Duration;
use dotrs::System::{TimeSpan, UtcDateTime};

use super::helpers::{finish, read_i32, read_i64, read_i128, read_string, read_u8, read_u32};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.TimeSpan.FromUnit", handle_ts_from_unit);
    reg.register("System.TimeSpan.FromNanos", handle_ts_from_nanos);
    reg.register("System.TimeSpan.Arithmetic", handle_ts_arithmetic);
    reg.register("System.TimeSpan.SaturationEdge", handle_ts_saturation_edge);
    reg.register("System.TimeSpan.TryParse", handle_ts_try_parse);
    reg.register("System.TimeSpan.Display", handle_ts_display);
    reg.register(
        "System.TimeSpan.DurationInterop",
        handle_ts_duration_interop,
    );

    reg.register("System.UtcDateTime.FromUnix", handle_utc_from_unix);
    reg.register(
        "System.UtcDateTime.FromYmdHmsNano",
        handle_utc_from_ymd_hms_nano,
    );
    reg.register("System.UtcDateTime.Arithmetic", handle_utc_arithmetic);
    reg.register("System.UtcDateTime.OverflowEdge", handle_utc_overflow_edge);
    reg.register("System.UtcDateTime.Iso8601", handle_utc_iso8601);
    reg.register("System.UtcDateTime.HttpDate", handle_utc_http_date);
    reg.register("System.UtcDateTime.IsLeapYear", handle_utc_is_leap_year);
    reg.register(
        "System.UtcDateTime.ToOffsetAndNow",
        handle_utc_to_offset_and_now,
    );
}

fn handle_ts_from_unit(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let unit_kind = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let value = match read_i64(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let ts = match unit_kind {
        0 => TimeSpan::from_micros(value),
        1 => TimeSpan::from_millis(value),
        2 => TimeSpan::from_secs(value),
        3 => TimeSpan::from_minutes(value),
        4 => TimeSpan::from_hours(value),
        5 => TimeSpan::from_days(value),
        _ => return RpcOutcome::expected_error("未知の TimeSpan 単位種別です"),
    };

    RpcOutcome::ok_with(|w| {
        w.write_i64(ts.total_micros());
        w.write_i64(ts.total_millis());
        w.write_i64(ts.total_secs());
        w.write_f64(ts.total_secs_f64());
        w.write_f64(ts.total_minutes_f64());
        w.write_f64(ts.total_hours_f64());
        w.write_f64(ts.total_days_f64());
    })
}

fn handle_ts_from_nanos(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let nanos = match read_i128(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let ts = TimeSpan::from_nanos(nanos);
    RpcOutcome::ok_with(|w| {
        w.write_i128(ts.total_nanos());
        w.write_i64(ts.days());
        w.write_i32(ts.hours());
        w.write_i32(ts.minutes());
        w.write_i32(ts.seconds());
        w.write_i32(ts.milliseconds());
        w.write_i32(ts.microseconds());
        w.write_i32(ts.nanoseconds());
        w.write_bool(ts.is_negative());
    })
}

fn handle_ts_arithmetic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let a_nanos = match read_i128(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let b_nanos = match read_i128(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let a = TimeSpan::from_nanos(a_nanos);
    let b = TimeSpan::from_nanos(b_nanos);

    let mut res_nanos = 0i128;
    let mut cmp_val = 0i32;

    match op {
        0 => {
            let sum = a + b;
            let mut assign = a;
            assign += b;
            if assign != sum {
                return RpcOutcome::fatal("TimeSpan AddAssign が Add と一致しません");
            }
            res_nanos = sum.total_nanos();
        }
        1 => {
            let diff = a - b;
            let mut assign = a;
            assign -= b;
            if assign != diff {
                return RpcOutcome::fatal("TimeSpan SubAssign が Sub と一致しません");
            }
            res_nanos = diff.total_nanos();
        }
        2 => {
            res_nanos = (-a).total_nanos();
        }
        3 => {
            res_nanos = a.abs().total_nanos();
        }
        4 => {
            cmp_val = match a.cmp(&b) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
        }
        _ => return RpcOutcome::expected_error("未知の TimeSpan 演算です"),
    }

    RpcOutcome::ok_with(|w| {
        w.write_i128(res_nanos);
        w.write_i32(cmp_val);
    })
}

fn handle_ts_saturation_edge(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let max_ts = TimeSpan::from_nanos(i128::MAX);
    let min_ts = TimeSpan::from_nanos(i128::MIN);
    let one_ns = TimeSpan::from_nanos(1);

    let res = match op {
        0 => max_ts + one_ns,
        1 => min_ts - one_ns,
        2 => -min_ts,
        3 => min_ts.abs(),
        4 => max_ts + max_ts,
        _ => return RpcOutcome::expected_error("未知の飽和境界演算です"),
    };

    RpcOutcome::ok_with(|w| w.write_i128(res.total_nanos()))
}

fn handle_ts_try_parse(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match read_string(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let parsed = TimeSpan::try_parse(&text);
    let from_str = text.parse::<TimeSpan>().ok();
    if parsed != from_str {
        return RpcOutcome::fatal("TimeSpan::try_parse と FromStr の結果が一致しません");
    }

    match parsed {
        Some(ts) => RpcOutcome::ok_with(|w| w.write_i128(ts.total_nanos())),
        None => RpcOutcome::expected_error("TimeSpan パース失敗"),
    }
}

fn handle_ts_display(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let nanos = match read_i128(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let ts = TimeSpan::from_nanos(nanos);
    let formatted = format!("{ts}");
    RpcOutcome::ok_with(|w| w.write_str(&formatted))
}

fn handle_ts_duration_interop(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let nanos = match read_i128(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let ts = TimeSpan::from_nanos(nanos);
    match ts.to_duration() {
        Some(dur) => {
            let back = TimeSpan::from(dur);
            let same = back == ts;
            let zero_dur_ok = TimeSpan::from(Duration::ZERO) == TimeSpan::ZERO
                && TimeSpan::default() == TimeSpan::ZERO;
            RpcOutcome::ok_with(|w| {
                w.write_bool(true);
                w.write_u64(dur.as_secs());
                w.write_u32(dur.subsec_nanos());
                w.write_bool(same && zero_dur_ok);
            })
        }
        None => RpcOutcome::ok_with(|w| {
            w.write_bool(false);
            w.write_u64(0);
            w.write_u32(0);
            w.write_bool(false);
        }),
    }
}

fn write_utc_inspection(dt: UtcDateTime) -> RpcOutcome {
    RpcOutcome::ok_with(|w| {
        w.write_i64(dt.unix_secs());
        w.write_i64(dt.unix_millis());
        w.write_i128(dt.unix_nanos());
        w.write_u32(dt.subsec_nanos());
        w.write_u16(dt.subsec_millis());
        w.write_i32(dt.year());
        w.write_u8(dt.month());
        w.write_u8(dt.day());
        w.write_u8(dt.hour());
        w.write_u8(dt.minute());
        w.write_u8(dt.second());
        w.write_u8(dt.day_of_week().number_from_sunday());
        w.write_u16(dt.day_of_year());
    })
}

fn handle_utc_from_unix(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let value = match read_i128(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let dt = match kind {
        0 => match i64::try_from(value) {
            Ok(secs) => UtcDateTime::from_unix_secs(secs),
            Err(_) => return RpcOutcome::expected_error("Unix 秒が i64 範囲外です"),
        },
        1 => match i64::try_from(value) {
            Ok(ms) => UtcDateTime::from_unix_millis(ms),
            Err(_) => return RpcOutcome::expected_error("Unix ミリ秒が i64 範囲外です"),
        },
        2 => UtcDateTime::from_unix_nanos(value),
        _ => return RpcOutcome::expected_error("未知の Unix 種別です"),
    };

    write_utc_inspection(dt)
}

fn handle_utc_from_ymd_hms_nano(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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

    let dt = if nano == 0 {
        UtcDateTime::from_ymd_hms(year, month, day, hour, minute, second)
    } else {
        UtcDateTime::from_ymd_hms_nano(year, month, day, hour, minute, second, nano)
    };
    let Some(dt) = dt else {
        return RpcOutcome::expected_error("無効な UtcDateTime です");
    };

    if dt.to_ymd_hms() != (year, month, day, hour, minute, second) {
        return RpcOutcome::fatal("to_ymd_hms が生成値と一致しません");
    }
    if dt.date().to_ymd() != (year, month, day) || dt.time().nanosecond() != nano {
        return RpcOutcome::fatal("date()/time() が生成値と一致しません");
    }

    RpcOutcome::ok_with(|w| {
        w.write_i64(dt.unix_secs());
        w.write_i64(dt.unix_millis());
        w.write_i128(dt.unix_nanos());
        w.write_u32(dt.subsec_nanos());
        w.write_u16(dt.subsec_millis());
        w.write_u8(dt.day_of_week().number_from_sunday());
        w.write_u16(dt.day_of_year());
    })
}

fn handle_utc_arithmetic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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

    let dt = UtcDateTime::from_unix_millis(base_millis);
    if op == 7 {
        let other = UtcDateTime::from_unix_millis(arg);
        let diff = dt - other;
        return RpcOutcome::ok_with(|w| {
            w.write_i64(0);
            w.write_i64(diff.total_millis());
            w.write_i32(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
        });
    }

    let res = match op {
        0 => dt.add_days(arg),
        1 => dt.add_hours(arg),
        2 => dt.add_minutes(arg),
        3 => dt.add_secs(arg),
        4 => dt.add_millis(arg),
        5 => dt + TimeSpan::from_millis(arg),
        6 => dt - TimeSpan::from_millis(arg),
        _ => return RpcOutcome::expected_error("未知の UtcDateTime 演算です"),
    };

    let (y, m, d, h, min, s) = res.to_ymd_hms();
    RpcOutcome::ok_with(|w| {
        w.write_i64(res.unix_secs());
        w.write_i64(res.unix_millis());
        w.write_i32(y);
        w.write_u8(m);
        w.write_u8(d);
        w.write_u8(h);
        w.write_u8(min);
        w.write_u8(s);
    })
}

fn handle_utc_overflow_edge(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let res = match op {
        0 => UtcDateTime::from_unix_nanos(i128::MAX).add_days(1),
        1 => UtcDateTime::from_unix_nanos(i128::MIN).add_days(-1),
        _ => return RpcOutcome::expected_error("未知のオーバーフロー境界演算です"),
    };
    RpcOutcome::ok_with(|w| w.write_i128(res.unix_nanos()))
}

fn handle_utc_iso8601(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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

    let Some(dt) = UtcDateTime::parse_iso8601(&text) else {
        return RpcOutcome::expected_error("UtcDateTime ISO8601 パース失敗");
    };

    if mode == 0 {
        let (y, m, d, h, min, s) = dt.to_ymd_hms();
        return RpcOutcome::ok_with(|w| {
            w.write_i64(dt.unix_millis());
            w.write_u32(dt.subsec_nanos());
            w.write_i32(y);
            w.write_u8(m);
            w.write_u8(d);
            w.write_u8(h);
            w.write_u8(min);
            w.write_u8(s);
        });
    }

    let iso = dt.to_iso8601();
    if format!("{dt}") != iso {
        return RpcOutcome::fatal("Display と to_iso8601 が一致しません");
    }
    RpcOutcome::ok_with(|w| w.write_str(&iso))
}

fn handle_utc_http_date(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let secs = match read_i64(reader) {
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

    if mode == 0 {
        let dt = UtcDateTime::from_unix_secs(secs);
        return RpcOutcome::ok_with(|w| w.write_str(&dt.to_http_date()));
    }

    let Some(parsed) = UtcDateTime::parse_http_date(&text) else {
        return RpcOutcome::expected_error("HTTP-date パース失敗");
    };
    let (y, m, d, h, min, s) = parsed.to_ymd_hms();
    RpcOutcome::ok_with(|w| {
        w.write_i64(parsed.unix_secs());
        w.write_i32(y);
        w.write_u8(m);
        w.write_u8(d);
        w.write_u8(h);
        w.write_u8(min);
        w.write_u8(s);
    })
}

fn handle_utc_is_leap_year(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let year = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    RpcOutcome::ok_with(|w| w.write_bool(UtcDateTime::is_leap_year(year)))
}

fn handle_utc_to_offset_and_now(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let unix_secs = match read_i64(reader) {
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

    if op == 1 {
        let now = UtcDateTime::now();
        let reasonable = now.year() >= 2024
            && now.year() <= 9999
            && UtcDateTime::default() == UtcDateTime::UNIX_EPOCH;
        return RpcOutcome::ok_with(|w| w.write_bool(reasonable));
    }

    let Ok(offset_min) = i16::try_from(offset_i32) else {
        return RpcOutcome::expected_error("オフセットが i16 範囲外です");
    };
    let utc = UtcDateTime::from_unix_secs(unix_secs);
    let Some(odt) = utc.to_offset(offset_min) else {
        return RpcOutcome::expected_error("オフセットが範囲外です");
    };
    let (y, m, d, h, min, s) = odt.to_ymd_hms();
    RpcOutcome::ok_with(|w| {
        w.write_i32(i32::from(odt.offset_minutes()));
        w.write_i32(y);
        w.write_u8(m);
        w.write_u8(d);
        w.write_u8(h);
        w.write_u8(min);
        w.write_u8(s);
    })
}
