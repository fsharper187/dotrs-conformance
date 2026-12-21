use alloc::format;
use core::cmp::Ordering;
use dotrs::System::{DateOnly, DayOfWeek, TimeOnly, TimeSpan};

use super::helpers::{
    finish, read_i32, read_i64, read_string, read_u8, read_u16, read_u32, read_u64,
};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.DateOnly.FromYmdAndInspect", handle_date_from_ymd);
    reg.register("System.DateOnly.DaysInMonth", handle_date_days_in_month);
    reg.register("System.DateOnly.Add", handle_date_add);
    reg.register("System.DateOnly.DaysSince", handle_date_days_since);
    reg.register(
        "System.DateOnly.EpochAndDefault",
        handle_date_epoch_and_default,
    );
    reg.register("System.DateOnly.TryParse", handle_date_try_parse);
    reg.register("System.DateOnly.AndTime", handle_date_and_time);

    reg.register("System.TimeOnly.FromHmsAndInspect", handle_time_from_hms);
    reg.register(
        "System.TimeOnly.AddWrappingAndElapsed",
        handle_time_add_and_elapsed,
    );
    reg.register(
        "System.TimeOnly.Iso8601AndParse",
        handle_time_iso8601_and_parse,
    );
    reg.register("System.TimeOnly.DotrsExtras", handle_time_dotrs_extras);

    reg.register("System.DayOfWeek.Inspect", handle_day_of_week_inspect);
}

fn handle_date_from_ymd(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    if let Err(o) = finish(reader) {
        return o;
    }

    let Some(d) = DateOnly::from_ymd(year, month, day) else {
        return RpcOutcome::expected_error("無効な DateOnly です");
    };
    if d.to_ymd() != (year, month, day) || d.year() != year || d.month() != month || d.day() != day
    {
        return RpcOutcome::fatal("DateOnly 要素アクセサが一致しません");
    }

    let iso = d.to_iso8601();
    if format!("{d}") != iso {
        return RpcOutcome::fatal("DateOnly Display と to_iso8601 が一致しません");
    }

    RpcOutcome::ok_with(|w| {
        w.write_i32(d.year());
        w.write_u8(d.month());
        w.write_u8(d.day());
        w.write_u8(d.day_of_week().number_from_sunday());
        w.write_u16(d.day_of_year());
        w.write_str(&iso);
    })
}

fn handle_date_days_in_month(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let year = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let month = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    RpcOutcome::ok_with(|w| w.write_u8(DateOnly::days_in_month(year, month)))
}

fn handle_date_add(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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

    let Some(d) = DateOnly::from_ymd(year, month, day) else {
        return RpcOutcome::expected_error("基準 DateOnly が無効です");
    };

    let res = match op {
        0 => d.add_days(arg),
        1 => match i32::try_from(arg) {
            Ok(m) => d.add_months(m),
            Err(_) => None,
        },
        2 => match i32::try_from(arg) {
            Ok(y) => d.add_years(y),
            Err(_) => None,
        },
        _ => return RpcOutcome::expected_error("未知の DateOnly 演算です"),
    };

    let Some(res) = res else {
        return RpcOutcome::expected_error("DateOnly 加算が範囲外です");
    };
    RpcOutcome::ok_with(|w| {
        w.write_i32(res.year());
        w.write_u8(res.month());
        w.write_u8(res.day());
        w.write_str(&res.to_iso8601());
    })
}

fn handle_date_days_since(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let y1 = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let m1 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let d1 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let y2 = match read_i32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let m2 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let d2 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let (Some(a), Some(b)) = (
        DateOnly::from_ymd(y1, m1, d1),
        DateOnly::from_ymd(y2, m2, d2),
    ) else {
        return RpcOutcome::expected_error("無効な DateOnly です");
    };
    RpcOutcome::ok_with(|w| w.write_i64(a.days_since(b)))
}

fn handle_date_epoch_and_default(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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
    if let Err(o) = finish(reader) {
        return o;
    }

    let Some(d) = DateOnly::from_ymd(year, month, day) else {
        return RpcOutcome::expected_error("無効な DateOnly です");
    };
    let def = DateOnly::default();
    if DateOnly::MIN.to_iso8601() != "0001-01-01" || DateOnly::MAX.to_iso8601() != "9999-12-31" {
        return RpcOutcome::fatal("DateOnly::MIN/MAX 定数が仕様と一致しません");
    }
    RpcOutcome::ok_with(|w| {
        w.write_i32(d.days_since_unix_epoch());
        w.write_str(&def.to_iso8601());
    })
}

fn handle_date_try_parse(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match read_string(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let parsed = DateOnly::try_parse(&text);
    if parsed != text.parse::<DateOnly>().ok() {
        return RpcOutcome::fatal("DateOnly::try_parse と FromStr が一致しません");
    }
    let Some(d) = parsed else {
        return RpcOutcome::expected_error("DateOnly パース失敗");
    };
    RpcOutcome::ok_with(|w| {
        w.write_i32(d.year());
        w.write_u8(d.month());
        w.write_u8(d.day());
        w.write_str(&d.to_iso8601());
    })
}

fn handle_date_and_time(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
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

    if mode == 2 {
        let today = DateOnly::today_utc();
        return RpcOutcome::ok_with(|w| w.write_bool(today.year() >= 2024 && today.year() <= 9999));
    }

    let (Some(d), Some(t)) = (
        DateOnly::from_ymd(year, month, day),
        TimeOnly::from_hms_nano(hour, minute, second, nano),
    ) else {
        return RpcOutcome::expected_error("無効な DateOnly または TimeOnly です");
    };

    if mode == 3 {
        let jst = d.and_time_jst(t);
        let today_jst = DateOnly::today_jst();
        return RpcOutcome::ok_with(|w| {
            w.write_i64(jst.unix_millis());
            w.write_str(&jst.to_iso8601());
            w.write_bool(today_jst.year() >= 2024 && today_jst.year() <= 9999);
        });
    }

    let utc = d.and_time_utc(t);
    if mode == 0 {
        let (uy, um, ud, uh, umin, us) = utc.to_ymd_hms();
        return RpcOutcome::ok_with(|w| {
            w.write_i64(utc.unix_millis());
            w.write_i32(uy);
            w.write_u8(um);
            w.write_u8(ud);
            w.write_u8(uh);
            w.write_u8(umin);
            w.write_u8(us);
        });
    }

    RpcOutcome::ok_with(|w| {
        w.write_u32(utc.subsec_nanos());
        w.write_str(&utc.to_iso8601());
    })
}

fn handle_time_from_hms(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match read_u8(reader) {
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
    let subsec = match read_u32(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let nanos_since_midnight = match read_u64(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let t = match mode {
        0 => TimeOnly::from_hms(hour, minute, second),
        1 => match u16::try_from(subsec) {
            Ok(ms) => TimeOnly::from_hms_milli(hour, minute, second, ms),
            Err(_) => None,
        },
        2 => TimeOnly::from_hms_nano(hour, minute, second, subsec),
        3 => TimeOnly::from_nanos_since_midnight(nanos_since_midnight),
        _ => return RpcOutcome::expected_error("未知の TimeOnly 生成モードです"),
    };
    let Some(t) = t else {
        return RpcOutcome::expected_error("無効な TimeOnly です");
    };

    RpcOutcome::ok_with(|w| {
        w.write_u64(t.nanos_since_midnight());
        w.write_u8(t.hour());
        w.write_u8(t.minute());
        w.write_u8(t.second());
        w.write_u16(t.millisecond());
        w.write_u32(t.nanosecond());
    })
}

fn handle_time_add_and_elapsed(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let h1 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let m1 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let s1 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let ms1 = match read_u16(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let arg_millis = match read_i64(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let h2 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let m2 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let s2 = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let ms2 = match read_u16(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let Some(t1) = TimeOnly::from_hms_milli(h1, m1, s1, ms1) else {
        return RpcOutcome::expected_error("t1 が無効です");
    };
    let span = TimeSpan::from_millis(arg_millis);

    match op {
        0 => {
            let (res, wrapped) = t1.add_wrapping(span);
            RpcOutcome::ok_with(|w| {
                w.write_u64(res.nanos_since_midnight());
                w.write_i64(wrapped);
                w.write_u8(res.hour());
                w.write_u8(res.minute());
                w.write_u8(res.second());
                w.write_u16(res.millisecond());
            })
        }
        1 => {
            let res = t1.add(span);
            RpcOutcome::ok_with(|w| {
                w.write_u64(res.nanos_since_midnight());
                w.write_i64(0);
                w.write_u8(res.hour());
                w.write_u8(res.minute());
                w.write_u8(res.second());
                w.write_u16(res.millisecond());
            })
        }
        2 => {
            let Some(t2) = TimeOnly::from_hms_milli(h2, m2, s2, ms2) else {
                return RpcOutcome::expected_error("t2 が無効です");
            };
            let elapsed = t1.elapsed_since(t2);
            let nanos = u64::try_from(elapsed.total_nanos()).unwrap_or(0);
            RpcOutcome::ok_with(|w| {
                w.write_u64(nanos);
                w.write_i64(0);
                w.write_u8(u8::try_from(elapsed.hours()).unwrap_or(0));
                w.write_u8(u8::try_from(elapsed.minutes()).unwrap_or(0));
                w.write_u8(u8::try_from(elapsed.seconds()).unwrap_or(0));
                w.write_u16(u16::try_from(elapsed.milliseconds()).unwrap_or(0));
            })
        }
        _ => RpcOutcome::expected_error("未知の TimeOnly 演算です"),
    }
}

fn handle_time_iso8601_and_parse(reader: &mut PayloadReader<'_>) -> RpcOutcome {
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

    let parsed = TimeOnly::try_parse(&text);
    if parsed != text.parse::<TimeOnly>().ok() {
        return RpcOutcome::fatal("TimeOnly::try_parse と FromStr が一致しません");
    }
    let Some(t) = parsed else {
        return RpcOutcome::expected_error("TimeOnly パース失敗");
    };

    if mode == 0 {
        return RpcOutcome::ok_with(|w| {
            w.write_u64(t.nanos_since_midnight());
            w.write_u8(t.hour());
            w.write_u8(t.minute());
            w.write_u8(t.second());
            w.write_u16(t.millisecond());
            w.write_u32(t.nanosecond());
        });
    }

    let iso = t.to_iso8601();
    if format!("{t}") != iso {
        return RpcOutcome::fatal("TimeOnly Display と to_iso8601 が一致しません");
    }
    RpcOutcome::ok_with(|w| w.write_str(&iso))
}

fn handle_time_dotrs_extras(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(o) = finish(reader) {
        return o;
    }

    let def = TimeOnly::default();
    let mid = TimeOnly::MIDNIGHT;
    let max = TimeOnly::MAX;
    let (_, sat_days_max) = mid.add_wrapping(TimeSpan::from_nanos(i128::MAX));
    let (_, sat_days_min) = mid.add_wrapping(TimeSpan::from_nanos(i128::MIN));

    RpcOutcome::ok_with(|w| {
        w.write_bool(def == mid);
        w.write_u64(mid.nanos_since_midnight());
        w.write_u64(max.nanos_since_midnight());
        w.write_str(&max.to_iso8601());
        w.write_bool(sat_days_max > 0 && sat_days_min < 0);
    })
}

fn handle_day_of_week_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let raw = match read_u8(reader) {
        Ok(v) => v,
        Err(o) => return o,
    };
    if let Err(o) = finish(reader) {
        return o;
    }

    let dow = match raw {
        0 => DayOfWeek::Sunday,
        1 => DayOfWeek::Monday,
        2 => DayOfWeek::Tuesday,
        3 => DayOfWeek::Wednesday,
        4 => DayOfWeek::Thursday,
        5 => DayOfWeek::Friday,
        6 => DayOfWeek::Saturday,
        _ => return RpcOutcome::expected_error("無効な DayOfWeek 番号です"),
    };

    if mode == 0 {
        let cmp_sat = match dow.cmp(&DayOfWeek::Saturday) {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        };
        return RpcOutcome::ok_with(|w| {
            w.write_u8(dow.number_from_sunday());
            w.write_i32(cmp_sat);
        });
    }

    RpcOutcome::ok_with(|w| {
        w.write_u8(dow.number_from_sunday());
        w.write_u8(dow.iso_weekday_number());
    })
}
