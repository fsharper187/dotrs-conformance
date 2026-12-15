use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use dotrs::System::Diagnostics::Logging as DiagLogging;
use dotrs::System::Logging::{
    self, ColorChoice, ConsoleLogger, LogLevel, LogRecord, Logger, NULL_LOGGER, NullLogger,
};
use dotrs::System::Threading::{Mutex, ThreadHandle, spawn_thread};
use dotrs::System::UtcDateTime;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.Logging` 名前空間のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Logging.LogLevel.Properties",
        handle_log_level_properties,
    );
    reg.register(
        "System.Logging.ColorChoice.Variants",
        handle_color_choice_variants,
    );
    reg.register(
        "System.Logging.NullLogger.Behavior",
        handle_null_logger_behavior,
    );
    reg.register(
        "System.Logging.Logger.CustomInMemory",
        handle_logger_custom_in_memory,
    );
    reg.register(
        "System.Logging.ConsoleLogger.BuilderAndFilter",
        handle_console_logger_builder_and_filter,
    );
    reg.register(
        "System.Logging.ConsoleLogger.FormatRecord",
        handle_console_logger_format_record,
    );
    reg.register(
        "System.Logging.GlobalLogging.ReadAndAliasIdentity",
        handle_global_logging_read_and_alias_identity,
    );
}

const ALL_LEVELS: [LogLevel; 7] = [
    LogLevel::Trace,
    LogLevel::Debug,
    LogLevel::Information,
    LogLevel::Warning,
    LogLevel::Error,
    LogLevel::Critical,
    LogLevel::None,
];

fn handle_log_level_properties(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let expected = [
        (LogLevel::Trace, 0u8, "Trace", "TRC"),
        (LogLevel::Debug, 1u8, "Debug", "DBG"),
        (LogLevel::Information, 2u8, "Information", "INF"),
        (LogLevel::Warning, 3u8, "Warning", "WRN"),
        (LogLevel::Error, 4u8, "Error", "ERR"),
        (LogLevel::Critical, 5u8, "Critical", "CRT"),
        (LogLevel::None, 6u8, "None", "NON"),
    ];

    let mut all_props_ok = true;
    for (lvl, raw, name, short) in expected {
        if (lvl as u8) != raw
            || lvl.as_str() != name
            || lvl.short_label() != short
            || format!("{lvl}") != name
        {
            all_props_ok = false;
        }
    }

    let mut ord_ok = true;
    for i in 0..ALL_LEVELS.len() {
        for j in (i + 1)..ALL_LEVELS.len() {
            match (ALL_LEVELS.get(i), ALL_LEVELS.get(j)) {
                (Some(a), Some(b)) => {
                    if !(a < b) {
                        ord_ok = false;
                    }
                }
                _ => ord_ok = false,
            }
        }
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_props_ok);
        w.write_bool(ord_ok);
    })
}

fn handle_color_choice_variants(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let def = ColorChoice::default();
    let auto_c = ColorChoice::Auto;
    let always_c = ColorChoice::Always;
    let never_c = ColorChoice::Never;

    let copy_c = always_c;
    let ok = def == auto_c
        && auto_c != always_c
        && always_c != never_c
        && copy_c == ColorChoice::Always
        && !format!("{always_c:?}").is_empty();

    RpcOutcome::ok_with(|w| w.write_bool(ok))
}

fn handle_null_logger_behavior(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let local = NullLogger;
    let def = NullLogger::default();
    let sink_static: &dyn Logger = &NULL_LOGGER;
    let sink_local: &dyn Logger = &local;
    let sink_def: &dyn Logger = &def;

    let mut all_disabled = true;
    for lvl in ALL_LEVELS {
        if sink_static.is_enabled(lvl) || sink_local.is_enabled(lvl) || sink_def.is_enabled(lvl) {
            all_disabled = false;
        }
    }

    let rec = LogRecord::new(LogLevel::Critical, "null", format_args!("破棄確認"));
    sink_static.log(&rec);
    sink_local.log(&rec);

    RpcOutcome::ok_with(|w| w.write_bool(all_disabled))
}

struct CollectedLog {
    level: LogLevel,
    target: String,
    message: String,
    has_timestamp: bool,
    kv_count: usize,
    first_kv: Option<(String, String)>,
}

struct InMemoryLogger {
    min_level: LogLevel,
    entries: Mutex<Vec<CollectedLog>>,
}

impl InMemoryLogger {
    const fn new(min_level: LogLevel) -> Self {
        Self {
            min_level,
            entries: Mutex::new(Vec::new()),
        }
    }
}

impl Logger for InMemoryLogger {
    fn is_enabled(&self, level: LogLevel) -> bool {
        level != LogLevel::None && level >= self.min_level
    }

    fn log(&self, record: &LogRecord<'_>) {
        if !self.is_enabled(record.level) {
            return;
        }
        let first_kv = record
            .key_values
            .first()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()));
        let item = CollectedLog {
            level: record.level,
            target: record.target.to_string(),
            message: format!("{}", record.message),
            has_timestamp: record.timestamp.is_some(),
            kv_count: record.key_values.len(),
            first_kv,
        };
        self.entries.lock().push(item);
    }
}

fn handle_logger_custom_in_memory(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mem = Arc::new(InMemoryLogger::new(LogLevel::Warning));
    let shared: Arc<dyn Logger> = Arc::clone(&mem) as Arc<dyn Logger>;

    let filter_ok = !shared.is_enabled(LogLevel::Trace)
        && !shared.is_enabled(LogLevel::Debug)
        && !shared.is_enabled(LogLevel::Information)
        && shared.is_enabled(LogLevel::Warning)
        && shared.is_enabled(LogLevel::Error)
        && shared.is_enabled(LogLevel::Critical)
        && !shared.is_enabled(LogLevel::None);

    // フィルタで落ちるレベルは収集されないこと
    shared.log(&LogRecord::new(
        LogLevel::Information,
        "skip",
        format_args!("ignored"),
    ));
    shared.log(&LogRecord::new(
        LogLevel::None,
        "skip",
        format_args!("ignored_none"),
    ));

    // 有効レベル + timestamp + key_values + マルチバイト UTF-8
    let ts = UtcDateTime::from_ymd_hms_nano(2026, 12, 13, 1, 2, 3, 45_000_000);
    let kvs = [("service", "api"), ("状態", "稼働中")];
    let mut rec = LogRecord::new(
        LogLevel::Warning,
        "app.gateway",
        format_args!("再試行回数={}", 3),
    )
    .with_key_values(&kvs);
    if let Some(t) = ts {
        rec = rec.with_timestamp(t);
    }
    shared.log(&rec);

    // 4 スレッドから並行書き込み
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(4);
    for tid in 0u32..4u32 {
        let log_arc = Arc::clone(&shared);
        if let Some(h) = spawn_thread(move || {
            log_arc.log(&LogRecord::new(
                LogLevel::Error,
                "worker",
                format_args!("thread_{tid}"),
            ));
        }) {
            handles.push(h);
        }
    }
    for h in handles {
        let _ = h.join();
    }

    let guard = mem.entries.lock();
    let count = guard.len();
    let first_ok = match guard.first() {
        Some(e) => {
            e.level == LogLevel::Warning
                && e.target == "app.gateway"
                && e.message == "再試行回数=3"
                && e.has_timestamp
                && e.kv_count == 2
                && e.first_kv.as_ref().map(|(k, v)| (k.as_str(), v.as_str()))
                    == Some(("service", "api"))
        }
        None => false,
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(filter_ok);
        w.write_bool(count == 5);
        w.write_bool(first_ok);
    })
}

fn handle_console_logger_builder_and_filter(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const CONST_LOGGER: ConsoleLogger = ConsoleLogger::new(LogLevel::Warning)
        .with_stderr(true)
        .with_color(ColorChoice::Never)
        .with_jst(true);
    let def_logger = ConsoleLogger::default();

    let def_ok = !def_logger.is_enabled(LogLevel::Trace)
        && !def_logger.is_enabled(LogLevel::Debug)
        && def_logger.is_enabled(LogLevel::Information)
        && def_logger.is_enabled(LogLevel::Warning)
        && def_logger.is_enabled(LogLevel::Error)
        && def_logger.is_enabled(LogLevel::Critical)
        && !def_logger.is_enabled(LogLevel::None);

    let warn_ok = !CONST_LOGGER.is_enabled(LogLevel::Information)
        && CONST_LOGGER.is_enabled(LogLevel::Warning)
        && CONST_LOGGER.is_enabled(LogLevel::Critical)
        && !CONST_LOGGER.is_enabled(LogLevel::None);

    let none_logger = ConsoleLogger::new(LogLevel::None);
    let mut none_disabled = true;
    for lvl in ALL_LEVELS {
        if none_logger.is_enabled(lvl) {
            none_disabled = false;
        }
    }

    // is_enabled == false のレコードはフォーマットも標準出力書込も行わず即復帰するため安全
    CONST_LOGGER.log(&LogRecord::new(
        LogLevel::Debug,
        "suppressed",
        format_args!("must_not_emit"),
    ));
    none_logger.log(&LogRecord::new(
        LogLevel::Critical,
        "suppressed",
        format_args!("must_not_emit"),
    ));

    RpcOutcome::ok_with(|w| {
        w.write_bool(def_ok);
        w.write_bool(warn_ok);
        w.write_bool(none_disabled);
    })
}

fn handle_console_logger_format_record(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let Some(fixed_ts) = UtcDateTime::from_ymd_hms_nano(2026, 12, 13, 1, 2, 3, 45_000_000) else {
        return RpcOutcome::expected_error("固定時刻の構築に失敗しました");
    };

    // 1. UTC & JST フォーマット + KV エスケープ
    let utc_logger = ConsoleLogger::new(LogLevel::Trace).with_color(ColorChoice::Never);
    let jst_logger = utc_logger.with_jst(true);
    let kvs = [
        ("retry", "3"),
        ("msg", "hello world"),
        ("empty", ""),
        ("esc", "a\"b\\c\n\r\t=d"),
    ];
    let rec = LogRecord::new(
        LogLevel::Information,
        "http.server",
        format_args!("処理完了"),
    )
    .with_timestamp(fixed_ts)
    .with_key_values(&kvs);

    let utc_line = utc_logger.format_record(&rec);
    let jst_line = jst_logger.format_record(&rec);
    let expected_utc = "2026-12-13T01:02:03.045Z [INF] [http.server] 処理完了 retry=3 msg=\"hello world\" empty=\"\" esc=\"a\\\"b\\\\c\\n\\r\\t=d\"";
    let expected_jst = "2026-12-13T10:02:03.045+09:00 [INF] [http.server] 処理完了 retry=3 msg=\"hello world\" empty=\"\" esc=\"a\\\"b\\\\c\\n\\r\\t=d\"";
    let utc_jst_ok = utc_line == expected_utc
        && jst_line == expected_jst
        && !utc_line.ends_with('\n')
        && !utc_line.contains('\x1b');

    // 2. 空ターゲット時は [target] が出力されないこと
    let no_target_rec =
        LogRecord::new(LogLevel::Warning, "", format_args!("警告")).with_timestamp(fixed_ts);
    let no_target_line = utc_logger.format_record(&no_target_rec);
    let no_target_ok = no_target_line == "2026-12-13T01:02:03.045Z [WRN] 警告";

    // 3. ColorChoice::Always の ANSI カラーコード検証（全 7 レベル）
    let color_logger = ConsoleLogger::new(LogLevel::Trace).with_color(ColorChoice::Always);
    let color_expected = [
        (LogLevel::Trace, "\x1b[90m", "TRC"),
        (LogLevel::Debug, "\x1b[36m", "DBG"),
        (LogLevel::Information, "\x1b[32m", "INF"),
        (LogLevel::Warning, "\x1b[33m", "WRN"),
        (LogLevel::Error, "\x1b[31m", "ERR"),
        (LogLevel::Critical, "\x1b[91m", "CRT"),
        (LogLevel::None, "\x1b[39m", "NON"),
    ];
    let mut color_ok = true;
    for (lvl, ansi, tag) in color_expected {
        let r = LogRecord::new(lvl, "c", format_args!("m")).with_timestamp(fixed_ts);
        let formatted = color_logger.format_record(&r);
        if !formatted.contains(ansi) || !formatted.contains(tag) {
            color_ok = false;
        }
    }

    // 4. timestamp == None の自動時刻補完および ColorChoice::Auto の動作
    let auto_logger = ConsoleLogger::new(LogLevel::Information).with_color(ColorChoice::Auto);
    let auto_rec = LogRecord::new(LogLevel::Information, "auto", format_args!("現在時刻補完"));
    let auto_line = auto_logger.format_record(&auto_rec);
    let auto_ok = auto_line.contains("Z [INF] [auto] 現在時刻補完") && auto_line.len() >= 25;

    RpcOutcome::ok_with(|w| {
        w.write_bool(utc_jst_ok);
        w.write_bool(no_target_ok);
        w.write_bool(color_ok);
        w.write_bool(auto_ok);
    })
}

fn handle_global_logging_read_and_alias_identity(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    // System::Logging と System::Diagnostics::Logging の型同一性を静的確認
    let _: fn(Arc<dyn Logging::Logger>) = Logging::set_global_logger;
    let _: fn(Arc<dyn DiagLogging::Logger>) = DiagLogging::set_global_logger;
    let _: fn(Arc<dyn Logging::Logger>) -> Result<(), Arc<dyn Logging::Logger>> =
        Logging::try_set_global_logger;
    let _: fn(LogLevel) = DiagLogging::set_max_log_level;

    let max1: Logging::LogLevel = Logging::max_log_level();
    let max2: DiagLogging::LogLevel = DiagLogging::max_log_level();
    let same_level = max1 == max2 && max1 == LogLevel::None;

    let g1: Arc<dyn Logging::Logger> = Logging::global_logger();
    let g2: Arc<dyn DiagLogging::Logger> = DiagLogging::global_logger();
    let mut both_disabled = true;
    for lvl in ALL_LEVELS {
        if g1.is_enabled(lvl) || g2.is_enabled(lvl) {
            both_disabled = false;
        }
    }

    // 初期状態（LogLevel::None / NullLogger）ではフィルタにより無出力で安全に返却される
    let rec = LogRecord::new(LogLevel::Critical, "global", format_args!("noop"));
    Logging::log_record(&rec);
    DiagLogging::log_record(&rec);
    Logging::log(LogLevel::Error, "global", format_args!("noop"));
    DiagLogging::log(LogLevel::Error, "global", format_args!("noop"));
    Logging::log_trace("global", format_args!("t"));
    Logging::log_debug("global", format_args!("d"));
    Logging::log_info("global", format_args!("i"));
    Logging::log_warn("global", format_args!("w"));
    Logging::log_error("global", format_args!("e"));
    Logging::log_critical("global", format_args!("c"));
    DiagLogging::log_info("global", format_args!("alias_i"));

    // エイリアス側型の構築相互互換確認
    let c1: Logging::ConsoleLogger = DiagLogging::ConsoleLogger::new(LogLevel::Information);
    let c2: DiagLogging::ConsoleLogger = c1.with_color(DiagLogging::ColorChoice::Never);
    let n1: Logging::NullLogger = DiagLogging::NullLogger;
    let alias_types_ok =
        c2.is_enabled(LogLevel::Information) && !n1.is_enabled(LogLevel::Critical);

    RpcOutcome::ok_with(|w| {
        w.write_bool(same_level);
        w.write_bool(both_disabled);
        w.write_bool(alias_types_ok);
    })
}
