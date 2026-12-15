use alloc::format;
use dotrs::System::Diagnostics::{ShutdownSignal, Stopwatch};
use dotrs::System::IO::IoErrorKind;
use dotrs::System::Threading::{self, CancellationTokenSource, block_on};
use dotrs::System::TimeSpan;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `Stopwatch` および `ShutdownSignal` のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Diagnostics.Stopwatch.ConstantsAndInit",
        handle_stopwatch_constants_and_init,
    );
    reg.register(
        "System.Diagnostics.Stopwatch.Lifecycle",
        handle_stopwatch_lifecycle,
    );
    reg.register(
        "System.Diagnostics.Stopwatch.StartNewAndMeasure",
        handle_stopwatch_start_new_and_measure,
    );
    reg.register(
        "System.Diagnostics.Stopwatch.TimestampAndElapsed",
        handle_stopwatch_timestamp_and_elapsed,
    );
    reg.register(
        "System.Diagnostics.Stopwatch.GetElapsedTimeBetween",
        handle_stopwatch_get_elapsed_time_between,
    );
    reg.register(
        "System.Diagnostics.ShutdownSignal.NonDestructive",
        handle_shutdown_signal_non_destructive,
    );
    reg.register(
        "System.Diagnostics.ShutdownSignal.WaitWithTokenCanceled",
        handle_shutdown_signal_wait_with_token_canceled,
    );
}

fn handle_stopwatch_constants_and_init(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sw = Stopwatch::new();
    let sw_def = Stopwatch::default();
    let def_ok = !sw_def.is_running()
        && sw_def.elapsed_nanos() == 0
        && sw_def.elapsed_micros() == 0
        && sw_def.elapsed_millis() == 0
        && sw_def.elapsed() == TimeSpan::ZERO;
    if !def_ok {
        return RpcOutcome::expected_error("Stopwatch::default の初期値が不正です");
    }

    RpcOutcome::ok_with(|w| {
        w.write_i64(Stopwatch::FREQUENCY);
        w.write_bool(sw.is_running());
        w.write_i64(i64::try_from(sw.elapsed_nanos()).unwrap_or(i64::MAX));
        w.write_i64(sw.elapsed_millis());
        w.write_i128(sw.elapsed().total_nanos());
    })
}

fn handle_stopwatch_lifecycle(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut sw = Stopwatch::new();
    let r0 = sw.is_running();
    sw.start();
    let r1 = sw.is_running();
    sw.start(); // べき等
    let r2 = sw.is_running();
    sw.stop();
    let r3 = sw.is_running();
    sw.stop(); // べき等
    let r4 = sw.is_running();
    sw.restart();
    let r5 = sw.is_running();
    sw.reset();
    let r6 = sw.is_running();
    let nanos_after_reset = i64::try_from(sw.elapsed_nanos()).unwrap_or(i64::MAX);
    let ms_after_reset = sw.elapsed_millis();

    RpcOutcome::ok_with(|w| {
        w.write_bool(r0);
        w.write_bool(r1);
        w.write_bool(r2);
        w.write_bool(r3);
        w.write_bool(r4);
        w.write_bool(r5);
        w.write_bool(r6);
        w.write_i64(nanos_after_reset);
        w.write_i64(ms_after_reset);
    })
}

fn handle_stopwatch_start_new_and_measure(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let sleep_ms = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    if sleep_ms < 0 {
        return RpcOutcome::expected_error("sleep_ms は非負である必要があります");
    }

    let mut sw = Stopwatch::start_new();
    let running_start = sw.is_running();
    Threading::sleep(TimeSpan::from_millis(i64::from(sleep_ms)));
    sw.stop();
    let running_after_stop = sw.is_running();
    let frozen_ms1 = sw.elapsed_millis();
    let frozen_micros1 = sw.elapsed_micros();
    let frozen_nanos1 = sw.elapsed_nanos();
    let frozen_span1 = sw.elapsed();

    let conv_ok = frozen_micros1 == i64::try_from(frozen_nanos1 / 1_000).unwrap_or(i64::MAX)
        && frozen_ms1 == i64::try_from(frozen_nanos1 / 1_000_000).unwrap_or(i64::MAX)
        && frozen_span1.total_nanos() == i128::from(frozen_nanos1);
    if !conv_ok {
        return RpcOutcome::expected_error("Stopwatch の単位変換整合性が一致しません");
    }

    Threading::sleep(TimeSpan::from_millis(5));
    let frozen_ms2 = sw.elapsed_millis();
    let frozen_nanos2 = sw.elapsed_nanos();

    sw.start();
    Threading::sleep(TimeSpan::from_millis(i64::from(sleep_ms)));
    sw.stop();
    let resumed_nanos = sw.elapsed_nanos();

    sw.restart();
    let running_restart = sw.is_running();
    sw.stop();

    sw.reset();
    let running_reset = sw.is_running();
    let reset_nanos = i64::try_from(sw.elapsed_nanos()).unwrap_or(i64::MAX);

    RpcOutcome::ok_with(|w| {
        w.write_bool(running_start);
        w.write_bool(running_after_stop);
        w.write_bool(frozen_nanos1 > 0);
        w.write_bool(frozen_nanos2 == frozen_nanos1);
        w.write_bool(frozen_ms2 == frozen_ms1);
        w.write_bool(resumed_nanos >= frozen_nanos1);
        w.write_bool(running_restart);
        w.write_bool(running_reset);
        w.write_i64(reset_nanos);
        w.write_i64(sw.elapsed_millis());
        w.write_i64(frozen_ms1);
    })
}

fn handle_stopwatch_timestamp_and_elapsed(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let sleep_ms = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    if sleep_ms < 0 {
        return RpcOutcome::expected_error("sleep_ms は非負である必要があります");
    }

    let t1 = Stopwatch::get_timestamp();
    Threading::sleep(TimeSpan::from_millis(i64::from(sleep_ms)));
    let t2 = Stopwatch::get_timestamp();
    let elapsed = Stopwatch::get_elapsed_time(t1);

    RpcOutcome::ok_with(|w| {
        w.write_u64(t1);
        w.write_u64(t2);
        w.write_i128(elapsed.total_nanos());
    })
}

fn handle_stopwatch_get_elapsed_time_between(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let start_nanos = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let end_nanos = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if start_nanos < 0 || end_nanos < 0 {
        return RpcOutcome::expected_error("負のタイムスタンプは想定外です");
    }

    let diff = Stopwatch::get_elapsed_time_between(start_nanos as u64, end_nanos as u64);

    // const fn 評価および u64::MAX 逆順の非パニック確認
    const CONST_FWD: TimeSpan = Stopwatch::get_elapsed_time_between(1_000_000, 3_500_000);
    const CONST_REV: TimeSpan = Stopwatch::get_elapsed_time_between(u64::MAX, 0);
    if CONST_FWD.total_nanos() != 2_500_000 || !CONST_REV.is_negative() {
        return RpcOutcome::expected_error("const fn による境界計算が不正です");
    }

    RpcOutcome::ok_with(|w| {
        w.write_i64(diff.total_millis());
        w.write_i128(diff.total_nanos());
        w.write_bool(diff.is_negative());
    })
}

fn handle_shutdown_signal_non_destructive(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    // べき等登録
    if let Err(e) = ShutdownSignal::install() {
        return RpcOutcome::expected_error(&format!("install 1回目失敗: {e}"));
    }
    if let Err(e) = ShutdownSignal::install() {
        return RpcOutcome::expected_error(&format!("install 2回目失敗: {e}"));
    }

    let requested_before = ShutdownSignal::is_requested();

    let wait_zero = match ShutdownSignal::wait_timeout(TimeSpan::ZERO) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&format!("wait_timeout(ZERO) 失敗: {e}")),
    };
    let wait_short = match ShutdownSignal::wait_timeout(TimeSpan::from_millis(5)) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&format!("wait_timeout(5ms) 失敗: {e}")),
    };
    let neg_is_invalid_input = match ShutdownSignal::wait_timeout(TimeSpan::from_millis(-1)) {
        Ok(_) => false,
        Err(e) => e.kind() == IoErrorKind::InvalidInput,
    };

    let token = match ShutdownSignal::cancellation_token() {
        Ok(t) => t,
        Err(e) => {
            return RpcOutcome::expected_error(&format!("cancellation_token 取得失敗: {e}"));
        }
    };
    let token2 = match ShutdownSignal::cancellation_token() {
        Ok(t) => t,
        Err(e) => {
            return RpcOutcome::expected_error(&format!("cancellation_token 2回目失敗: {e}"));
        }
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(!requested_before);
        w.write_bool(!wait_zero);
        w.write_bool(!wait_short);
        w.write_bool(neg_is_invalid_input);
        w.write_bool(token.can_be_canceled());
        w.write_bool(!token.is_cancellation_requested());
        w.write_bool(token2.can_be_canceled());
        w.write_bool(!token2.is_cancellation_requested());
    })
}

fn handle_shutdown_signal_wait_with_token_canceled(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pre_canceled = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cts = CancellationTokenSource::new();
    if pre_canceled {
        cts.cancel();
    } else {
        cts.cancel_after_ms(15);
    }
    let token = cts.token();

    let canceled = block_on(async {
        match ShutdownSignal::wait_with_token_async(&token).await {
            Ok(()) => false,
            Err(err) => err.kind() == IoErrorKind::OperationCanceled,
        }
    });

    RpcOutcome::ok_with(|w| {
        w.write_bool(canceled);
    })
}
