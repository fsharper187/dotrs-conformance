use alloc::format;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use dotrs::System::IO::{IoError, IoErrorKind};
use dotrs::System::Threading::{
    CancellableNextTickFuture, CancellationToken, CancellationTokenSource, CancelledFuture,
    NextTickFuture, OperationCanceledError, PeriodicTimer, block_on,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `CancellationTokenSource` および `PeriodicTimer` のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Threading.CancellationTokenSource.BasicAndCheck",
        handle_cts_basic_and_check,
    );
    reg.register(
        "System.Threading.CancellationTokenSource.Linked",
        handle_cts_linked,
    );
    reg.register(
        "System.Threading.CancellationTokenSource.CancelAfterAndCancelled",
        handle_cts_cancel_after_and_cancelled,
    );
    reg.register(
        "System.Threading.CancellationTokenSource.DotrsErrorDetails",
        handle_cts_dotrs_error_details,
    );

    reg.register(
        "System.Threading.PeriodicTimer.CreateZero",
        handle_periodic_timer_create_zero,
    );
    reg.register(
        "System.Threading.PeriodicTimer.TicksAndClose",
        handle_periodic_timer_ticks_and_close,
    );
    reg.register(
        "System.Threading.PeriodicTimer.WithToken",
        handle_periodic_timer_with_token,
    );
    reg.register(
        "System.Threading.PeriodicTimer.DotrsExtensions",
        handle_periodic_timer_dotrs_extensions,
    );
}

fn handle_cts_basic_and_check(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match op {
        0 => {
            let none = CancellationToken::none();
            let cts = CancellationTokenSource::default();
            let token = cts.token();
            let before = cts.is_cancellation_requested();
            cts.cancel();
            let after1 = cts.is_cancellation_requested() && token.is_cancellation_requested();
            cts.cancel();
            let after2 = cts.is_cancellation_requested() && token.is_cancellation_requested();

            RpcOutcome::ok_with(|w| {
                w.write_bool(!none.can_be_canceled());
                w.write_bool(!none.is_cancellation_requested());
                w.write_bool(!before);
                w.write_bool(token.can_be_canceled());
                w.write_bool(after1 && after2);
            })
        }
        1 => {
            let cts = CancellationTokenSource::new();
            match cts.token().check() {
                Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(OperationCanceledError) => RpcOutcome::expected_error("OperationCanceledError"),
            }
        }
        2 => {
            let cts = CancellationTokenSource::new();
            cts.cancel();
            match cts.token().check() {
                Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(OperationCanceledError) => RpcOutcome::expected_error("OperationCanceledError"),
            }
        }
        _ => RpcOutcome::fatal("不明な op です"),
    }
}

fn handle_cts_linked(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match scenario {
        0 => {
            let p1 = CancellationTokenSource::new();
            let p2 = CancellationTokenSource::new();
            let tokens = [p1.token(), p2.token(), CancellationToken::none()];
            let linked = CancellationTokenSource::create_linked(&tokens);

            let b0 = !linked.is_cancellation_requested();
            p2.cancel();
            let b1 = linked.is_cancellation_requested();
            let b2 = !p1.is_cancellation_requested();
            let b3 = linked.token().is_cancellation_requested();

            RpcOutcome::ok_with(|w| {
                w.write_bool(b0);
                w.write_bool(b1);
                w.write_bool(b2);
                w.write_bool(b3);
            })
        }
        1 => {
            let p1 = CancellationTokenSource::new();
            let p2 = CancellationTokenSource::new();
            let linked = CancellationTokenSource::create_linked2(&p1.token(), &p2.token());
            linked.cancel();
            RpcOutcome::ok_with(|w| {
                w.write_bool(linked.is_cancellation_requested());
                w.write_bool(!p1.is_cancellation_requested());
                w.write_bool(!p2.is_cancellation_requested());
                w.write_bool(true);
            })
        }
        2 => {
            let p1 = CancellationTokenSource::new();
            let p2 = CancellationTokenSource::new();
            p1.cancel();
            let linked = CancellationTokenSource::create_linked(&[p1.token(), p2.token()]);
            RpcOutcome::ok_with(|w| {
                w.write_bool(linked.is_cancellation_requested());
                w.write_bool(linked.token().is_cancellation_requested());
                w.write_bool(!p2.is_cancellation_requested());
                w.write_bool(true);
            })
        }
        3 => {
            let linked = CancellationTokenSource::create_linked(&[]);
            let b0 = !linked.is_cancellation_requested();
            let b1 = linked.token().can_be_canceled();
            linked.cancel();
            let b2 = linked.is_cancellation_requested();
            RpcOutcome::ok_with(|w| {
                w.write_bool(b0);
                w.write_bool(b1);
                w.write_bool(b2);
                w.write_bool(true);
            })
        }
        _ => RpcOutcome::fatal("不明な scenario です"),
    }
}

fn handle_cts_cancel_after_and_cancelled(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let delay_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cts = CancellationTokenSource::new();
    let token = cts.token();
    let fut: CancelledFuture = token.cancelled();
    cts.cancel_after_ms(delay_ms);
    block_on(fut);

    RpcOutcome::ok_with(|w| w.write_bool(token.is_cancellation_requested()))
}

fn handle_cts_dotrs_error_details(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let disp = format!("{OperationCanceledError}");
    let io_err: IoError = OperationCanceledError.into();
    let none_tok = CancellationToken::default();
    let mut none_fut: CancelledFuture = none_tok.cancelled();
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let none_pending = matches!(Pin::new(&mut none_fut).poll(&mut cx), Poll::Pending);

    let cts = CancellationTokenSource::new();
    cts.cancel();
    let mut done_fut: CancelledFuture = cts.token().cancelled();
    let done_ready = matches!(Pin::new(&mut done_fut).poll(&mut cx), Poll::Ready(()));

    let ok = disp == "操作はキャンセルされました"
        && io_err.kind() == IoErrorKind::OperationCanceled
        && none_pending
        && done_ready;

    if !ok {
        return RpcOutcome::expected_error("OperationCanceledErrorDetailsFailed");
    }
    RpcOutcome::ok_with(|w| w.write_bool(true))
}

fn handle_periodic_timer_create_zero(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let timer = match kind {
        0 => PeriodicTimer::create(Duration::ZERO),
        1 => PeriodicTimer::from_millis(0),
        _ => return RpcOutcome::fatal("不明な kind です"),
    };
    RpcOutcome::ok_with(|w| w.write_bool(timer.is_some()))
}

fn handle_periodic_timer_ticks_and_close(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let period_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let tick_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let Some(mut timer) = PeriodicTimer::from_millis(u64::from(period_ms)) else {
        return RpcOutcome::expected_error("PeriodicTimerCreateFailed");
    };
    let actual_ms = u64::try_from(timer.period().as_millis()).unwrap_or(u64::MAX);
    let mut fired = 0u32;
    for _ in 0..tick_count {
        if block_on(timer.wait_for_next_tick_async()) {
            fired = fired.saturating_add(1);
        } else {
            break;
        }
    }

    timer.close();
    let after_close = block_on(timer.wait_for_next_tick_async());
    RpcOutcome::ok_with(|w| {
        w.write_u64(actual_ms);
        w.write_u32(fired);
        w.write_bool(after_close);
    })
}

fn handle_periodic_timer_with_token(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let period_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let cancel_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let cancel_after_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let Some(mut timer) = PeriodicTimer::create(Duration::from_millis(u64::from(period_ms))) else {
        return RpcOutcome::expected_error("PeriodicTimerCreateFailed");
    };
    let cts = CancellationTokenSource::new();
    let token = cts.token();
    match cancel_mode {
        0 => {}
        1 => cts.cancel(),
        2 => cts.cancel_after_ms(cancel_after_ms),
        _ => return RpcOutcome::fatal("不明な cancel_mode です"),
    }

    let fut: CancellableNextTickFuture<'_> = timer.wait_for_next_tick_with_token_async(&token);
    match block_on(fut) {
        Ok(ticked) => RpcOutcome::ok_with(|w| w.write_bool(ticked)),
        Err(OperationCanceledError) => RpcOutcome::expected_error("OperationCanceledError"),
    }
}

fn handle_periodic_timer_dotrs_extensions(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if PeriodicTimer::create(Duration::from_nanos(500)).is_some() {
        return RpcOutcome::expected_error("SubMicrosecondShouldBeNone");
    }

    let Some(mut timer) = PeriodicTimer::from_millis(12) else {
        return RpcOutcome::expected_error("TimerCreateFailed");
    };
    let before_close = timer.is_closed();

    {
        let mut fut: NextTickFuture<'_> = timer.wait_for_next_tick_async();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let _ = Pin::new(&mut fut).poll(&mut cx);
    }

    timer.reset();
    let tick_ok = block_on(timer.wait_for_next_tick_async());

    timer.close();
    let after_close = timer.is_closed();
    let cts = CancellationTokenSource::new();
    let token = cts.token();
    let closed_with_token = block_on(timer.wait_for_next_tick_with_token_async(&token));

    let ok = !before_close && tick_ok && after_close && closed_with_token == Ok(false);
    if !ok {
        return RpcOutcome::expected_error("PeriodicTimerExtensionsFailed");
    }
    RpcOutcome::ok_with(|w| w.write_bool(true))
}
