use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use dotrs::System::IO::{IoError, IoErrorKind};
use dotrs::System::Threading::{
    AcquireFuture, AsyncMutex, AsyncMutexGuard, AsyncMutexLockFuture, AsyncSemaphore,
    CancellableAcquireFuture, CancellableAsyncMutexLockFuture, CancellableDelayTask,
    CancellableNextTickFuture, CancellableOwnedAcquireFuture, CancellationToken,
    CancellationTokenSource, CancelledFuture, DelayTask, Either2, NextTickFuture,
    OperationCanceledError, OwnedAcquireFuture, OwnedSemaphorePermit, PeriodicTimer, RunTask,
    SemaphorePermit, Task, TimeoutError, TimeoutTask, WhenAll2, WhenAllVec, WhenAny2, WhenAnyVec,
    YieldNow, block_on,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.Threading`（非同期タスク・キャンセルトークン・タイマー・非同期同期プリミティブ）のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Threading.Task.BlockOnAndRun", handle_task_block_on_and_run);
    reg.register("System.Threading.Task.Delay", handle_task_delay);
    reg.register("System.Threading.Task.DelayWithToken", handle_task_delay_with_token);
    reg.register("System.Threading.Task.WithTimeout", handle_task_with_timeout);
    reg.register("System.Threading.Task.WhenAll", handle_task_when_all);
    reg.register("System.Threading.Task.WhenAllVec", handle_task_when_all_vec);
    reg.register("System.Threading.Task.WhenAny", handle_task_when_any);
    reg.register("System.Threading.Task.WhenAnyVec", handle_task_when_any_vec);
    reg.register("System.Threading.Task.YieldNow", handle_task_yield_now);
    reg.register("System.Threading.Task.DotrsCombinatorDetails", handle_task_dotrs_combinator_details);

    reg.register("System.Threading.CancellationTokenSource.BasicAndCheck", handle_cts_basic_and_check);
    reg.register("System.Threading.CancellationTokenSource.Linked", handle_cts_linked);
    reg.register(
        "System.Threading.CancellationTokenSource.CancelAfterAndCancelled",
        handle_cts_cancel_after_and_cancelled,
    );
    reg.register("System.Threading.CancellationTokenSource.DotrsErrorDetails", handle_cts_dotrs_error_details);

    reg.register("System.Threading.PeriodicTimer.CreateZero", handle_periodic_timer_create_zero);
    reg.register("System.Threading.PeriodicTimer.TicksAndClose", handle_periodic_timer_ticks_and_close);
    reg.register("System.Threading.PeriodicTimer.WithToken", handle_periodic_timer_with_token);
    reg.register("System.Threading.PeriodicTimer.DotrsExtensions", handle_periodic_timer_dotrs_extensions);

    reg.register("System.Threading.AsyncMutex.BasicAndLifecycle", handle_async_mutex_basic_and_lifecycle);
    reg.register("System.Threading.AsyncMutex.ConcurrentAndCancel", handle_async_mutex_concurrent_and_cancel);

    reg.register("System.Threading.AsyncSemaphore.BasicAndTry", handle_semaphore_basic_and_try);
    reg.register("System.Threading.AsyncSemaphore.ConcurrentCap", handle_semaphore_concurrent_cap);
    reg.register("System.Threading.AsyncSemaphore.AcquireWithToken", handle_semaphore_acquire_with_token);
    reg.register("System.Threading.AsyncSemaphore.DotrsOwnedAndForget", handle_semaphore_dotrs_owned_and_forget);
}

async fn delayed_i32(delay_ms: u32, val: i32) -> i32 {
    if delay_ms > 0 {
        Task::delay(delay_ms).await;
    }
    val
}

struct LoserDropProbe {
    delay: DelayTask,
    completed: bool,
    aborted_drops: Arc<AtomicUsize>,
    value: i32,
}

impl Future for LoserDropProbe {
    type Output = i32;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.delay).poll(cx) {
            Poll::Ready(()) => {
                self.completed = true;
                Poll::Ready(self.value)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for LoserDropProbe {
    fn drop(&mut self) {
        if !self.completed {
            self.aborted_drops.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn handle_task_block_on_and_run(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_try_run = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let t1: RunTask<i32> = if use_try_run {
        match Task::try_run(move || {
            block_on(async move {
                Task::delay(5).await;
                a.wrapping_add(b)
            })
        }) {
            Some(task) => task,
            None => return RpcOutcome::expected_error("TryRunReturnedNone"),
        }
    } else {
        Task::run(move || {
            block_on(async move {
                Task::delay(5).await;
                a.wrapping_add(b)
            })
        })
    };
    let t2: RunTask<i32> = Task::run(move || a.wrapping_mul(2));

    let (sum, doubled) = block_on(Task::when_all(t1, t2));
    RpcOutcome::ok_with(|w| {
        w.write_i32(sum);
        w.write_i32(doubled);
    })
}

fn handle_task_delay(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let millis = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let fut: DelayTask = Task::delay(millis);
    block_on(fut);
    RpcOutcome::ok_with(|w| w.write_bool(true))
}

fn handle_task_delay_with_token(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let delay_ms = match reader.read_u32() {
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

    let cts = CancellationTokenSource::new();
    let token = cts.token();
    match cancel_mode {
        0 => {}
        1 => cts.cancel(),
        2 => cts.cancel_after_ms(cancel_after_ms),
        _ => return RpcOutcome::fatal("不明な cancel_mode です"),
    }

    let fut: CancellableDelayTask = Task::delay_with_token(delay_ms, &token);
    match block_on(fut) {
        Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(OperationCanceledError) => RpcOutcome::expected_error("OperationCanceledError"),
    }
}

fn handle_task_with_timeout(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let use_duration = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let timeout_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let work_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let immediate = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = if use_duration {
        let dur = Duration::from_millis(u64::from(timeout_ms));
        if immediate {
            block_on(Task::with_timeout(dur, async move { val }))
        } else {
            block_on(Task::with_timeout(dur, delayed_i32(work_ms, val)))
        }
    } else if immediate {
        block_on(Task::with_timeout_ms(timeout_ms, async move { val }))
    } else {
        block_on(Task::with_timeout_ms(timeout_ms, delayed_i32(work_ms, val)))
    };

    match res {
        Ok(v) => RpcOutcome::ok_with(|w| w.write_i32(v)),
        Err(TimeoutError) => RpcOutcome::expected_error("TimeoutError"),
    }
}

fn handle_task_when_all(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let d1_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v1 = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let d2_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v2 = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let f1 = delayed_i32(d1_ms, v1);
    let f2 = async move {
        if d2_ms > 0 {
            Task::delay(d2_ms).await;
        }
        v2
    };
    let fut: WhenAll2<_, _> = Task::when_all(f1, f2);
    let (r1, r2) = block_on(fut);

    RpcOutcome::ok_with(|w| {
        w.write_i32(r1);
        w.write_str(&r2);
    })
}

fn handle_task_when_all_vec(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let delays = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let values = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    if delays.len() != values.len() {
        return RpcOutcome::fatal("delays と values の要素数が一致しません");
    }

    let mut tasks = Vec::with_capacity(delays.len());
    for (d, v) in delays.iter().zip(values.iter()) {
        let ms = u32::try_from(*d).unwrap_or(0);
        tasks.push(delayed_i32(ms, *v));
    }

    let fut: WhenAllVec<_> = Task::when_all_vec(tasks);
    let results = block_on(fut);
    RpcOutcome::ok_with(|w| w.write_i32_array(&results))
}

fn handle_task_when_any(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let d1_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v1 = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let d2_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v2 = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let immediate_both = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let outcome = if immediate_both {
        let fut: WhenAny2<_, _> = Task::when_any(async move { v1 }, async move { v2 });
        block_on(fut)
    } else {
        let f1 = delayed_i32(d1_ms, v1);
        let f2 = async move {
            if d2_ms > 0 {
                Task::delay(d2_ms).await;
            }
            v2
        };
        let fut: WhenAny2<_, _> = Task::when_any(f1, f2);
        block_on(fut)
    };

    match outcome {
        Either2::First(val) => RpcOutcome::ok_with(|w| {
            w.write_u8(1);
            w.write_str(&format!("{val}"));
        }),
        Either2::Second(text) => RpcOutcome::ok_with(|w| {
            w.write_u8(2);
            w.write_str(&text);
        }),
    }
}

fn handle_task_when_any_vec(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let delays = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let values = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    if delays.len() != values.len() || delays.is_empty() {
        return RpcOutcome::fatal("WhenAnyVec の入力配列が不正です");
    }

    let mut tasks = Vec::with_capacity(delays.len());
    for (d, v) in delays.iter().zip(values.iter()) {
        let ms = u32::try_from(*d).unwrap_or(0);
        tasks.push(delayed_i32(ms, *v));
    }

    let fut: WhenAnyVec<_> = Task::when_any_vec(tasks);
    match block_on(fut) {
        Some((idx, val)) => RpcOutcome::ok_with(|w| {
            w.write_u32(u32::try_from(idx).unwrap_or(u32::MAX));
            w.write_i32(val);
        }),
        None => RpcOutcome::expected_error("EmptyWhenAnyVec"),
    }
}

fn handle_task_yield_now(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    block_on(Task::when_all(
        async {
            Task::yield_now().await;
        },
        async {
            Task::yield_now().await;
        },
    ));
    RpcOutcome::ok_with(|w| w.write_bool(true))
}

fn handle_task_dotrs_combinator_details(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match mode {
        0 => {
            let empty_res: Option<(usize, ())> =
                block_on(Task::when_any_vec(Vec::<DelayTask>::new()));
            if empty_res.is_some() {
                return RpcOutcome::expected_error("EmptyWhenAnyVecShouldBeNone");
            }

            let aborted2 = Arc::new(AtomicUsize::new(0));
            let res2 = block_on(Task::when_any(
                LoserDropProbe {
                    delay: Task::delay(5),
                    completed: false,
                    aborted_drops: Arc::clone(&aborted2),
                    value: 1,
                },
                LoserDropProbe {
                    delay: Task::delay(400),
                    completed: false,
                    aborted_drops: Arc::clone(&aborted2),
                    value: 2,
                },
            ));
            let drops2 = aborted2.load(Ordering::SeqCst);
            if !matches!(res2, Either2::First(1)) || drops2 != 1 {
                return RpcOutcome::expected_error("WhenAnyLoserDropMismatch");
            }

            let aborted_vec = Arc::new(AtomicUsize::new(0));
            let probes = vec![
                LoserDropProbe {
                    delay: Task::delay(400),
                    completed: false,
                    aborted_drops: Arc::clone(&aborted_vec),
                    value: 10,
                },
                LoserDropProbe {
                    delay: Task::delay(5),
                    completed: false,
                    aborted_drops: Arc::clone(&aborted_vec),
                    value: 20,
                },
                LoserDropProbe {
                    delay: Task::delay(400),
                    completed: false,
                    aborted_drops: Arc::clone(&aborted_vec),
                    value: 30,
                },
            ];
            let res_vec = block_on(Task::when_any_vec(probes));
            let drops_vec = aborted_vec.load(Ordering::SeqCst);
            if res_vec != Some((1, 20)) || drops_vec != 2 {
                return RpcOutcome::expected_error("WhenAnyVecLoserDropMismatch");
            }

            RpcOutcome::ok_with(|w| w.write_bool(true))
        }
        1 => {
            let mut y: YieldNow = Task::yield_now();
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let p1 = matches!(Pin::new(&mut y).poll(&mut cx), Poll::Pending);
            let p2 = matches!(Pin::new(&mut y).poll(&mut cx), Poll::Ready(()));

            let mut to_fut: TimeoutTask<DelayTask> = Task::with_timeout_ms(200, Task::delay(5));
            let _ = Pin::new(&mut to_fut).poll(&mut cx);
            let to_ok = block_on(to_fut).is_ok();

            let err = TimeoutError;
            let disp = format!("{err}");
            let io_err: IoError = err.into();
            let ok = p1
                && p2
                && to_ok
                && disp == "操作がタイムアウトしました"
                && io_err.kind() == IoErrorKind::TimedOut;

            if !ok {
                return RpcOutcome::expected_error("CombinatorDetailsCheckFailed");
            }
            RpcOutcome::ok_with(|w| w.write_bool(true))
        }
        _ => RpcOutcome::fatal("不明な mode です"),
    }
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

fn handle_async_mutex_basic_and_lifecycle(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const CONST_MTX: AsyncMutex<u32> = AsyncMutex::new(10);
    let const_val = CONST_MTX.try_lock().map(|g| *g);

    let default_mtx: AsyncMutex<i32> = AsyncMutex::default();
    let default_val = default_mtx.try_lock().map(|g| *g);

    let mut mtx = AsyncMutex::from(String::from("async"));
    mtx.get_mut().push_str("-ok");
    let unlocked_dbg = format!("{mtx:?}");

    let contended_is_none;
    let locked_dbg;
    {
        let guard: Option<AsyncMutexGuard<'_, String>> = mtx.try_lock();
        if guard.is_none() {
            return RpcOutcome::expected_error("TryLockUnexpectedNone");
        }
        contended_is_none = mtx.try_lock().is_none();
        locked_dbg = format!("{mtx:?}");
    }

    let reacquired = mtx.try_lock().is_some();
    let inner = mtx.into_inner();

    let ok = const_val == Some(10)
        && default_val == Some(0)
        && unlocked_dbg.contains("async-ok")
        && contended_is_none
        && locked_dbg.contains("<locked>")
        && reacquired
        && inner == "async-ok";

    if !ok {
        return RpcOutcome::expected_error("AsyncMutexBasicFailed");
    }
    RpcOutcome::ok_with(|w| w.write_bool(true))
}

fn handle_async_mutex_concurrent_and_cancel(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mtx = Arc::new(AsyncMutex::new(0u32));
    let mut tasks = Vec::with_capacity(6);
    for _ in 0..6 {
        let shared = Arc::clone(&mtx);
        tasks.push(async move {
            let mut guard = shared.lock_async().await;
            let cur = *guard;
            Task::delay(5).await;
            *guard = cur.saturating_add(1);
        });
    }
    block_on(Task::when_all_vec(tasks));
    let sum = *block_on(mtx.lock_async());

    let mtx2 = AsyncMutex::new(100u32);
    let held = mtx2.try_lock();
    if held.is_none() {
        return RpcOutcome::expected_error("HeldTryLockFailed");
    }

    let cts_pre = CancellationTokenSource::new();
    cts_pre.cancel();
    let tok_pre = cts_pre.token();
    let pre_res = block_on(mtx2.lock_with_token_async(&tok_pre));

    let cts_delay = CancellationTokenSource::new();
    let tok_delay = cts_delay.token();
    cts_delay.cancel_after_ms(10);
    let cancel_fut: CancellableAsyncMutexLockFuture<'_, u32> = mtx2.lock_with_token_async(&tok_delay);
    let delay_res = block_on(cancel_fut);

    let drop_fut: AsyncMutexLockFuture<'_, u32> = mtx2.lock_async();
    let race = block_on(Task::when_any(drop_fut, Task::delay(5)));
    drop(held);

    let cts_ok = CancellationTokenSource::new();
    let tok_ok = cts_ok.token();
    let unlocked_res = block_on(mtx2.lock_with_token_async(&tok_ok));
    let got_after_drop = unlocked_res.map(|g| *g).ok();

    let ok = sum == 6
        && matches!(pre_res, Err(OperationCanceledError))
        && matches!(delay_res, Err(OperationCanceledError))
        && matches!(race, Either2::Second(()))
        && got_after_drop == Some(100);

    if !ok {
        return RpcOutcome::expected_error("AsyncMutexConcurrentFailed");
    }
    RpcOutcome::ok_with(|w| w.write_bool(true))
}

fn handle_semaphore_basic_and_try(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match op {
        0 => {
            let sem = AsyncSemaphore::new(initial as usize);
            let mut permits: Vec<SemaphorePermit<'_>> = Vec::with_capacity(initial as usize);
            for _ in 0..initial {
                if let Some(p) = sem.try_acquire() {
                    permits.push(p);
                }
            }
            let acquired = u32::try_from(permits.len()).unwrap_or(u32::MAX);
            let extra = sem.try_acquire().is_some();
            drop(permits);
            let final_count = u32::try_from(sem.available_permits()).unwrap_or(u32::MAX);

            RpcOutcome::ok_with(|w| {
                w.write_u32(acquired);
                w.write_bool(extra);
                w.write_u32(final_count);
            })
        }
        1 => {
            let sem = AsyncSemaphore::new(0);
            sem.add_permits(3);
            let p1 = sem.try_acquire();
            let got1 = p1.is_some();
            let during_is_2 = sem.available_permits() == 2;
            drop(p1);
            let final_count = u32::try_from(sem.available_permits()).unwrap_or(u32::MAX);

            RpcOutcome::ok_with(|w| {
                w.write_u32(if got1 { 1 } else { 0 });
                w.write_bool(during_is_2);
                w.write_u32(final_count);
            })
        }
        _ => RpcOutcome::fatal("不明な op です"),
    }
}

fn handle_semaphore_concurrent_cap(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let permits = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let task_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let hold_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sem = Arc::new(AsyncSemaphore::new(permits as usize));
    let active = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::with_capacity(task_count as usize);

    for _ in 0..task_count {
        let s = Arc::clone(&sem);
        let a = Arc::clone(&active);
        let m = Arc::clone(&max_seen);
        tasks.push(async move {
            let fut: AcquireFuture<'_> = s.acquire_async();
            let _permit = fut.await;
            let cur = a.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            let _ = m.fetch_max(cur, Ordering::SeqCst);
            Task::delay(hold_ms).await;
            a.fetch_sub(1, Ordering::SeqCst);
        });
    }

    block_on(Task::when_all_vec(tasks));
    let max_u32 = u32::try_from(max_seen.load(Ordering::SeqCst)).unwrap_or(u32::MAX);
    let final_u32 = u32::try_from(sem.available_permits()).unwrap_or(u32::MAX);

    RpcOutcome::ok_with(|w| {
        w.write_u32(max_u32);
        w.write_u32(final_u32);
    })
}

fn handle_semaphore_acquire_with_token(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_u32() {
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

    let sem = AsyncSemaphore::new(initial as usize);
    let cts = CancellationTokenSource::new();
    let token = cts.token();
    let held = match cancel_mode {
        0 => None,
        1 => {
            cts.cancel();
            None
        }
        2 => {
            let p = sem.try_acquire();
            cts.cancel_after_ms(cancel_after_ms);
            p
        }
        _ => return RpcOutcome::fatal("不明な cancel_mode です"),
    };

    let fut: CancellableAcquireFuture<'_> = sem.acquire_with_token_async(&token);
    let res = block_on(fut);
    drop(held);

    match res {
        Ok(p) => {
            drop(p);
            RpcOutcome::ok_with(|w| w.write_bool(true))
        }
        Err(OperationCanceledError) => RpcOutcome::expected_error("OperationCanceledError"),
    }
}

fn handle_semaphore_dotrs_owned_and_forget(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sem_borrow = AsyncSemaphore::new(2);
    let Some(p_forget) = sem_borrow.try_acquire() else {
        return RpcOutcome::expected_error("BorrowTryAcquireFailed");
    };
    p_forget.forget();
    let after_borrow_forget = sem_borrow.available_permits() == 1;

    let sem = Arc::new(AsyncSemaphore::new(2));
    let Some(owned_forget): Option<OwnedSemaphorePermit> = sem.try_acquire_owned() else {
        return RpcOutcome::expected_error("OwnedTryAcquireFailed");
    };
    owned_forget.forget();
    let no_arc_leak = Arc::strong_count(&sem) == 1 && sem.available_permits() == 1;

    let owned_fut: OwnedAcquireFuture = Arc::clone(&sem).acquire_owned_async();
    let p_owned = block_on(owned_fut);
    let during_owned = sem.available_permits() == 0;

    let cts = CancellationTokenSource::new();
    let tok = cts.token();
    cts.cancel_after_ms(10);
    let cancel_owned_fut: CancellableOwnedAcquireFuture =
        Arc::clone(&sem).acquire_owned_with_token_async(&tok);
    let canceled_owned = matches!(block_on(cancel_owned_fut), Err(OperationCanceledError));
    drop(p_owned);

    let race = block_on(Task::when_any(sem_borrow.acquire_async(), Task::delay(5)));
    let race_ok = matches!(race, Either2::First(_));

    let sem_wait_drop = AsyncSemaphore::new(0);
    let race_zero = block_on(Task::when_any(sem_wait_drop.acquire_async(), Task::delay(5)));
    sem_wait_drop.add_permits(1);
    let no_lost_permit = matches!(race_zero, Either2::Second(())) && sem_wait_drop.available_permits() == 1;

    let sem_sat = AsyncSemaphore::new(1);
    sem_sat.add_permits(usize::MAX);
    let sat_ok = sem_sat.available_permits() == usize::MAX;

    let ok = after_borrow_forget
        && no_arc_leak
        && during_owned
        && canceled_owned
        && race_ok
        && no_lost_permit
        && sat_ok;

    if !ok {
        return RpcOutcome::expected_error("AsyncSemaphoreOwnedForgetFailed");
    }
    RpcOutcome::ok_with(|w| w.write_bool(true))
}
