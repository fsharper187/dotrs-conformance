use alloc::format;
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
    CancellableDelayTask, CancellationTokenSource, DelayTask, Either2, OperationCanceledError,
    RunTask, Task, TimeoutError, TimeoutTask, WhenAll2, WhenAllVec, WhenAny2, WhenAnyVec, YieldNow,
    block_on,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.Threading.Task` のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Threading.Task.BlockOnAndRun",
        handle_task_block_on_and_run,
    );
    reg.register("System.Threading.Task.Delay", handle_task_delay);
    reg.register(
        "System.Threading.Task.DelayWithToken",
        handle_task_delay_with_token,
    );
    reg.register(
        "System.Threading.Task.WithTimeout",
        handle_task_with_timeout,
    );
    reg.register("System.Threading.Task.WhenAll", handle_task_when_all);
    reg.register("System.Threading.Task.WhenAllVec", handle_task_when_all_vec);
    reg.register("System.Threading.Task.WhenAny", handle_task_when_any);
    reg.register("System.Threading.Task.WhenAnyVec", handle_task_when_any_vec);
    reg.register("System.Threading.Task.YieldNow", handle_task_yield_now);
    reg.register(
        "System.Threading.Task.DotrsCombinatorDetails",
        handle_task_dotrs_combinator_details,
    );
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
