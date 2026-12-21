use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use dotrs::System::Threading::{
    AcquireFuture, AsyncMutex, AsyncMutexGuard, AsyncMutexLockFuture, AsyncSemaphore,
    CancellableAcquireFuture, CancellableAsyncMutexLockFuture, CancellableOwnedAcquireFuture,
    CancellationTokenSource, Either2, OperationCanceledError, OwnedAcquireFuture,
    OwnedSemaphorePermit, SemaphorePermit, Task, block_on,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `AsyncMutex` および `AsyncSemaphore` のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Threading.AsyncMutex.BasicAndLifecycle",
        handle_async_mutex_basic_and_lifecycle,
    );
    reg.register(
        "System.Threading.AsyncMutex.ConcurrentAndCancel",
        handle_async_mutex_concurrent_and_cancel,
    );

    reg.register(
        "System.Threading.AsyncSemaphore.BasicAndTry",
        handle_semaphore_basic_and_try,
    );
    reg.register(
        "System.Threading.AsyncSemaphore.ConcurrentCap",
        handle_semaphore_concurrent_cap,
    );
    reg.register(
        "System.Threading.AsyncSemaphore.AcquireWithToken",
        handle_semaphore_acquire_with_token,
    );
    reg.register(
        "System.Threading.AsyncSemaphore.DotrsOwnedAndForget",
        handle_semaphore_dotrs_owned_and_forget,
    );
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
    let cancel_fut: CancellableAsyncMutexLockFuture<'_, u32> =
        mtx2.lock_with_token_async(&tok_delay);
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
    let race_zero = block_on(Task::when_any(
        sem_wait_drop.acquire_async(),
        Task::delay(5),
    ));
    sem_wait_drop.add_permits(1);
    let no_lost_permit =
        matches!(race_zero, Either2::Second(())) && sem_wait_drop.available_permits() == 1;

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
