use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;
use dotrs::System::Diagnostics::Stopwatch;
use dotrs::System::Threading::{
    Condvar, Mutex, MutexGuard, ThreadHandle, WaitTimeoutResult, current_thread_id, sleep,
    sleep_ms, spawn_thread,
};
use dotrs::System::TimeSpan;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

static STATIC_MUTEX: Mutex<i32> = Mutex::new(777);
static STATIC_CONDVAR: Condvar = Condvar::new();

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Threading.Thread.SpawnAndJoin",
        handle_thread_spawn_and_join,
    );
    reg.register(
        "System.Threading.Thread.HandleDropDetaches",
        handle_thread_handle_drop_detaches,
    );
    reg.register(
        "System.Threading.Thread.CurrentThreadIdUnique",
        handle_current_thread_id_unique,
    );
    reg.register("System.Threading.Thread.Sleep", handle_thread_sleep);
    reg.register(
        "System.Threading.Thread.SleepNegativeOneMsDotrs",
        handle_thread_sleep_neg_one_ms_dotrs,
    );
    reg.register("System.Threading.Thread.SleepMs", handle_thread_sleep_ms);

    reg.register(
        "System.Threading.Mutex.StaticAndBasic",
        handle_mutex_static_and_basic,
    );
    reg.register(
        "System.Threading.Mutex.ConcurrentIncrement",
        handle_mutex_concurrent_increment,
    );
    reg.register(
        "System.Threading.Mutex.CrossThreadTryLock",
        handle_mutex_cross_thread_try_lock,
    );
    reg.register(
        "System.Threading.Mutex.SameThreadTryLock",
        handle_mutex_same_thread_try_lock,
    );

    reg.register(
        "System.Threading.Condvar.WaitNotifyOne",
        handle_condvar_wait_notify_one,
    );
    reg.register(
        "System.Threading.Condvar.NotifyAll",
        handle_condvar_notify_all,
    );
    reg.register(
        "System.Threading.Condvar.WaitTimeout",
        handle_condvar_wait_timeout,
    );
    reg.register(
        "System.Threading.Condvar.WaitTimeoutRawSemantics",
        handle_condvar_wait_timeout_raw_semantics,
    );
    reg.register(
        "System.Threading.Condvar.DotrsExtras",
        handle_condvar_dotrs_extras,
    );
}

fn handle_thread_spawn_and_join(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let thread_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let work_iters = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let shared = Arc::new(Mutex::new((0i64, 0u32)));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(thread_count as usize);

    for idx in 0..thread_count {
        let state = Arc::clone(&shared);
        let Some(handle) = spawn_thread(move || {
            let mut local = 0i64;
            for k in 0..work_iters {
                local += (idx as i64) + 1 + (k as i64);
            }
            let mut guard = state.lock();
            guard.0 += local;
            guard.1 = guard.1.saturating_add(1);
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(handle);
    }

    let mut all_joined = true;
    for h in handles {
        if !h.join() {
            all_joined = false;
        }
    }

    let guard = shared.lock();
    let total_sum = guard.0;
    let completed = guard.1;

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_joined);
        w.write_u32(completed);
        w.write_i64(total_sum);
    })
}

fn handle_thread_handle_drop_detaches(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let expected_magic = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let pair = Arc::new((Mutex::new(None::<i32>), Condvar::new()));
    let worker_pair = Arc::clone(&pair);

    let Some(handle) = spawn_thread(move || {
        sleep_ms(5);
        let (lock, cvar) = &*worker_pair;
        let mut slot = lock.lock();
        *slot = Some(expected_magic);
        drop(slot);
        cvar.notify_one();
    }) else {
        return RpcOutcome::expected_error("スレッド起動に失敗しました");
    };

    // join() を呼ばずに破棄し、デタッチ後もスレッド実行が完走することを確認します。
    drop(handle);

    let (lock, cvar) = &*pair;
    let mut slot = lock.lock();
    while slot.is_none() {
        slot = cvar.wait(slot);
    }
    let observed = (*slot).unwrap_or(0);

    RpcOutcome::ok_with(|w| w.write_i32(observed))
}

fn handle_current_thread_id_unique(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let worker_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let main_tid = current_thread_id();
    let shared = Arc::new((
        Mutex::new(Vec::<u64>::with_capacity(worker_count as usize)),
        Condvar::new(),
    ));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(worker_count as usize);

    for _ in 0..worker_count {
        let s = Arc::clone(&shared);
        let Some(handle) = spawn_thread(move || {
            let tid = current_thread_id();
            let (lock, cvar) = &*s;
            let mut tids = lock.lock();
            tids.push(tid);
            if tids.len() == worker_count as usize {
                cvar.notify_all();
            }
            while tids.len() < worker_count as usize {
                tids = cvar.wait(tids);
            }
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(handle);
    }

    for h in handles {
        let _ = h.join();
    }

    let (lock, _) = &*shared;
    let worker_tids = lock.lock().clone();

    let mut all_nonzero = main_tid != 0;
    let mut all_ids = Vec::with_capacity(worker_tids.len().saturating_add(1));
    all_ids.push(main_tid);
    for &tid in &worker_tids {
        if tid == 0 {
            all_nonzero = false;
        }
        all_ids.push(tid);
    }

    all_ids.sort_unstable();
    let mut all_distinct = true;
    for pair in all_ids.windows(2) {
        if pair.first() == pair.get(1) {
            all_distinct = false;
        }
    }

    let recorded_count = u32::try_from(worker_tids.len()).unwrap_or(u32::MAX);
    RpcOutcome::ok_with(|w| {
        w.write_bool(all_nonzero);
        w.write_bool(all_distinct);
        w.write_u32(recorded_count);
    })
}

fn handle_thread_sleep(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let nanos = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let ts = TimeSpan::from_nanos(nanos as i128);
    sleep(ts);
    RpcOutcome::ok_with(|w| w.write_bool(true))
}

fn handle_thread_sleep_neg_one_ms_dotrs(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let sw = Stopwatch::start_new();
    sleep(TimeSpan::from_millis(-1));
    sleep(TimeSpan::ZERO);
    let elapsed_ms = sw.elapsed_millis();
    let fast_return = elapsed_ms < 1000;

    RpcOutcome::ok_with(|w| w.write_bool(fast_return))
}

fn handle_thread_sleep_ms(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let millis = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    sleep_ms(millis);
    RpcOutcome::ok_with(|w| w.write_bool(true))
}

fn handle_mutex_static_and_basic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let delta = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let static_val = *STATIC_MUTEX.lock();

    let mtx = Mutex::new(100i32);
    let before = {
        let mut guard: MutexGuard<'_, i32> = mtx.lock();
        let cur = *guard;
        *guard += delta;
        cur
    };
    let after = *mtx.lock();

    RpcOutcome::ok_with(|w| {
        w.write_i32(static_val);
        w.write_i32(before);
        w.write_i32(after);
    })
}

fn handle_mutex_concurrent_increment(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let thread_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let iters_per_thread = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let total_expected = (thread_count as usize).saturating_mul(iters_per_thread as usize);
    let shared = Arc::new(Mutex::new((
        0i64,
        Vec::<i32>::with_capacity(total_expected),
    )));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(thread_count as usize);

    for _ in 0..thread_count {
        let s = Arc::clone(&shared);
        let Some(h) = spawn_thread(move || {
            for _ in 0..iters_per_thread {
                let mut guard = s.lock();
                guard.0 += 1;
                guard.1.push(1);
            }
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(h);
    }

    for h in handles {
        let _ = h.join();
    }

    let guard = shared.lock();
    let final_sum = guard.0;
    let list_len = u32::try_from(guard.1.len()).unwrap_or(u32::MAX);
    let invariant_ok = final_sum == (thread_count as i64) * (iters_per_thread as i64)
        && guard.1.len() as i64 == final_sum;

    RpcOutcome::ok_with(|w| {
        w.write_i64(final_sum);
        w.write_u32(list_len);
        w.write_bool(invariant_ok);
    })
}

fn handle_mutex_cross_thread_try_lock(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let target = Arc::new(Mutex::new(10i32));
    let gate = Arc::new((Mutex::new(0u8), Condvar::new()));
    let worker_results = Arc::new(Mutex::new((false, false)));

    let target_w = Arc::clone(&target);
    let gate_w = Arc::clone(&gate);
    let res_w = Arc::clone(&worker_results);

    let Some(worker) = spawn_thread(move || {
        let (g_lock, g_cvar) = &*gate_w;
        {
            let mut st = g_lock.lock();
            while *st < 1 {
                st = g_cvar.wait(st);
            }
        }

        let contended_none = target_w.try_lock().is_none();

        {
            let mut st = g_lock.lock();
            *st = 2;
            g_cvar.notify_one();
            while *st < 3 {
                st = g_cvar.wait(st);
            }
        }

        let reacquired_ok = if let Some(mut guard) = target_w.try_lock() {
            *guard += 32;
            true
        } else {
            false
        };

        let mut out = res_w.lock();
        *out = (contended_none, reacquired_ok);
    }) else {
        return RpcOutcome::expected_error("スレッド起動に失敗しました");
    };

    {
        let _held = target.lock();
        let (g_lock, g_cvar) = &*gate;
        let mut st = g_lock.lock();
        *st = 1;
        g_cvar.notify_one();
        while *st < 2 {
            st = g_cvar.wait(st);
        }
    }

    {
        let (g_lock, g_cvar) = &*gate;
        let mut st = g_lock.lock();
        *st = 3;
        g_cvar.notify_one();
    }

    let _ = worker.join();

    let (contended_none, reacquired_ok) = *worker_results.lock();
    let final_val = *target.lock();

    RpcOutcome::ok_with(|w| {
        w.write_bool(contended_none);
        w.write_bool(reacquired_ok);
        w.write_i32(final_val);
    })
}

fn handle_mutex_same_thread_try_lock(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mtx = Mutex::new(100i32);
    let first_guard = mtx.lock();
    let try_while_held = mtx.try_lock().is_some();
    drop(first_guard);

    let try_after_drop = mtx.try_lock().is_some();

    RpcOutcome::ok_with(|w| {
        w.write_bool(try_while_held);
        w.write_bool(try_after_drop);
    })
}

fn handle_condvar_wait_notify_one(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let payload_val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let delay_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let pair = Arc::new((Mutex::new(None::<i32>), Condvar::new()));
    let worker_pair = Arc::clone(&pair);

    let Some(handle) = spawn_thread(move || {
        if delay_ms > 0 {
            sleep_ms(delay_ms);
        }
        let (lock, cvar) = &*worker_pair;
        let mut slot = lock.lock();
        *slot = Some(payload_val);
        drop(slot);
        cvar.notify_one();
    }) else {
        return RpcOutcome::expected_error("スレッド起動に失敗しました");
    };

    let (lock, cvar) = &*pair;
    let mut slot = lock.lock();
    while slot.is_none() {
        slot = cvar.wait(slot);
    }
    let received = (*slot).unwrap_or(0);
    drop(slot);

    let joined = handle.join();

    RpcOutcome::ok_with(|w| {
        w.write_bool(joined);
        w.write_i32(received);
    })
}

fn handle_condvar_notify_all(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let waiter_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let gate = Arc::new((Mutex::new((0u32, false)), Condvar::new(), Condvar::new()));
    let done = Arc::new(Mutex::new(0u32));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(waiter_count as usize);

    for _ in 0..waiter_count {
        let g = Arc::clone(&gate);
        let d = Arc::clone(&done);
        let Some(h) = spawn_thread(move || {
            let (lock, all_waiting_cv, start_cv) = &*g;
            let mut st = lock.lock();
            st.0 = st.0.saturating_add(1);
            if st.0 == waiter_count {
                all_waiting_cv.notify_all();
            }
            while !st.1 {
                st = start_cv.wait(st);
            }
            drop(st);

            let mut dg = d.lock();
            *dg = dg.saturating_add(1);
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(h);
    }

    {
        let (lock, all_waiting_cv, start_cv) = &*gate;
        let mut st = lock.lock();
        while st.0 < waiter_count {
            st = all_waiting_cv.wait(st);
        }
        st.1 = true;
        start_cv.notify_all();
    }

    let mut all_joined = true;
    for h in handles {
        if !h.join() {
            all_joined = false;
        }
    }
    let done_count = *done.lock();

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_joined);
        w.write_u32(done_count);
    })
}

fn handle_condvar_wait_timeout(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let timeout_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let will_notify = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let notify_delay_ms = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let pair = Arc::new((Mutex::new(false), Condvar::new()));

    if !will_notify {
        let (lock, cvar) = &*pair;
        let guard = lock.lock();
        let (guard, res): (_, WaitTimeoutResult) =
            cvar.wait_timeout(guard, Duration::from_millis(timeout_ms as u64));
        let flag_snapshot = *guard;
        return RpcOutcome::ok_with(|w| {
            w.write_bool(res.timed_out());
            w.write_bool(flag_snapshot);
        });
    }

    let worker_pair = Arc::clone(&pair);
    let Some(handle) = spawn_thread(move || {
        if notify_delay_ms > 0 {
            sleep_ms(notify_delay_ms);
        }
        let (lock, cvar) = &*worker_pair;
        let mut flag = lock.lock();
        *flag = true;
        drop(flag);
        cvar.notify_one();
    }) else {
        return RpcOutcome::expected_error("スレッド起動に失敗しました");
    };

    let (lock, cvar) = &*pair;
    let sw = Stopwatch::start_new();
    let mut flag = lock.lock();
    let mut timed_out = false;
    while !*flag {
        let elapsed = sw.elapsed_millis();
        let rem = (timeout_ms as i64).saturating_sub(elapsed);
        if rem <= 0 {
            timed_out = true;
            break;
        }
        let (next_guard, res) = cvar.wait_timeout(flag, Duration::from_millis(rem as u64));
        flag = next_guard;
        if res.timed_out() {
            if !*flag {
                timed_out = true;
            }
            break;
        }
    }
    let final_flag = *flag;
    drop(flag);

    let _ = handle.join();

    RpcOutcome::ok_with(|w| {
        w.write_bool(timed_out);
        w.write_bool(final_flag);
    })
}

fn handle_condvar_wait_timeout_raw_semantics(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let will_notify = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let pair = Arc::new((Mutex::new(false), Condvar::new()));

    if !will_notify {
        let (lock, cvar) = &*pair;
        let guard = lock.lock();
        let (_guard, res) = cvar.wait_timeout(guard, Duration::from_millis(10));
        return RpcOutcome::ok_with(|w| w.write_bool(res.timed_out()));
    }

    let worker_pair = Arc::clone(&pair);
    let Some(handle) = spawn_thread(move || {
        sleep_ms(5);
        let (lock, cvar) = &*worker_pair;
        let mut flag = lock.lock();
        *flag = true;
        drop(flag);
        cvar.notify_one();
    }) else {
        return RpcOutcome::expected_error("スレッド起動に失敗しました");
    };

    let (lock, cvar) = &*pair;
    let mut flag = lock.lock();
    let mut timed_out_val = false;
    while !*flag {
        let (next_guard, res) = cvar.wait_timeout(flag, Duration::from_millis(500));
        flag = next_guard;
        timed_out_val = res.timed_out();
        if timed_out_val {
            break;
        }
    }
    drop(flag);
    let _ = handle.join();

    RpcOutcome::ok_with(|w| w.write_bool(timed_out_val))
}

fn handle_condvar_dotrs_extras(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    STATIC_CONDVAR.notify_all();
    let cv_default = Condvar::default();
    cv_default.notify_one();

    let mtx = Mutex::new(0u8);
    let guard = mtx.lock();
    let (_guard, res1) = cv_default.wait_timeout(guard, Duration::ZERO);
    let res2 = res1;
    let res3 = res1.clone();
    let traits_ok = res1.timed_out() && res1 == res2 && res2 == res3;
    let debug_non_empty = !format!("{res1:?}").is_empty();

    RpcOutcome::ok_with(|w| {
        w.write_bool(traits_ok);
        w.write_bool(debug_non_empty);
    })
}
