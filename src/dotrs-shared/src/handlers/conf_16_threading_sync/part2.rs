use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use core::time::Duration;
use dotrs::System::Threading::{
    Condvar, LazyLock, Mutex, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard, ThreadHandle,
    sleep_ms, spawn_thread,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

static STATIC_RWLOCK: RwLock<u32> = RwLock::new(2026);
static STATIC_ONCELOCK: OnceLock<u64> = OnceLock::new();

fn static_lazy_init() -> i32 {
    40 + 2
}

static STATIC_LAZYLOCK: LazyLock<i32> = LazyLock::new(static_lazy_init as fn() -> i32);

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Threading.RwLock.ConcurrentReaders",
        handle_rwlock_concurrent_readers,
    );
    reg.register(
        "System.Threading.RwLock.ExclusiveWrite",
        handle_rwlock_exclusive_write,
    );
    reg.register(
        "System.Threading.RwLock.CrossThreadTryLocks",
        handle_rwlock_cross_thread_try_locks,
    );
    reg.register(
        "System.Threading.RwLock.SameThreadTryLocks",
        handle_rwlock_same_thread_try_locks,
    );
    reg.register(
        "System.Threading.RwLock.DotrsExtras",
        handle_rwlock_dotrs_extras,
    );

    reg.register(
        "System.Threading.OnceLock.ConcurrentGetOrInit",
        handle_oncelock_concurrent_get_or_init,
    );
    reg.register(
        "System.Threading.OnceLock.GetOrTryInitRetry",
        handle_oncelock_get_or_try_init_retry,
    );
    reg.register(
        "System.Threading.OnceLock.ConcurrentGetOrTryInit",
        handle_oncelock_concurrent_get_or_try_init,
    );
    reg.register(
        "System.Threading.OnceLock.DotrsExtras",
        handle_oncelock_dotrs_extras,
    );

    reg.register(
        "System.Threading.LazyLock.DeferredAndSingleInit",
        handle_lazylock_deferred_and_single_init,
    );
    reg.register(
        "System.Threading.LazyLock.ConcurrentDerefAndForce",
        handle_lazylock_concurrent_deref_and_force,
    );
    reg.register(
        "System.Threading.LazyLock.DotrsExtras",
        handle_lazylock_dotrs_extras,
    );
}

fn handle_rwlock_concurrent_readers(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let reader_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let initial_val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let rw = Arc::new(RwLock::new(initial_val));
    let sync = Arc::new((Mutex::new((0u32, false, true, true)), Condvar::new()));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(reader_count as usize);

    for _ in 0..reader_count {
        let rw_c = Arc::clone(&rw);
        let sync_c = Arc::clone(&sync);
        let Some(h) = spawn_thread(move || {
            let r_guard = rw_c.read();
            let v = *r_guard;

            let (lock, cvar) = &*sync_c;
            let mut st = lock.lock();
            st.0 = st.0.saturating_add(1);
            if st.0 == reader_count {
                st.1 = true;
                cvar.notify_all();
            }
            while !st.1 {
                let (next_st, res) = cvar.wait_timeout(st, Duration::from_millis(2000));
                st = next_st;
                if res.timed_out() {
                    break;
                }
            }
            if v != initial_val {
                st.2 = false;
            }
            if !st.1 {
                st.3 = false;
            }
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(h);
    }

    let mut all_joined = true;
    for h in handles {
        if !h.join() {
            all_joined = false;
        }
    }

    let (lock, _) = &*sync;
    let st = lock.lock();
    let all_vals_matched = st.2;
    let all_saw_concurrent = st.3;

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_joined);
        w.write_bool(all_saw_concurrent);
        w.write_bool(all_vals_matched);
    })
}

fn handle_rwlock_exclusive_write(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let writer_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let iters = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let rw = Arc::new(RwLock::new((0i64, 0i64)));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(writer_count as usize);

    for _ in 0..writer_count {
        let rw_c = Arc::clone(&rw);
        let Some(h) = spawn_thread(move || {
            for _ in 0..iters {
                let mut w_guard = rw_c.write();
                w_guard.0 += 1;
                w_guard.1 += 3;
            }
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(h);
    }

    let mut all_joined = true;
    for h in handles {
        if !h.join() {
            all_joined = false;
        }
    }

    let r_guard = rw.read();
    let final_count = r_guard.0;
    let consistency_ok =
        r_guard.1 == final_count * 3 && final_count == (writer_count as i64) * (iters as i64);

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_joined);
        w.write_i64(final_count);
        w.write_bool(consistency_ok);
    })
}

fn handle_rwlock_cross_thread_try_locks(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let hold_write = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if *STATIC_RWLOCK.read() != 2026 {
        return RpcOutcome::expected_error("StaticRwLock 値が不一致です");
    }

    let rw = Arc::new(RwLock::new(55i32));
    let gate = Arc::new((Mutex::new(0u8), Condvar::new()));

    let rw_w = Arc::clone(&rw);
    let gate_w = Arc::clone(&gate);
    let Some(worker) = spawn_thread(move || {
        let (lock, cvar) = &*gate_w;
        if hold_write {
            let mut wg = rw_w.write();
            *wg = 77;
            let mut st = lock.lock();
            *st = 1;
            cvar.notify_one();
            while *st < 2 {
                st = cvar.wait(st);
            }
        } else {
            let _rg = rw_w.read();
            let mut st = lock.lock();
            *st = 1;
            cvar.notify_one();
            while *st < 2 {
                st = cvar.wait(st);
            }
        }
    }) else {
        return RpcOutcome::expected_error("スレッド起動に失敗しました");
    };

    {
        let (lock, cvar) = &*gate;
        let mut st = lock.lock();
        while *st < 1 {
            st = cvar.wait(st);
        }
    }

    let try_read_while_held = rw.try_read().is_some();
    let try_write_while_held = rw.try_write().is_some();

    {
        let (lock, cvar) = &*gate;
        let mut st = lock.lock();
        *st = 2;
        cvar.notify_one();
    }

    let _ = worker.join();

    let (try_after_release, observed_val) = if let Some(wg) = rw.try_write() {
        (true, *wg)
    } else {
        (false, -1)
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(try_read_while_held);
        w.write_bool(try_write_while_held);
        w.write_bool(try_after_release);
        w.write_i32(observed_val);
    })
}

fn handle_rwlock_same_thread_try_locks(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let hold_write = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let rw = RwLock::new(10i32);
    if hold_write {
        let wg: RwLockWriteGuard<'_, i32> = rw.write();
        let blocked = rw.try_read().is_none();
        drop(wg);
        let val = *rw.read();
        RpcOutcome::ok_with(|w| {
            w.write_bool(blocked);
            w.write_i32(val);
        })
    } else {
        let rg: RwLockReadGuard<'_, i32> = rw.read();
        let blocked = rw.try_write().is_none();
        drop(rg);
        if let Some(mut wg) = rw.try_write() {
            *wg = 99;
        }
        let val = *rw.read();
        RpcOutcome::ok_with(|w| {
            w.write_bool(blocked);
            w.write_i32(val);
        })
    }
}

fn handle_rwlock_dotrs_extras(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let static_val = *STATIC_RWLOCK.read();
    let rw_def = RwLock::<i32>::default();
    let def_val = *rw_def.read();

    let mut rw_from = RwLock::from(String::from("dotrs"));
    rw_from.get_mut().push_str("-rw");
    let after_get_mut = rw_from.into_inner();

    let rw_dbg = RwLock::new(42i32);
    let dbg_unlocked = format!("{rw_dbg:?}");
    let wg = rw_dbg.write();
    let dbg_locked = format!("{rw_dbg:?}");
    let dbg_wg = format!("{wg:?}");
    drop(wg);
    let rg = rw_dbg.read();
    let dbg_rg = format!("{rg:?}");
    drop(rg);

    RpcOutcome::ok_with(|w| {
        w.write_u32(static_val);
        w.write_i32(def_val);
        w.write_str(&after_get_mut);
        w.write_bool(dbg_unlocked.contains("42"));
        w.write_bool(dbg_locked.contains("<locked>"));
        w.write_bool(dbg_wg == "42" && dbg_rg == "42");
    })
}

fn handle_oncelock_concurrent_get_or_init(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let thread_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let base_val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cell = Arc::new(OnceLock::<i32>::new());
    let init_count = Arc::new(AtomicI32::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let observed = Arc::new(Mutex::new(vec![0i32; thread_count as usize]));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(thread_count as usize);

    for idx in 0..thread_count {
        let cell_c = Arc::clone(&cell);
        let cnt_c = Arc::clone(&init_count);
        let gate_c = Arc::clone(&gate);
        let obs_c = Arc::clone(&observed);
        let Some(h) = spawn_thread(move || {
            let (lock, cvar) = &*gate_c;
            {
                let mut go = lock.lock();
                while !*go {
                    go = cvar.wait(go);
                }
            }

            let val = *cell_c.get_or_init(|| {
                cnt_c.fetch_add(1, Ordering::SeqCst);
                sleep_ms(10);
                base_val + 7
            });

            let mut obs = obs_c.lock();
            if let Some(slot) = obs.get_mut(idx as usize) {
                *slot = val;
            }
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(h);
    }

    {
        let (lock, cvar) = &*gate;
        let mut go = lock.lock();
        *go = true;
        cvar.notify_all();
    }

    let mut all_joined = true;
    for h in handles {
        if !h.join() {
            all_joined = false;
        }
    }

    let expected = base_val + 7;
    let obs = observed.lock();
    let all_same = obs.iter().all(|&v| v == expected);
    let count_val = init_count.load(Ordering::SeqCst);

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_joined);
        w.write_i32(count_val);
        w.write_bool(all_same);
        w.write_i32(expected);
    })
}

fn handle_oncelock_get_or_try_init_retry(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let fail_attempts = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let success_val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cell = OnceLock::<i32>::new();
    let mut failure_count = 0u32;

    for _ in 0..fail_attempts {
        if cell
            .get_or_try_init(|| Err::<i32, &str>("temporary failure"))
            .is_err()
        {
            failure_count = failure_count.saturating_add(1);
        }
    }

    let final_val = match cell.get_or_try_init(|| Ok::<i32, &str>(success_val)) {
        Ok(&v) => v,
        Err(_) => return RpcOutcome::expected_error("再試行での初期化に失敗しました"),
    };
    let cached_val = match cell.get_or_try_init(|| Ok::<i32, &str>(success_val + 999)) {
        Ok(&v) => v,
        Err(_) => return RpcOutcome::expected_error("キャッシュ値の取得に失敗しました"),
    };

    RpcOutcome::ok_with(|w| {
        w.write_u32(failure_count);
        w.write_i32(final_val);
        w.write_i32(cached_val);
    })
}

fn handle_oncelock_concurrent_get_or_try_init(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let thread_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let success_val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cell = Arc::new(OnceLock::<i32>::new());
    let closure_calls = Arc::new(AtomicU32::new(0));
    let fail_count = Arc::new(AtomicU32::new(0));
    let ok_count = Arc::new(AtomicU32::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(thread_count as usize);

    for _ in 0..thread_count {
        let cell_c = Arc::clone(&cell);
        let calls_c = Arc::clone(&closure_calls);
        let fail_c = Arc::clone(&fail_count);
        let ok_c = Arc::clone(&ok_count);
        let gate_c = Arc::clone(&gate);
        let Some(h) = spawn_thread(move || {
            let (lock, cvar) = &*gate_c;
            {
                let mut go = lock.lock();
                while !*go {
                    go = cvar.wait(go);
                }
            }

            let res = cell_c.get_or_try_init(|| {
                let idx = calls_c.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    sleep_ms(10);
                    return Err("first attempt fails");
                }
                Ok(success_val)
            });
            match res {
                Ok(&v) if v == success_val => {
                    ok_c.fetch_add(1, Ordering::SeqCst);
                }
                Ok(_) => {}
                Err(_) => {
                    fail_c.fetch_add(1, Ordering::SeqCst);
                }
            }
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(h);
    }

    {
        let (lock, cvar) = &*gate;
        let mut go = lock.lock();
        *go = true;
        cvar.notify_all();
    }

    for h in handles {
        let _ = h.join();
    }

    let final_val = *cell.get_or_init(|| -1);
    RpcOutcome::ok_with(|w| {
        w.write_u32(fail_count.load(Ordering::SeqCst));
        w.write_u32(ok_count.load(Ordering::SeqCst));
        w.write_i32(final_val);
    })
}

fn handle_oncelock_dotrs_extras(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let _ = STATIC_ONCELOCK.set(987_654);
    let static_val = STATIC_ONCELOCK.get().copied().unwrap_or(0);

    let mut cell = OnceLock::<String>::new();
    let empty_before = cell.get().is_none();
    let dbg_empty = format!("{cell:?}");
    let first_set_ok = cell.set(String::from("first")).is_ok();
    let second_set_rejected = match cell.set(String::from("second")) {
        Ok(()) => String::new(),
        Err(rejected) => rejected,
    };
    let dbg_full = format!("{cell:?}");

    if let Some(s) = cell.get_mut() {
        s.push_str("-mut");
    }
    let cloned = cell.clone();
    let eq_ok = cell == cloned;
    let taken = cell.take().unwrap_or_default();
    let empty_after_take = cell.get().is_none();
    let _ = cell.set(String::from("reinit"));
    let into_val = cell.into_inner().unwrap_or_default();

    let from_cell = OnceLock::from(42i32);
    let def_cell = OnceLock::<i32>::default();
    let from_and_def_ok = from_cell.get().copied() == Some(42) && def_cell.into_inner().is_none();

    let conc_cell = Arc::new(OnceLock::<u32>::new());
    let set_ok_cnt = Arc::new(AtomicU32::new(0));
    let set_err_cnt = Arc::new(AtomicU32::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(4);
    for idx in 0..4u32 {
        let cc = Arc::clone(&conc_cell);
        let okc = Arc::clone(&set_ok_cnt);
        let erc = Arc::clone(&set_err_cnt);
        let gc = Arc::clone(&gate);
        let Some(h) = spawn_thread(move || {
            let (lock, cvar) = &*gc;
            {
                let mut go = lock.lock();
                while !*go {
                    go = cvar.wait(go);
                }
            }
            if cc.set(100 + idx).is_ok() {
                okc.fetch_add(1, Ordering::SeqCst);
            } else {
                erc.fetch_add(1, Ordering::SeqCst);
            }
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(h);
    }
    {
        let (lock, cvar) = &*gate;
        let mut go = lock.lock();
        *go = true;
        cvar.notify_all();
    }
    for h in handles {
        let _ = h.join();
    }
    let concurrent_set_ok =
        set_ok_cnt.load(Ordering::SeqCst) == 1 && set_err_cnt.load(Ordering::SeqCst) == 3;

    RpcOutcome::ok_with(|w| {
        w.write_u64(static_val);
        w.write_bool(empty_before && first_set_ok && empty_after_take && eq_ok && from_and_def_ok);
        w.write_str(&second_set_rejected);
        w.write_str(&taken);
        w.write_str(&into_val);
        w.write_bool(dbg_empty.contains("None") && dbg_full.contains("Some"));
        w.write_bool(concurrent_set_ok);
    })
}

fn handle_lazylock_deferred_and_single_init(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let base_val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let eval_count = Arc::new(AtomicI32::new(0));
    let cnt_ref = Arc::clone(&eval_count);
    let lazy = LazyLock::new(move || {
        cnt_ref.fetch_add(1, Ordering::SeqCst);
        base_val * 2
    });

    let before_count = eval_count.load(Ordering::SeqCst);
    let is_created_before = LazyLock::get(&lazy).is_some();

    let v1 = *lazy;
    let after1_count = eval_count.load(Ordering::SeqCst);
    let is_created_after = LazyLock::get(&lazy).is_some();

    let v2 = *LazyLock::force(&lazy);
    let after2_count = eval_count.load(Ordering::SeqCst);

    RpcOutcome::ok_with(|w| {
        w.write_i32(before_count);
        w.write_bool(is_created_before);
        w.write_i32(v1);
        w.write_i32(after1_count);
        w.write_bool(is_created_after);
        w.write_i32(v2);
        w.write_i32(after2_count);
    })
}

fn handle_lazylock_concurrent_deref_and_force(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let thread_count = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let prefix = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let num = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let eval_count = Arc::new(AtomicI32::new(0));
    let cnt_ref = Arc::clone(&eval_count);
    let prefix_move = prefix.clone();
    let shared = Arc::new(LazyLock::new(move || {
        cnt_ref.fetch_add(1, Ordering::SeqCst);
        sleep_ms(10);
        format!("{prefix_move}:{num}")
    }));

    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let observed = Arc::new(Mutex::new(vec![String::new(); thread_count as usize]));
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(thread_count as usize);

    for idx in 0..thread_count {
        let cell_c = Arc::clone(&shared);
        let gate_c = Arc::clone(&gate);
        let obs_c = Arc::clone(&observed);
        let Some(h) = spawn_thread(move || {
            let (lock, cvar) = &*gate_c;
            {
                let mut go = lock.lock();
                while !*go {
                    go = cvar.wait(go);
                }
            }

            let val_str = if idx % 2 == 0 {
                (*cell_c).clone()
            } else {
                LazyLock::force(&cell_c).clone()
            };

            let mut obs = obs_c.lock();
            if let Some(slot) = obs.get_mut(idx as usize) {
                *slot = val_str;
            }
        }) else {
            return RpcOutcome::expected_error("スレッド起動に失敗しました");
        };
        handles.push(h);
    }

    {
        let (lock, cvar) = &*gate;
        let mut go = lock.lock();
        *go = true;
        cvar.notify_all();
    }

    let mut all_joined = true;
    for h in handles {
        if !h.join() {
            all_joined = false;
        }
    }

    let expected = format!("{prefix}:{num}");
    let obs = observed.lock();
    let all_matched = obs.iter().all(|s| s == &expected);
    let count_val = eval_count.load(Ordering::SeqCst);
    let value_ref = LazyLock::force(&shared);

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_joined);
        w.write_i32(count_val);
        w.write_bool(all_matched);
        w.write_str(value_ref);
    })
}

fn handle_lazylock_dotrs_extras(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let static_val = *STATIC_LAZYLOCK;
    let lazy_def: LazyLock<Vec<i32>> = LazyLock::default();
    let def_empty = lazy_def.is_empty();

    let lazy_dbg: LazyLock<i32> = LazyLock::new((|| 42) as fn() -> i32);
    let dbg_before = format!("{lazy_dbg:?}");
    let get_before_none = LazyLock::get(&lazy_dbg).is_none();
    let val = *lazy_dbg;
    let dbg_after = format!("{lazy_dbg:?}");
    let get_after = LazyLock::get(&lazy_dbg).copied().unwrap_or(0);

    RpcOutcome::ok_with(|w| {
        w.write_i32(static_val);
        w.write_bool(def_empty && get_before_none);
        w.write_bool(dbg_before.contains("<uninit>") && dbg_after.contains("42"));
        w.write_i32(val);
        w.write_i32(get_after);
    })
}
