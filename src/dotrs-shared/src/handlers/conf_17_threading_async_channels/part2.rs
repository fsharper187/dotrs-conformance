use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use dotrs::System::Threading::Channels::{
    BoundedChannelFullMode, BoundedChannelOptions, CancellableRecvFuture, CancellableSendFuture,
    Channel, ChannelReceiver, ChannelRecvError, ChannelSendError, ChannelSender, RecvFuture,
    SendFuture,
};
use dotrs::System::Threading::{CancellationTokenSource, Either2, Task, block_on};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.Threading.Channels` のハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Threading.Channels.Channel.UnboundedSyncAndClose",
        handle_channel_unbounded_sync_and_close,
    );
    reg.register(
        "System.Threading.Channels.Channel.UnboundedMpmc",
        handle_channel_unbounded_mpmc,
    );
    reg.register(
        "System.Threading.Channels.Channel.BoundedWait",
        handle_channel_bounded_wait,
    );
    reg.register(
        "System.Threading.Channels.Channel.BoundedFullModes",
        handle_channel_bounded_full_modes,
    );
    reg.register(
        "System.Threading.Channels.Channel.BoundedZeroClamp",
        handle_channel_bounded_zero_clamp,
    );
    reg.register(
        "System.Threading.Channels.Channel.CancelAndClosedErrors",
        handle_channel_cancel_and_closed_errors,
    );
    reg.register(
        "System.Threading.Channels.Channel.DotrsFeatures",
        handle_channel_dotrs_features,
    );
}

struct DropTracker {
    id: i32,
    drops: Arc<AtomicUsize>,
}

impl Drop for DropTracker {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

fn handle_channel_unbounded_sync_and_close(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let items = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let (tx, rx) = Channel::create_unbounded::<i32>();
    let mut all_sent = true;
    for &item in &items {
        if tx.try_send(item).is_err() {
            all_sent = false;
        }
    }

    let first_close = tx.close();
    let second_close = tx.close();
    let send_after_close = tx.try_send(999).is_ok();

    let mut drained = Vec::new();
    while let Ok(v) = rx.try_recv() {
        drained.push(v);
    }
    let extra_recv = rx.try_recv().is_ok();

    RpcOutcome::ok_with(|w| {
        w.write_bool(all_sent);
        w.write_bool(first_close);
        w.write_bool(second_close);
        w.write_bool(send_after_close);
        w.write_i32_array(&drained);
        w.write_bool(extra_recv);
    })
}

fn handle_channel_unbounded_mpmc(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let producers = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let items_per = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let consumers = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    if producers == 0 || consumers == 0 {
        return RpcOutcome::fatal("producers と consumers は 1 以上である必要があります");
    }

    let (tx, rx) = Channel::create_unbounded::<i32>();

    let mut producer_tasks = Vec::with_capacity(producers as usize);
    for pid in 0..producers {
        let tx_c = tx.clone();
        producer_tasks.push(Task::run(move || {
            block_on(async move {
                for seq in 0..items_per {
                    let val =
                        i32::try_from(pid.saturating_mul(1000).saturating_add(seq)).unwrap_or(0);
                    let _ = tx_c.send_async(val).await;
                }
            });
        }));
    }
    drop(tx);

    let mut consumer_tasks = Vec::with_capacity(consumers as usize);
    for _ in 0..consumers {
        let rx_c = rx.clone();
        consumer_tasks.push(Task::run(move || {
            block_on(async move {
                let mut list = Vec::new();
                while let Ok(v) = rx_c.recv_async().await {
                    list.push(v);
                }
                list
            })
        }));
    }
    drop(rx);

    block_on(Task::when_all_vec(producer_tasks));
    let buckets = block_on(Task::when_all_vec(consumer_tasks));

    let expected_total = (producers as usize).saturating_mul(items_per as usize);
    let mut seen = vec![false; expected_total];
    let mut total = 0u32;
    let mut all_unique = true;

    for bucket in &buckets {
        for &v in bucket {
            total = total.saturating_add(1);
            if v < 0 {
                all_unique = false;
                continue;
            }
            let vu = v as usize;
            let pid = vu / 1000;
            let seq = vu % 1000;
            if pid >= producers as usize || seq >= items_per as usize {
                all_unique = false;
                continue;
            }
            let idx = pid.saturating_mul(items_per as usize).saturating_add(seq);
            match seen.get_mut(idx) {
                Some(slot) => {
                    if *slot {
                        all_unique = false;
                    } else {
                        *slot = true;
                    }
                }
                None => all_unique = false,
            }
        }
    }

    for &present in &seen {
        if !present {
            all_unique = false;
            break;
        }
    }

    RpcOutcome::ok_with(|w| {
        w.write_u32(total);
        w.write_bool(all_unique);
    })
}

fn handle_channel_bounded_wait(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let cap = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let extra = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let (tx, rx) = Channel::create_bounded::<i32>(cap as usize);
    for i in 1..=(cap as i32) {
        if tx.try_send(i).is_err() {
            return RpcOutcome::expected_error("InitialFillFailed");
        }
    }

    let full_try_send = tx.try_send(extra).is_ok();
    let expected_recv_count = (cap as usize).saturating_add(1);

    let (send_res, received) = block_on(Task::when_all(tx.send_async(extra), async move {
        Task::delay(10).await;
        let mut list = Vec::with_capacity(expected_recv_count);
        for _ in 0..expected_recv_count {
            if let Ok(v) = rx.recv_async().await {
                list.push(v);
            }
        }
        list
    }));

    RpcOutcome::ok_with(|w| {
        w.write_bool(full_try_send);
        w.write_bool(send_res.is_ok());
        w.write_i32_array(&received);
    })
}

fn handle_channel_bounded_full_modes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let cap = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let items = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let full_mode = match mode {
        0 => BoundedChannelFullMode::Wait,
        1 => BoundedChannelFullMode::DropOldest,
        2 => BoundedChannelFullMode::DropNewest,
        3 => BoundedChannelFullMode::DropWrite,
        _ => return RpcOutcome::fatal("不明な full_mode です"),
    };

    let opts = BoundedChannelOptions::new(cap as usize).with_full_mode(full_mode);
    let (tx, rx) = Channel::create_bounded_with_options::<i32>(opts);

    let mut ok_count = 0u32;
    for &item in &items {
        if tx.try_send(item).is_ok() {
            ok_count = ok_count.saturating_add(1);
        }
    }

    let mut drained = Vec::new();
    while let Ok(v) = rx.try_recv() {
        drained.push(v);
    }

    RpcOutcome::ok_with(|w| {
        w.write_u32(ok_count);
        w.write_i32_array(&drained);
    })
}

fn handle_channel_bounded_zero_clamp(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let api_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let (tx, rx) = match api_kind {
        0 => Channel::create_bounded::<i32>(0),
        1 => Channel::create_bounded_with_options::<i32>(BoundedChannelOptions::new(0)),
        2 => Channel::create_bounded_with_options::<i32>(BoundedChannelOptions {
            capacity: 0,
            full_mode: BoundedChannelFullMode::Wait,
        }),
        _ => return RpcOutcome::fatal("不明な api_kind です"),
    };

    let cap_u32 = u32::try_from(tx.capacity().unwrap_or(0)).unwrap_or(0);
    let send1_ok = tx.try_send(1).is_ok();
    let send2_full = matches!(tx.try_send(2), Err(ChannelSendError::Full(2)));
    let recv1 = rx.try_recv().unwrap_or(-1);

    RpcOutcome::ok_with(|w| {
        w.write_u32(cap_u32);
        w.write_bool(send1_ok);
        w.write_bool(send2_full);
        w.write_i32(recv1);
    })
}

fn handle_channel_cancel_and_closed_errors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match scenario {
        0 => {
            let (tx, _rx) = Channel::create_bounded::<i32>(1);
            let _ = tx.try_send(1);
            let cts = CancellationTokenSource::new();
            cts.cancel();
            let tok = cts.token();
            let fut: CancellableSendFuture<'_, i32> = tx.send_with_token_async(2, &tok);
            match block_on(fut) {
                Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(ChannelSendError::Canceled(2)) => {
                    RpcOutcome::expected_error("ChannelSendCanceled")
                }
                Err(_) => RpcOutcome::expected_error("UnexpectedSendError"),
            }
        }
        1 => {
            let (tx, _rx) = Channel::create_bounded::<i32>(1);
            let _ = tx.try_send(1);
            let cts = CancellationTokenSource::new();
            let token = cts.token();
            cts.cancel_after_ms(10);
            match block_on(tx.send_with_token_async(2, &token)) {
                Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(ChannelSendError::Canceled(2)) => {
                    RpcOutcome::expected_error("ChannelSendCanceled")
                }
                Err(_) => RpcOutcome::expected_error("UnexpectedSendError"),
            }
        }
        2 => {
            let (_tx, rx) = Channel::create_unbounded::<i32>();
            let cts = CancellationTokenSource::new();
            cts.cancel();
            let tok = cts.token();
            let fut: CancellableRecvFuture<'_, i32> = rx.recv_with_token_async(&tok);
            match block_on(fut) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(ChannelRecvError::Canceled) => {
                    RpcOutcome::expected_error("ChannelRecvCanceled")
                }
                Err(_) => RpcOutcome::expected_error("UnexpectedRecvError"),
            }
        }
        3 => {
            let (tx, rx) = Channel::create_unbounded::<i32>();
            let _ = tx.try_send(42);
            let cts = CancellationTokenSource::new();
            cts.cancel();
            match block_on(rx.recv_with_token_async(&cts.token())) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(ChannelRecvError::Canceled) => {
                    RpcOutcome::expected_error("ChannelRecvCanceled")
                }
                Err(_) => RpcOutcome::expected_error("UnexpectedRecvError"),
            }
        }
        4 => {
            let (_tx, rx) = Channel::create_unbounded::<i32>();
            let cts = CancellationTokenSource::new();
            let token = cts.token();
            cts.cancel_after_ms(10);
            match block_on(rx.recv_with_token_async(&token)) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(ChannelRecvError::Canceled) => {
                    RpcOutcome::expected_error("ChannelRecvCanceled")
                }
                Err(_) => RpcOutcome::expected_error("UnexpectedRecvError"),
            }
        }
        5 => {
            let (tx, _rx) = Channel::create_unbounded::<i32>();
            let _ = tx.close();
            let fut: SendFuture<'_, i32> = tx.send_async(1);
            match block_on(fut) {
                Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(ChannelSendError::Closed(1)) => RpcOutcome::expected_error("ChannelSendClosed"),
                Err(_) => RpcOutcome::expected_error("UnexpectedSendError"),
            }
        }
        6 => {
            let (tx, rx) = Channel::create_unbounded::<i32>();
            let _ = tx.close();
            let fut: RecvFuture<'_, i32> = rx.recv_async();
            match block_on(fut) {
                Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(ChannelRecvError::Closed) => RpcOutcome::expected_error("ChannelRecvClosed"),
                Err(_) => RpcOutcome::expected_error("UnexpectedRecvError"),
            }
        }
        _ => RpcOutcome::fatal("不明な scenario です"),
    }
}

fn handle_channel_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let ok = match scenario {
        0 => test_channel_metadata_and_rx_close(),
        1 => test_channel_sender_drop_autoclose(),
        2 => test_channel_receiver_drop_immediate_close(),
        3 => test_channel_error_types_and_options(),
        4 => test_channel_future_drop_relay(),
        _ => return RpcOutcome::fatal("不明な scenario です"),
    };

    if !ok {
        return RpcOutcome::expected_error("ChannelDotrsFeatureFailed");
    }
    RpcOutcome::ok_with(|w| w.write_bool(true))
}

fn test_channel_metadata_and_rx_close() -> bool {
    let (utx, urx): (ChannelSender<i32>, ChannelReceiver<i32>) = Channel::create_unbounded();
    let (btx, brx) = Channel::create_bounded::<i32>(4);

    let cap_ok = utx.capacity().is_none()
        && urx.capacity().is_none()
        && btx.capacity() == Some(4)
        && brx.capacity() == Some(4);

    let empty_before = utx.is_empty() && urx.is_empty() && utx.len() == 0 && urx.len() == 0;
    let _ = utx.try_send(7);
    let _ = utx.try_send(8);
    let len_after_send = !utx.is_empty() && !urx.is_empty() && utx.len() == 2 && urx.len() == 2;

    let rx_close_1 = urx.close();
    let rx_close_2 = urx.close();
    let both_closed = utx.is_closed() && urx.is_closed();
    let tx_blocked = matches!(utx.try_send(9), Err(ChannelSendError::Closed(9)));
    let drain_1 = urx.try_recv() == Ok(7);
    let drain_2 = urx.try_recv() == Ok(8);
    let drain_end = urx.try_recv() == Err(ChannelRecvError::Closed);

    cap_ok
        && empty_before
        && len_after_send
        && rx_close_1
        && !rx_close_2
        && both_closed
        && tx_blocked
        && drain_1
        && drain_2
        && drain_end
}

fn test_channel_sender_drop_autoclose() -> bool {
    let (tx, rx) = Channel::create_unbounded::<i32>();
    let tx2 = tx.clone();
    let _ = tx.try_send(10);
    let _ = tx2.try_send(20);
    drop(tx);
    let open_with_tx2 = !rx.is_closed();
    drop(tx2);
    let closed_after_all = rx.is_closed();
    let r1 = rx.try_recv() == Ok(10);
    let r2 = rx.try_recv() == Ok(20);
    let r3 = rx.try_recv() == Err(ChannelRecvError::Closed);

    open_with_tx2 && closed_after_all && r1 && r2 && r3
}

fn test_channel_receiver_drop_immediate_close() -> bool {
    let drops = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = Channel::create_unbounded::<DropTracker>();
    let rx2 = rx.clone();

    let _ = tx.try_send(DropTracker {
        id: 1,
        drops: Arc::clone(&drops),
    });
    let _ = tx.try_send(DropTracker {
        id: 2,
        drops: Arc::clone(&drops),
    });
    let _ = tx.try_send(DropTracker {
        id: 3,
        drops: Arc::clone(&drops),
    });

    drop(rx);
    let open_with_rx2 = !tx.is_closed() && drops.load(Ordering::SeqCst) == 0;

    drop(rx2);
    let closed_immediately = tx.is_closed();
    let buffer_dropped = drops.load(Ordering::SeqCst) == 3;

    let send_res = tx.try_send(DropTracker {
        id: 99,
        drops: Arc::clone(&drops),
    });
    let recovered_ok = match send_res {
        Err(ChannelSendError::Closed(item)) => {
            let id_ok = item.id == 99;
            drop(item);
            id_ok && drops.load(Ordering::SeqCst) == 4
        }
        _ => false,
    };

    open_with_rx2 && closed_immediately && buffer_dropped && recovered_ok
}

fn test_channel_error_types_and_options() -> bool {
    let e_full = ChannelSendError::Full(11i32);
    let e_closed = ChannelSendError::Closed(22i32);
    let e_canceled = ChannelSendError::Canceled(33i32);

    let send_err_ok = e_full.is_full()
        && !e_full.is_closed()
        && !e_full.is_canceled()
        && *e_full.as_ref() == 11
        && e_full.into_inner() == 11
        && format!("{e_full}") == "チャネルが満杯のため送信できません"
        && e_closed.is_closed()
        && *e_closed.as_ref() == 22
        && e_closed.into_inner() == 22
        && format!("{e_closed}") == "チャネルは既に閉じられています"
        && e_canceled.is_canceled()
        && *e_canceled.as_ref() == 33
        && e_canceled.into_inner() == 33
        && format!("{e_canceled}") == "チャネルへの送信がキャンセルされました";

    let r_empty = ChannelRecvError::Empty;
    let r_closed = ChannelRecvError::Closed;
    let r_canceled = ChannelRecvError::Canceled;

    let recv_err_ok = r_empty.is_empty()
        && !r_empty.is_closed()
        && !r_empty.is_canceled()
        && format!("{r_empty}") == "チャネルに受信可能な要素がありません"
        && r_closed.is_closed()
        && format!("{r_closed}") == "チャネルは既に閉じられています"
        && r_canceled.is_canceled()
        && format!("{r_canceled}") == "チャネルからの受信がキャンセルされました";

    let opts = BoundedChannelOptions::new(0);
    let opts_ok = opts.capacity == 1 && opts.full_mode == BoundedChannelFullMode::default();

    send_err_ok && recv_err_ok && opts_ok
}

fn test_channel_future_drop_relay() -> bool {
    let (tx, rx) = Channel::create_bounded::<i32>(1);
    let _ = tx.try_send(1);

    let race_send = block_on(Task::when_any(tx.send_async(2), Task::delay(5)));
    let send_dropped = matches!(race_send, Either2::Second(()));
    let r1 = rx.try_recv() == Ok(1);
    let s3 = tx.try_send(3).is_ok();
    let r3 = rx.try_recv() == Ok(3);

    let race_recv = block_on(Task::when_any(rx.recv_async(), Task::delay(5)));
    let recv_dropped = matches!(race_recv, Either2::Second(()));
    let s42 = tx.try_send(42).is_ok();
    let r42 = block_on(rx.recv_async()) == Ok(42);

    send_dropped && r1 && s3 && r3 && recv_dropped && s42 && r42
}
