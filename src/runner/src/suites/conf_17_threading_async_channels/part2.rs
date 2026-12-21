use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{ensure_outcomes_equal, expect_ok_outcome, verify_dotrs_only_true};

const NS_CHANNELS: &str = "System.Threading.Channels";

/// `System.Threading.Channels` のテストケースを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    reg.add(
        NS_CHANNELS,
        "System.Threading.Channels.Channel.UnboundedSyncAndClose",
        "fifo_drain_after_close",
        CompareMode::Exact,
        "items=[10,20,30]",
        |w| w.write_i32_array(&[10, 20, 30]),
    );
    reg.add(
        NS_CHANNELS,
        "System.Threading.Channels.Channel.UnboundedSyncAndClose",
        "empty_close",
        CompareMode::Exact,
        "items=[]",
        |w| w.write_i32_array(&[]),
    );

    reg.add(
        NS_CHANNELS,
        "System.Threading.Channels.Channel.UnboundedMpmc",
        "mpmc_3p_10i_2c",
        CompareMode::Exact,
        "producers=3, items_per=10, consumers=2",
        |w| {
            w.write_u32(3);
            w.write_u32(10);
            w.write_u32(2);
        },
    );
    reg.add(
        NS_CHANNELS,
        "System.Threading.Channels.Channel.UnboundedMpmc",
        "mpmc_4p_15i_3c",
        CompareMode::Exact,
        "producers=4, items_per=15, consumers=3",
        |w| {
            w.write_u32(4);
            w.write_u32(15);
            w.write_u32(3);
        },
    );

    reg.add(
        NS_CHANNELS,
        "System.Threading.Channels.Channel.BoundedWait",
        "cap_1_backpressure",
        CompareMode::Exact,
        "cap=1, extra=99",
        |w| {
            w.write_u32(1);
            w.write_i32(99);
        },
    );
    reg.add(
        NS_CHANNELS,
        "System.Threading.Channels.Channel.BoundedWait",
        "cap_3_backpressure",
        CompareMode::Exact,
        "cap=3, extra=77",
        |w| {
            w.write_u32(3);
            w.write_i32(77);
        },
    );

    let mode_cases: [(&str, u8, u32, &[i32]); 7] = [
        ("mode_wait_cap2", 0, 2, &[10, 20, 30]),
        ("mode_drop_oldest_cap2", 1, 2, &[10, 20, 30]),
        ("mode_drop_newest_cap2", 2, 2, &[10, 20, 30]),
        ("mode_drop_write_cap2", 3, 2, &[10, 20, 30]),
        ("mode_drop_oldest_cap1", 1, 1, &[1, 2, 3]),
        ("mode_drop_newest_cap1", 2, 1, &[1, 2, 3]),
        ("mode_drop_write_cap1", 3, 1, &[1, 2, 3]),
    ];
    for (name, mode, cap, items) in mode_cases {
        reg.add(
            NS_CHANNELS,
            "System.Threading.Channels.Channel.BoundedFullModes",
            name,
            CompareMode::Exact,
            format!("mode={mode}, cap={cap}, items={items:?}"),
            |w| {
                w.write_u8(mode);
                w.write_u32(cap);
                w.write_i32_array(items);
            },
        );
    }

    reg.add_with_verifier(
        NS_CHANNELS,
        "System.Threading.Channels.Channel.BoundedZeroClamp",
        "create_bounded_zero",
        CompareMode::Changed,
        "api_kind=0 (Channel::create_bounded(0) 容量1クランプ)",
        |w| w.write_u8(0),
        verify_channel_bounded_zero_clamp,
    );
    reg.add_with_verifier(
        NS_CHANNELS,
        "System.Threading.Channels.Channel.BoundedZeroClamp",
        "create_bounded_with_options_new_zero",
        CompareMode::Changed,
        "api_kind=1 (BoundedChannelOptions::new(0) 容量1クランプ)",
        |w| w.write_u8(1),
        verify_channel_bounded_zero_clamp,
    );
    reg.add_with_verifier(
        NS_CHANNELS,
        "System.Threading.Channels.Channel.BoundedZeroClamp",
        "create_bounded_with_options_literal_zero",
        CompareMode::Changed,
        "api_kind=2 (BoundedChannelOptions { capacity: 0 } 容量1クランプ)",
        |w| w.write_u8(2),
        verify_channel_bounded_zero_clamp,
    );

    let err_cases: [(&str, u8, &str); 7] = [
        (
            "send_with_token_pre_canceled",
            0,
            "scenario=0 (満杯時事前キャンセル送信)",
        ),
        (
            "send_with_token_delayed_cancel",
            1,
            "scenario=1 (満杯時10ms遅延キャンセル送信)",
        ),
        (
            "recv_with_token_pre_canceled_empty",
            2,
            "scenario=2 (空時事前キャンセル受信)",
        ),
        (
            "recv_with_token_pre_canceled_with_item",
            3,
            "scenario=3 (要素有り時事前キャンセル受信)",
        ),
        (
            "recv_with_token_delayed_cancel",
            4,
            "scenario=4 (空時10ms遅延キャンセル受信)",
        ),
        (
            "send_async_after_close",
            5,
            "scenario=5 (クローズ後非同期送信)",
        ),
        (
            "recv_async_after_close_empty",
            6,
            "scenario=6 (クローズかつ空時非同期受信)",
        ),
    ];
    for (name, scenario, summary) in err_cases {
        reg.add(
            NS_CHANNELS,
            "System.Threading.Channels.Channel.CancelAndClosedErrors",
            name,
            CompareMode::Error,
            summary,
            |w| w.write_u8(scenario),
        );
    }

    let dotrs_ch_cases: [(&str, u8, &str); 5] = [
        (
            "metadata_and_receiver_close",
            0,
            "scenario=0 (len/is_empty/capacity/rx.close)",
        ),
        (
            "all_senders_dropped_autoclose",
            1,
            "scenario=1 (全送信者ドロップ自動クローズ＋残存読み切り)",
        ),
        (
            "all_receivers_dropped_immediate_close",
            2,
            "scenario=2 (全受信者ドロップ即時クローズ＋要素破棄)",
        ),
        (
            "send_recv_error_methods_and_options",
            3,
            "scenario=3 (ChannelSendError/ChannelRecvErrorメソッド検証)",
        ),
        (
            "future_drop_relay",
            4,
            "scenario=4 (SendFuture/RecvFuture破棄と再開安全性)",
        ),
    ];
    for (name, scenario, summary) in dotrs_ch_cases {
        reg.add_with_verifier(
            NS_CHANNELS,
            "System.Threading.Channels.Channel.DotrsFeatures",
            name,
            CompareMode::DotrsOnly,
            summary,
            |w| w.write_u8(scenario),
            verify_dotrs_only_true,
        );
    }
}

fn verify_channel_bounded_zero_clamp(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let orig_ok = expect_ok_outcome("csharp", orig)?;
    let mut orig_reader = PayloadReader::new(&orig_ok.payload);
    let orig_created = orig_reader
        .read_bool()
        .map_err(|e| format!("[csharp] デコード失敗: {e}"))?;
    orig_reader
        .ensure_exhausted()
        .map_err(|e| format!("[csharp] 余剰バイト検出: {e}"))?;
    if !orig_created {
        return Err(String::from(
            "[csharp] 期待値 true に対して false が返却されました",
        ));
    }

    let w = expect_ok_outcome("dotrs-win", &resp.win)?;
    let g = expect_ok_outcome("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_outcome("dotrs-musl", &resp.musl)?;
    ensure_outcomes_equal("dotrs-glibc", g, w)?;
    ensure_outcomes_equal("dotrs-musl", m, w)?;

    let mut reader = PayloadReader::new(&w.payload);
    let cap = reader
        .read_u32()
        .map_err(|e| format!("[dotrs-win] cap デコード失敗: {e}"))?;
    let send1_ok = reader
        .read_bool()
        .map_err(|e| format!("[dotrs-win] send1_ok デコード失敗: {e}"))?;
    let send2_full = reader
        .read_bool()
        .map_err(|e| format!("[dotrs-win] send2_full デコード失敗: {e}"))?;
    let recv1 = reader
        .read_i32()
        .map_err(|e| format!("[dotrs-win] recv1 デコード失敗: {e}"))?;
    reader
        .ensure_exhausted()
        .map_err(|e| format!("[dotrs-win] 余剰バイト検出: {e}"))?;

    if cap != 1 || !send1_ok || !send2_full || recv1 != 1 {
        return Err(format!(
            "[dotrs] 容量 0 クランプ検証失敗: cap={cap}, send1_ok={send1_ok}, send2_full={send2_full}, recv1={recv1}"
        ));
    }
    Ok(())
}
