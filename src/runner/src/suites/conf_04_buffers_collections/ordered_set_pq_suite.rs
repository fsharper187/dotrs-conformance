use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::{
    NS_COLLECTIONS, ensure_dotrs_three_ok, expect_err_env, expect_orig,
    verify_dotrs_single_bool_true,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

/// `OrderedDictionary`・`HashSet`・`PriorityQueue`・`CollectionAliases` スイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    register_ordered_dictionary(reg);
    register_hash_set(reg);
    register_priority_queue(reg);
    register_collection_aliases(reg);
}

fn register_ordered_dictionary(reg: &mut SuiteRegistry) {
    // SequenceOps (Exact: ソート厳禁)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.OrderedDictionary.SequenceOps",
        "insert_order_and_overwrite_keeps_pos",
        CompareMode::Exact,
        "挿入順維持・既存上書き位置不変・get_at/set_at/index_of",
        |w| {
            let ops: &[(u8, i32, &str, i32)] = &[
                (0, 0, "first", 10),
                (0, 0, "second", 20),
                (0, 0, "third", 30),
                (0, 0, "first", 100), // 既存上書きでも先頭位置を維持
                (1, 0, "second", 999),
                (1, 0, "fourth", 40),
                (2, 0, "", 0),
                (2, 99, "", 0),
                (3, 1, "", 25),
                (3, -1, "", 0),
                (6, 0, "first", 0),
                (6, 0, "fourth", 0),
                (6, 0, "missing", 0),
                (7, 0, "second", 0),
                (8, 0, "missing", -5),
                (9, 0, "third", 0),
            ];
            w.write_array(ops, |pw, (op, idx, k, v)| {
                pw.write_u8(*op);
                pw.write_i32(*idx);
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.OrderedDictionary.SequenceOps",
        "try_insert_at_remove_and_retain",
        CompareMode::Exact,
        "try_insert_at(先頭/中間/末尾) + remove/remove_at + retain",
        |w| {
            let ops: &[(u8, i32, &str, i32)] = &[
                (0, 0, "b", 20),
                (12, 0, "a", 10), // 先頭挿入 -> [a, b]
                (12, 2, "d", 40), // 末尾挿入 -> [a, b, d]
                (12, 2, "c", 30), // 中間挿入 -> [a, b, c, d]
                (4, 0, "b", 0),   // remove("b") -> [a, c, d]
                (5, 1, "", 0),    // remove_at(1) -> ("c", 30) -> [a, d]
                (0, 0, "e", 5),
                (11, 0, "", 10),  // retain(val >= 10) -> [a, d]
            ];
            w.write_array(ops, |pw, (op, idx, k, v)| {
                pw.write_u8(*op);
                pw.write_i32(*idx);
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.OrderedDictionary.SequenceOps",
        "clear_utf8_and_empty_queries",
        CompareMode::Exact,
        "clear・日本語UTF-8キー・空辞書境界",
        |w| {
            let ops: &[(u8, i32, &str, i32)] = &[
                (0, 0, "初期", 1),
                (10, 0, "", 0),
                (2, 0, "", 0),
                (6, 0, "初期", 0),
                (0, 0, "日本語キーA", 100),
                (0, 0, "日本語キーB", 200),
            ];
            w.write_array(ops, |pw, (op, idx, k, v)| {
                pw.write_u8(*op);
                pw.write_i32(*idx);
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    // TryInsertAtError (Error)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.OrderedDictionary.TryInsertAtError",
        "index_out_of_bounds",
        CompareMode::Error,
        "try_insert_at 範囲外インデックス (InvalidInput vs ArgumentOutOfRangeException)",
        |w| {
            let init: &[(&str, i32)] = &[("a", 1)];
            w.write_array(init, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_u32(5);
            w.write_str("z");
            w.write_i32(99);
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.OrderedDictionary.TryInsertAtError",
        "duplicate_key_other_index",
        CompareMode::Error,
        "try_insert_at 別位置キー重複 (AlreadyExists vs ArgumentException)",
        |w| {
            let init: &[(&str, i32)] = &[("a", 1), ("b", 2)];
            w.write_array(init, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_u32(1);
            w.write_str("a");
            w.write_i32(99);
        },
    );

    // InsertAtSameIndex (Changed)
    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.OrderedDictionary.InsertAtSameIndex",
        "same_index_replaces_in_dotrs_throws_in_csharp",
        CompareMode::Changed,
        "同一位置既存キーへの try_insert_at: dotrs値置換 vs C# ArgumentException",
        |w| {
            let init: &[(&str, i32)] = &[("a", 10), ("b", 20)];
            w.write_array(init, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_u32(0);
            w.write_str("a");
            w.write_i32(99);
        },
        verify_od_insert_at_same_index,
    );

    // RemoveAtOutOfBounds (Changed)
    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.OrderedDictionary.RemoveAtOutOfBounds",
        "remove_at_oob_none_vs_throws",
        CompareMode::Changed,
        "範囲外 remove_at: dotrs None vs C# ArgumentOutOfRangeException",
        |w| {
            let init: &[(&str, i32)] = &[("a", 10)];
            w.write_array(init, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_u32(5);
        },
        verify_od_remove_at_oob,
    );

    // DotrsFeatures (DotrsOnly)
    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.OrderedDictionary.DotrsFeatures",
        "swap_remove_partial_eq_and_iterators",
        CompareMode::DotrsOnly,
        "swap_remove / PartialEq順序感度 / try_get / OrderedDictionaryIterators",
        |_| {},
        verify_dotrs_single_bool_true,
    );
}

fn register_hash_set(reg: &mut SuiteRegistry) {
    // BasicAndSetOps (Exact)
    let set_cases: [(&str, &[i32], u8, &[i32], &str); 7] = [
        (
            "insert_dup_contains_remove_retain",
            &[1, 2, 2, 3, 4, 5],
            0,
            &[2, 99],
            "重複insert・contains・remove・retain(偶数)",
        ),
        (
            "union_with",
            &[1, 2],
            1,
            &[2, 3, 4, 4],
            "union_with 和集合（重複入力含む）",
        ),
        (
            "intersect_with",
            &[1, 2, 3, 4],
            2,
            &[2, 4, 6],
            "intersect_with 積集合",
        ),
        (
            "except_with",
            &[1, 2, 3, 4],
            3,
            &[2, 4, 9],
            "except_with 差集合",
        ),
        (
            "symmetric_difference_with_duplicates",
            &[1, 2, 3],
            4,
            &[2, 2, 3, 3, 4, 4],
            "symmetric_difference_with 重複入力耐性 A△B={1,4}",
        ),
        (
            "symmetric_difference_empty_receiver",
            &[],
            4,
            &[10, 10, 20, 20],
            "空セットに対する重複入力対称差",
        ),
        (
            "clear_set",
            &[10, 20, 30],
            5,
            &[],
            "clear 後の空集合確認",
        ),
    ];

    for (name, init_a, op, arg_b, summary) in set_cases {
        reg.add(
            NS_COLLECTIONS,
            "System.Collections.HashSet.BasicAndSetOps",
            name,
            CompareMode::Exact,
            summary,
            |w| {
                w.write_i32_array(init_a);
                w.write_u8(op);
                w.write_i32_array(arg_b);
            },
        );
    }

    // Relations (Exact)
    let rel_cases: [(&str, &[i32], &[i32], &str); 5] = [
        (
            "proper_subset_and_superset",
            &[1, 2],
            &[1, 2, 3],
            "真部分集合・部分集合・重複判定",
        ),
        (
            "equal_sets",
            &[10, 20, 30],
            &[30, 10, 20],
            "同一集合 (is_proper_subset=false, set_equals=true)",
        ),
        (
            "disjoint_sets",
            &[1, 2],
            &[3, 4],
            "互いに素 (overlaps=false, is_disjoint=true)",
        ),
        ("both_empty", &[], &[], "空集合同士の関係判定"),
        ("empty_vs_nonempty", &[], &[1], "空集合 vs 非空集合"),
    ];

    for (name, a, b, summary) in rel_cases {
        reg.add(
            NS_COLLECTIONS,
            "System.Collections.HashSet.Relations",
            name,
            CompareMode::Exact,
            summary,
            |w| {
                w.write_i32_array(a);
                w.write_i32_array(b);
            },
        );
    }

    // StringAndIterOps (DotrsOnly)
    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.HashSet.StringAndIterOps",
        "borrow_str_and_iterators",
        CompareMode::DotrsOnly,
        "Borrow<&str>ゼロ確保検索削除・SetIter/SetIntoIter・容量管理",
        |_| {},
        verify_dotrs_single_bool_true,
    );
}

fn register_priority_queue(reg: &mut SuiteRegistry) {
    // HeapOps (Exact: ソート厳禁、ユニーク優先度使用)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.PriorityQueue.HeapOps",
        "enqueue_dequeue_peek_min_heap",
        CompareMode::Exact,
        "Min-Heap enqueue/peek/dequeue/dequeue_with_priority (i32::MIN/MAX 境界含む)",
        |w| {
            let initial: &[(&str, i32)] = &[
                ("low", 30),
                ("min_bound", i32::MIN),
                ("mid", 0),
                ("max_bound", i32::MAX),
            ];
            let ops: &[(u8, &str, i32)] = &[
                (3, "", 0),            // peek -> min_bound
                (1, "", 0),            // dequeue -> min_bound
                (0, "neg", -100),      // enqueue neg(-100)
                (2, "", 0),            // dequeue_with_priority -> ("neg", -100)
                (0, "urgent", -1),
            ];
            w.write_array(initial, |pw, (e, p)| {
                pw.write_str(e);
                pw.write_i32(*p);
            });
            w.write_array(ops, |pw, (op, e, p)| {
                pw.write_u8(*op);
                pw.write_str(e);
                pw.write_i32(*p);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.PriorityQueue.HeapOps",
        "enqueue_dequeue_bypass_and_replace",
        CompareMode::Exact,
        "enqueue_dequeue (バイパス/置換/空) + dequeue_then_enqueue + clear",
        |w| {
            let initial: &[(&str, i32)] = &[("t1", 10), ("t2", 20)];
            let ops: &[(u8, &str, i32)] = &[
                (4, "bypass", 2),   // 2 < 10 -> そのまま返却
                (4, "replace", 15), // 10 <= 15 -> t1(10) 取り出し + replace(15) 挿入
                (5, "after_deq", 25), // dequeue_then_enqueue: replace(15) 取り出し + after_deq(25) 挿入
                (6, "", 0),           // clear
                (4, "on_empty", 5),   // 空キューで enqueue_dequeue -> そのまま返却
                (0, "final", 7),
            ];
            w.write_array(initial, |pw, (e, p)| {
                pw.write_str(e);
                pw.write_i32(*p);
            });
            w.write_array(ops, |pw, (op, e, p)| {
                pw.write_u8(*op);
                pw.write_str(e);
                pw.write_i32(*p);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.PriorityQueue.HeapOps",
        "utf8_elements_and_empty_ops",
        CompareMode::Exact,
        "日本語UTF-8要素と空キュー操作",
        |w| {
            let initial: &[(&str, i32)] = &[];
            let ops: &[(u8, &str, i32)] = &[
                (1, "", 0),
                (2, "", 0),
                (3, "", 0),
                (0, "日本語タスク🚀", 2),
                (0, "最優先タスク", 1),
            ];
            w.write_array(initial, |pw, (e, p)| {
                pw.write_str(e);
                pw.write_i32(*p);
            });
            w.write_array(ops, |pw, (op, e, p)| {
                pw.write_u8(*op);
                pw.write_str(e);
                pw.write_i32(*p);
            });
        },
    );

    // FromVecBuild (Exact)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.PriorityQueue.FromVecBuild",
        "bottom_up_build_reverse_sorted",
        CompareMode::Exact,
        "Vec からのボトムアップ構築 (FromIterator)",
        |w| {
            let items: &[(&str, i32)] = &[
                ("p50", 50),
                ("p40", 40),
                ("p30", 30),
                ("p20", 20),
                ("p10", 10),
                ("p0", 0),
            ];
            w.write_array(items, |pw, (e, p)| {
                pw.write_str(e);
                pw.write_i32(*p);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.PriorityQueue.FromVecBuild",
        "bottom_up_build_empty",
        CompareMode::Exact,
        "空 Vec からのボトムアップ構築",
        |w| {
            let items: &[(&str, i32)] = &[];
            w.write_array(items, |pw, (e, p)| {
                pw.write_str(e);
                pw.write_i32(*p);
            });
        },
    );

    // EmptyBehavior (Changed)
    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.PriorityQueue.EmptyBehavior",
        "empty_dequeue_none_vs_throws",
        CompareMode::Changed,
        "空キュー dequeue: dotrs None vs C# InvalidOperationException",
        |w| w.write_u8(0),
        verify_pq_empty_behavior,
    );

    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.PriorityQueue.EmptyBehavior",
        "empty_peek_none_vs_throws",
        CompareMode::Changed,
        "空キュー peek: dotrs None vs C# InvalidOperationException",
        |w| w.write_u8(1),
        verify_pq_empty_behavior,
    );

    // DuplicateAndDotrsExt (DotrsOnly)
    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.PriorityQueue.DuplicateAndDotrsExt",
        "duplicate_priorities_non_ord_element",
        CompareMode::DotrsOnly,
        "重複優先度・非Ord要素・PriorityQueueIter・into_sorted_vec・const初期化",
        |w| {
            let items: &[(&str, i32)] = &[
                ("b1", 5),
                ("c1", 10),
                ("a", 1),
                ("b2", 5),
                ("d", 20),
                ("c2", 10),
            ];
            w.write_array(items, |pw, (e, p)| {
                pw.write_str(e);
                pw.write_i32(*p);
            });
        },
        verify_pq_duplicate_dotrs,
    );
}

fn register_collection_aliases(reg: &mut SuiteRegistry) {
    // ListOps (Exact)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.CollectionAliases.ListOps",
        "push_insert_remove_get_set_contains",
        CompareMode::Exact,
        "List<T>: push/insert/remove_at/get/set/contains + 境界ガード",
        |w| {
            let ops: &[(u8, i32, i32)] = &[
                (0, 0, 10),
                (0, 0, 30),
                (1, 1, 20),   // [10, 20, 30]
                (1, 10, 99),  // 範囲外 insert ガード -> false
                (1, -1, 99),  // 負数 insert ガード -> false
                (3, 1, 0),    // get(1) -> Some(20)
                (3, 5, 0),    // get(5) -> None
                (4, 1, 25),   // set(1, 25) -> true
                (4, 9, 99),   // set(9, 99) -> false
                (5, 0, 25),   // contains(25) -> true
                (2, 0, 0),    // remove_at(0) -> Some(10)
                (2, 99, 0),   // remove_at(99) -> None
            ];
            w.write_array(ops, |pw, (op, idx, val)| {
                pw.write_u8(*op);
                pw.write_i32(*idx);
                pw.write_i32(*val);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.CollectionAliases.ListOps",
        "empty_and_clear",
        CompareMode::Exact,
        "List<T>: 空リスト境界と clear",
        |w| {
            let ops: &[(u8, i32, i32)] = &[
                (3, 0, 0),
                (2, 0, 0),
                (5, 0, 42),
                (0, 0, i32::MIN),
                (0, 0, i32::MAX),
                (6, 0, 0),
            ];
            w.write_array(ops, |pw, (op, idx, val)| {
                pw.write_u8(*op);
                pw.write_i32(*idx);
                pw.write_i32(*val);
            });
        },
    );

    // QueueOps (Exact)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.CollectionAliases.QueueOps",
        "fifo_and_wraparound_utf8",
        CompareMode::Exact,
        "Queue<T>: FIFO順・交互循環・空キュー・日本語UTF-8・clear",
        |w| {
            let ops: &[(u8, &str)] = &[
                (1, ""), // 空 dequeue -> None
                (2, ""), // 空 peek -> None
                (0, "job-1"),
                (0, "日本語ジョブ🚀"),
                (2, ""), // peek -> job-1
                (1, ""), // dequeue -> job-1
                (0, "job-3"),
                (0, "job-4"),
                (1, ""), // dequeue -> 日本語ジョブ🚀
            ];
            w.write_array(ops, |pw, (op, s)| {
                pw.write_u8(*op);
                pw.write_str(s);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.CollectionAliases.QueueOps",
        "clear_and_empty_state",
        CompareMode::Exact,
        "Queue<T>: clear 後の空状態",
        |w| {
            let ops: &[(u8, &str)] = &[
                (0, "a"),
                (0, "b"),
                (3, ""),
                (2, ""),
                (0, "c"),
            ];
            w.write_array(ops, |pw, (op, s)| {
                pw.write_u8(*op);
                pw.write_str(s);
            });
        },
    );

    // SortedDictionaryOps (Exact)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.CollectionAliases.SortedDictionaryOps",
        "ordered_keys_and_range_query",
        CompareMode::Exact,
        "SortedDictionary<K,V>: 逆順挿入のネイティブ昇順・MIN/MAX・range",
        |w| {
            let ops: &[(u8, i32, &str)] = &[
                (0, 30, "thirty"),
                (0, 10, "ten"),
                (0, i32::MAX, "max"),
                (0, i32::MIN, "min"),
                (0, 20, "twenty"),
                (0, 20, "TWENTY"),
                (1, 20, ""),
                (2, 10, ""),
                (3, 30, ""),
                (3, 999, ""),
            ];
            w.write_array(ops, |pw, (op, k, v)| {
                pw.write_u8(*op);
                pw.write_i32(*k);
                pw.write_str(v);
            });
            w.write_i32(10);
            w.write_i32(25);
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.CollectionAliases.SortedDictionaryOps",
        "empty_and_inverted_range",
        CompareMode::Exact,
        "SortedDictionary<K,V>: clear・空辞書・逆転範囲境界",
        |w| {
            let ops: &[(u8, i32, &str)] = &[(0, 1, "one"), (4, 0, ""), (1, 1, "")];
            w.write_array(ops, |pw, (op, k, v)| {
                pw.write_u8(*op);
                pw.write_i32(*k);
                pw.write_str(v);
            });
            w.write_i32(10);
            w.write_i32(5);
        },
    );

    // SortedSetOps (Exact)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.CollectionAliases.SortedSetOps",
        "min_max_range_relations",
        CompareMode::Exact,
        "SortedSet<T>: Min/Max・GetViewBetween/range・部分集合・削除後昇順",
        |w| {
            w.write_i32_array(&[50, 10, 30, 30, 20, 40]);
            w.write_i32_array(&[10, 20, 30, 40, 50, 60]);
            w.write_i32(15);
            w.write_i32(45);
            w.write_i32(30);
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.CollectionAliases.SortedSetOps",
        "empty_set_and_inverted_range",
        CompareMode::Exact,
        "SortedSet<T>: 空集合 Min/Max=None・逆転範囲",
        |w| {
            w.write_i32_array(&[]);
            w.write_i32_array(&[1, 2]);
            w.write_i32(10);
            w.write_i32(5);
            w.write_i32(1);
        },
    );
}

fn verify_od_insert_at_same_index(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let err_name = expect_err_env("csharp", orig)?;
    if err_name != "ArgumentException" {
        return Err(format!(
            "[csharp] ArgumentException を期待しましたが {err_name} でした"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let old_opt = r.read_option(|pr| pr.read_i32())?;
    let cur_val = r.read_i32()?;
    let len_u32 = r.read_u32()?;
    r.ensure_exhausted()?;

    if old_opt != Some(10) || cur_val != 99 || len_u32 != 2 {
        return Err(format!(
            "dotrs try_insert_at 同一位置置換不正: old={old_opt:?}, cur={cur_val}, len={len_u32}"
        ));
    }
    Ok(())
}

fn verify_od_remove_at_oob(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let err_name = expect_err_env("csharp", orig)?;
    if err_name != "ArgumentOutOfRangeException" {
        return Err(format!(
            "[csharp] ArgumentOutOfRangeException を期待しましたが {err_name} でした"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let is_none = r.read_bool()?;
    r.ensure_exhausted()?;

    if !is_none {
        return Err(String::from("dotrs remove_at 範囲外が None を返しませんでした"));
    }
    Ok(())
}

fn verify_pq_empty_behavior(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let err_name = expect_err_env("csharp", orig)?;
    if err_name != "InvalidOperationException" {
        return Err(format!(
            "[csharp] InvalidOperationException を期待しましたが {err_name} でした"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let is_none = r.read_bool()?;
    r.ensure_exhausted()?;

    if !is_none {
        return Err(String::from("dotrs 空キュー操作が None を返しませんでした"));
    }
    Ok(())
}

fn verify_pq_duplicate_dotrs(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let all_ok = r.read_bool()?;
    let prios = r.read_i32_array()?;
    r.ensure_exhausted()?;

    if !all_ok {
        return Err(String::from("PriorityQueue 拡張検証フラグが false でした"));
    }
    let expected: &[i32] = &[1, 5, 5, 10, 10, 20];
    if prios != expected {
        return Err(format!(
            "dequeue 優先度列が不一致です: actual={prios:?}, expected={expected:?}"
        ));
    }
    Ok(())
}
