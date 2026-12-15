use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Collections::{
    HashSet, List, OrderedDictionary, PriorityQueue, Queue, SortedDictionary, SortedSet,
};
use dotrs::System::IO::IoErrorKind;

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

/// `OrderedDictionary`・`HashSet`・`PriorityQueue`・`CollectionAliases` 関連ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    // System.Collections: OrderedDictionary
    reg.register(
        "System.Collections.OrderedDictionary.SequenceOps",
        handle_ordered_dictionary_sequence_ops,
    );
    reg.register(
        "System.Collections.OrderedDictionary.TryInsertAtError",
        handle_ordered_dictionary_try_insert_at_error,
    );
    reg.register(
        "System.Collections.OrderedDictionary.InsertAtSameIndex",
        handle_ordered_dictionary_insert_at_same_index,
    );
    reg.register(
        "System.Collections.OrderedDictionary.RemoveAtOutOfBounds",
        handle_ordered_dictionary_remove_at_out_of_bounds,
    );
    reg.register(
        "System.Collections.OrderedDictionary.DotrsFeatures",
        handle_ordered_dictionary_dotrs_features,
    );

    // System.Collections: HashSet
    reg.register(
        "System.Collections.HashSet.BasicAndSetOps",
        handle_hash_set_basic_and_set_ops,
    );
    reg.register(
        "System.Collections.HashSet.Relations",
        handle_hash_set_relations,
    );
    reg.register(
        "System.Collections.HashSet.StringAndIterOps",
        handle_hash_set_string_and_iter_ops,
    );

    // System.Collections: PriorityQueue
    reg.register(
        "System.Collections.PriorityQueue.HeapOps",
        handle_priority_queue_heap_ops,
    );
    reg.register(
        "System.Collections.PriorityQueue.FromVecBuild",
        handle_priority_queue_from_vec_build,
    );
    reg.register(
        "System.Collections.PriorityQueue.EmptyBehavior",
        handle_priority_queue_empty_behavior,
    );
    reg.register(
        "System.Collections.PriorityQueue.DuplicateAndDotrsExt",
        handle_priority_queue_duplicate_and_dotrs_ext,
    );

    // System.Collections: CollectionAliases
    reg.register(
        "System.Collections.CollectionAliases.ListOps",
        handle_collection_aliases_list_ops,
    );
    reg.register(
        "System.Collections.CollectionAliases.QueueOps",
        handle_collection_aliases_queue_ops,
    );
    reg.register(
        "System.Collections.CollectionAliases.SortedDictionaryOps",
        handle_collection_aliases_sorted_dictionary_ops,
    );
    reg.register(
        "System.Collections.CollectionAliases.SortedSetOps",
        handle_collection_aliases_sorted_set_ops,
    );
}

fn handle_ordered_dictionary_sequence_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ops = match reader.read_array(|r| {
        let op = r.read_u8()?;
        let idx = r.read_i32()?;
        let key = r.read_string()?;
        let val = r.read_i32()?;
        Ok((op, idx, key, val))
    }) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut od: OrderedDictionary<String, i32> = OrderedDictionary::new();
    let mut out_w = PayloadWriter::new();

    for (op, idx, key, val) in ops {
        match op {
            0 => {
                let prev = od.insert(key, val);
                out_w.write_u8(0);
                out_w.write_option(prev.as_ref(), |pw, x| pw.write_i32(*x));
            }
            1 => {
                let added = od.try_add(key, val);
                out_w.write_u8(1);
                out_w.write_bool(added);
            }
            2 => {
                out_w.write_u8(2);
                if let Some((k, v)) = usize::try_from(idx).ok().and_then(|u| od.get_at(u)) {
                    out_w.write_bool(true);
                    out_w.write_str(k.as_str());
                    out_w.write_i32(*v);
                } else {
                    out_w.write_bool(false);
                }
            }
            3 => {
                out_w.write_u8(3);
                if let Some((_, v)) = usize::try_from(idx).ok().and_then(|u| od.get_at_mut(u)) {
                    *v = val;
                    out_w.write_bool(true);
                } else {
                    out_w.write_bool(false);
                }
            }
            4 => {
                let prev = od.remove(key.as_str());
                out_w.write_u8(4);
                out_w.write_option(prev.as_ref(), |pw, x| pw.write_i32(*x));
            }
            5 => {
                out_w.write_u8(5);
                if let Some((k, v)) = usize::try_from(idx).ok().and_then(|u| od.remove_at(u)) {
                    out_w.write_bool(true);
                    out_w.write_str(k.as_str());
                    out_w.write_i32(v);
                } else {
                    out_w.write_bool(false);
                }
            }
            6 => {
                let pos = od.index_of(key.as_str()).and_then(|u| u32::try_from(u).ok());
                out_w.write_u8(6);
                out_w.write_option(pos.as_ref(), |pw, x| pw.write_u32(*x));
            }
            7 => {
                let found = od.get(key.as_str()).copied();
                out_w.write_u8(7);
                out_w.write_option(found.as_ref(), |pw, x| pw.write_i32(*x));
            }
            8 => {
                let got = *od.get_or(key.as_str(), &val);
                out_w.write_u8(8);
                out_w.write_i32(got);
            }
            9 => {
                let has = od.contains_key(key.as_str());
                out_w.write_u8(9);
                out_w.write_bool(has);
            }
            10 => {
                od.clear();
            }
            11 => {
                od.retain(|_k, v| *v >= val);
            }
            12 => {
                let u_idx = match usize::try_from(idx) {
                    Ok(u) => u,
                    Err(_) => return RpcOutcome::expected_error("InvalidInput"),
                };
                match od.try_insert_at(u_idx, key, val) {
                    Ok(_) => {
                        out_w.write_u8(12);
                        out_w.write_bool(true);
                    }
                    Err(e) => return RpcOutcome::expected_error(&format!("{:?}", e.kind())),
                }
            }
            _ => return RpcOutcome::fatal(&format!("不正な OrderedDictionary op です: {op}")),
        }
    }

    // ソート厳禁：挿入順のまま出力
    let items: Vec<(&str, i32)> = od.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let count = u32::try_from(od.len()).unwrap_or(u32::MAX);
    let is_empty = od.is_empty();
    let ops_bytes = out_w.into_vec();

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&ops_bytes);
        w.write_u32(count);
        w.write_bool(is_empty);
        w.write_array(&items, |pw, (k, v)| {
            pw.write_str(k);
            pw.write_i32(*v);
        });
    })
}

fn handle_ordered_dictionary_try_insert_at_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let idx = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key = match reader.read_string() {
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

    let mut od: OrderedDictionary<String, i32> = OrderedDictionary::new();
    for (k, v) in initial {
        od.insert(k, v);
    }
    match od.try_insert_at(idx, key, val) {
        Ok(_) => RpcOutcome::ok_with(|_| {}),
        Err(err) => RpcOutcome::expected_error(&format!("{:?}", err.kind())),
    }
}

fn handle_ordered_dictionary_insert_at_same_index(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let idx = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key = match reader.read_string() {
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

    let mut od: OrderedDictionary<String, i32> = OrderedDictionary::new();
    for (k, v) in initial {
        od.insert(k, v);
    }
    match od.try_insert_at(idx, key, val) {
        Ok(old_opt) => {
            let cur_val = od.get_at(idx).map(|(_, v)| *v).unwrap_or(-1);
            let len_u32 = u32::try_from(od.len()).unwrap_or(u32::MAX);
            RpcOutcome::ok_with(|w| {
                w.write_option(old_opt.as_ref(), |pw, x| pw.write_i32(*x));
                w.write_i32(cur_val);
                w.write_u32(len_u32);
            })
        }
        Err(err) => RpcOutcome::expected_error(&format!("{:?}", err.kind())),
    }
}

fn handle_ordered_dictionary_remove_at_out_of_bounds(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let idx = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut od: OrderedDictionary<String, i32> = OrderedDictionary::new();
    for (k, v) in initial {
        od.insert(k, v);
    }
    let removed = od.remove_at(idx);
    RpcOutcome::ok_with(|w| {
        w.write_bool(removed.is_none());
    })
}

fn handle_ordered_dictionary_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut od1: OrderedDictionary<String, i32> = OrderedDictionary::with_capacity(4);
    od1.reserve(8);
    od1.insert(String::from("a"), 1);
    od1.insert(String::from("b"), 2);
    od1.insert(String::from("c"), 3);
    od1.insert(String::from("d"), 4);

    // swap_remove("a") -> 末尾 "d" が index 0 に移動する
    let swap_rem = od1.swap_remove("a");
    let after_swap: Vec<&str> = od1.keys().map(String::as_str).collect();
    let swap_ok = swap_rem == Some(1)
        && after_swap == ["d", "b", "c"]
        && od1.index_of("d") == Some(0)
        && od1.get_full("b") == Some((1, &String::from("b"), &2));

    // PartialEq 順序感度
    let mut od_a: OrderedDictionary<&str, i32> = OrderedDictionary::new();
    od_a.insert("x", 10);
    od_a.insert("y", 20);
    let mut od_b: OrderedDictionary<&str, i32> = OrderedDictionary::new();
    od_b.insert("y", 20);
    od_b.insert("x", 10);
    let mut od_c = od_a.clone();
    let eq_ok = od_a != od_b && od_a == od_c;

    // try_get / get_or_add / get_mut / shrink_to_fit
    let try_get_missing = match od_c.try_get("missing") {
        Err(e) => e.kind() == IoErrorKind::NotFound,
        Ok(_) => false,
    };
    *od_c.get_or_add("z", || 30) += 5;
    if let Some(v) = od_c.get_mut("x") {
        *v += 1;
    }
    od_c.shrink_to_fit();

    // イテレータ 5 種 (OrderedIter, OrderedIterMut, OrderedIntoIter, OrderedKeys, OrderedValues)
    let mut it = od_c.iter();
    let it_ok = it.size_hint() == (3, Some(3))
        && it.next() == Some((&"x", &11))
        && it.len() == 2;
    let k_ok = od_c.keys().copied().eq(["x", "y", "z"]);
    let v_ok = od_c.values().copied().eq([11, 20, 35]);

    for (_k, v) in od_c.iter_mut() {
        *v *= 2;
    }
    let mut into_it = od_c.into_iter();
    let into_ok = into_it.len() == 3
        && into_it.next() == Some(("x", 22))
        && into_it.next() == Some(("y", 40))
        && into_it.next() == Some(("z", 70))
        && into_it.next().is_none();

    let mut od_empty: OrderedDictionary<&str, i32> = OrderedDictionary::with_capacity(8);
    od_empty.clear();
    od_empty.shrink_to_fit();
    let cap_zero = od_empty.capacity() == 0 && od_empty.count() == 0;

    let all_ok = swap_ok && eq_ok && try_get_missing && it_ok && k_ok && v_ok && into_ok && cap_zero;
    RpcOutcome::ok_with(|w| w.write_bool(all_ok))
}

fn handle_hash_set_basic_and_set_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let init_a = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let arg_b = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut set: HashSet<i32> = HashSet::new();
    let mut add_results = Vec::with_capacity(init_a.len());
    for x in init_a {
        add_results.push(set.insert(x));
    }

    let mut op_flags = Vec::new();
    match op {
        0 => {
            for x in arg_b {
                op_flags.push(set.contains(&x));
                op_flags.push(set.remove(&x));
            }
            set.retain(|&x| x % 2 == 0);
        }
        1 => {
            set.union_with(arg_b);
        }
        2 => {
            let set_b: HashSet<i32> = arg_b.into_iter().collect();
            set.intersect_with(&set_b);
        }
        3 => {
            let set_b: HashSet<i32> = arg_b.into_iter().collect();
            set.except_with(&set_b);
        }
        4 => {
            set.symmetric_difference_with(arg_b);
        }
        5 => {
            set.clear();
        }
        _ => return RpcOutcome::fatal(&format!("不正な HashSet op です: {op}")),
    }

    // 全件列挙比較時のみ要素昇順ソートを許可
    let mut sorted: Vec<i32> = set.iter().copied().collect();
    sorted.sort();
    let count = u32::try_from(set.len()).unwrap_or(u32::MAX);
    let is_empty = set.is_empty();

    RpcOutcome::ok_with(|w| {
        w.write_array(&add_results, |pw, b| pw.write_bool(*b));
        w.write_array(&op_flags, |pw, b| pw.write_bool(*b));
        w.write_u32(count);
        w.write_bool(is_empty);
        w.write_i32_array(&sorted);
    })
}

fn handle_hash_set_relations(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let set_a: HashSet<i32> = a.into_iter().collect();
    let set_b: HashSet<i32> = b.into_iter().collect();

    let is_subset = set_a.is_subset(&set_b);
    let is_superset = set_a.is_superset(&set_b);
    let is_proper_subset = set_a.is_proper_subset(&set_b);
    let is_proper_superset = set_a.is_proper_superset(&set_b);
    let overlaps = set_a.overlaps(&set_b);
    let is_disjoint = set_a.is_disjoint(&set_b);
    let set_equals = set_a == set_b;

    RpcOutcome::ok_with(|w| {
        w.write_bool(is_subset);
        w.write_bool(is_superset);
        w.write_bool(is_proper_subset);
        w.write_bool(is_proper_superset);
        w.write_bool(overlaps);
        w.write_bool(is_disjoint);
        w.write_bool(set_equals);
    })
}

fn handle_hash_set_string_and_iter_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut s: HashSet<String> = HashSet::with_capacity(8);
    s.reserve(8);
    let add1 = s.add(String::from("alpha"));
    let add_dup = s.insert(String::from("alpha"));
    let add2 = s.insert(String::from("beta"));
    let has_borrow = s.contains("alpha") && !s.contains("gamma");
    let rem_borrow = s.remove("alpha");

    let mut it = s.iter();
    let iter_ok = it.size_hint() == (1, Some(1))
        && it.len() == 1
        && it.next().map(String::as_str) == Some("beta")
        && it.next().is_none();

    s.extend([String::from("delta"), String::from("gamma")]);
    let count_ok = s.count() == 3;
    let mut into_it = s.clone().into_iter();
    let into_ok = into_it.len() == 3 && into_it.next().is_some() && into_it.len() == 2;

    s.clear();
    s.shrink_to_fit();
    let empty_cap = s.capacity() == 0 && s.is_empty();

    let all_ok =
        add1 && !add_dup && add2 && has_borrow && rem_borrow && iter_ok && count_ok && into_ok && empty_cap;
    RpcOutcome::ok_with(|w| w.write_bool(all_ok))
}

fn handle_priority_queue_heap_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let initial = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ops = match reader.read_array(|r| Ok((r.read_u8()?, r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut pq: PriorityQueue<String, i32> = PriorityQueue::new();
    for (e, p) in initial {
        pq.enqueue(e, p);
    }

    let mut out_w = PayloadWriter::new();
    for (op, elem, prio) in ops {
        match op {
            0 => pq.enqueue(elem, prio),
            1 => {
                let deq = pq.dequeue();
                out_w.write_u8(1);
                out_w.write_option(deq.as_ref(), |pw, s| pw.write_str(s.as_str()));
            }
            2 => {
                out_w.write_u8(2);
                if let Some((deq, dp)) = pq.dequeue_with_priority() {
                    out_w.write_bool(true);
                    out_w.write_str(deq.as_str());
                    out_w.write_i32(dp);
                } else {
                    out_w.write_bool(false);
                }
            }
            3 => {
                out_w.write_u8(3);
                if let Some((pk, &pp)) = pq.peek() {
                    out_w.write_bool(true);
                    out_w.write_str(pk.as_str());
                    out_w.write_i32(pp);
                } else {
                    out_w.write_bool(false);
                }
            }
            4 => {
                let (ret_e, ret_p) = pq.enqueue_dequeue(elem, prio);
                out_w.write_u8(4);
                out_w.write_str(ret_e.as_str());
                out_w.write_i32(ret_p);
            }
            5 => {
                out_w.write_u8(5);
                if let Some((deq, dp)) = pq.dequeue_with_priority() {
                    out_w.write_bool(true);
                    out_w.write_str(deq.as_str());
                    out_w.write_i32(dp);
                } else {
                    out_w.write_bool(false);
                }
                pq.enqueue(elem, prio);
            }
            6 => pq.clear(),
            _ => return RpcOutcome::fatal(&format!("不正な PriorityQueue op です: {op}")),
        }
    }

    let count = u32::try_from(pq.len()).unwrap_or(u32::MAX);
    let is_empty = pq.is_empty();
    // ソート厳禁：dequeue 順をそのまま出力
    let mut drained = Vec::with_capacity(pq.len());
    while let Some((e, p)) = pq.dequeue_with_priority() {
        drained.push((e, p));
    }

    let ops_bytes = out_w.into_vec();
    RpcOutcome::ok_with(|w| {
        w.write_bytes(&ops_bytes);
        w.write_u32(count);
        w.write_bool(is_empty);
        w.write_array(&drained, |pw, (e, p)| {
            pw.write_str(e.as_str());
            pw.write_i32(*p);
        });
    })
}

fn handle_priority_queue_from_vec_build(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let items = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut pq: PriorityQueue<String, i32> = items.into_iter().collect();
    let count = u32::try_from(pq.count()).unwrap_or(u32::MAX);
    let mut drained = Vec::with_capacity(pq.len());
    while let Some((e, p)) = pq.dequeue_with_priority() {
        drained.push((e, p));
    }

    RpcOutcome::ok_with(|w| {
        w.write_u32(count);
        w.write_array(&drained, |pw, (e, p)| {
            pw.write_str(e.as_str());
            pw.write_i32(*p);
        });
    })
}

fn handle_priority_queue_empty_behavior(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut pq: PriorityQueue<String, i32> = PriorityQueue::new();
    match mode {
        0 => {
            let deq = pq.dequeue();
            RpcOutcome::ok_with(|w| w.write_bool(deq.is_none()))
        }
        1 => {
            let pk = pq.peek();
            RpcOutcome::ok_with(|w| w.write_bool(pk.is_none()))
        }
        _ => RpcOutcome::fatal(&format!("不正な PriorityQueueEmptyBehavior mode です: {mode}")),
    }
}

struct NonOrdJob {
    label: String,
}

fn handle_priority_queue_duplicate_and_dotrs_ext(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let items = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const EMPTY_CONST: PriorityQueue<&'static str, i32> = PriorityQueue::new();
    let const_ok = EMPTY_CONST.is_empty() && EMPTY_CONST.capacity() == 0;

    let mut pq: PriorityQueue<NonOrdJob, i32> = PriorityQueue::with_capacity(items.len());
    pq.reserve(4);
    for (label, prio) in &items {
        pq.enqueue(
            NonOrdJob {
                label: label.clone(),
            },
            *prio,
        );
    }

    let mut iter = pq.unordered_items();
    let iter_len_ok = iter.size_hint() == (items.len(), Some(items.len())) && iter.len() == items.len();
    let mut iter_count = 0usize;
    while iter.next().is_some() {
        iter_count = iter_count.saturating_add(1);
    }
    let iter_exhausted_ok = iter_count == items.len() && iter.next().is_none();

    let sorted = pq.clone_items_via_sorted_vec_check(items.len());
    let mut pq_deq = pq;
    let mut deq_prios = Vec::with_capacity(items.len());
    let mut deq_labels = Vec::with_capacity(items.len());
    while let Some((job, p)) = pq_deq.dequeue_with_priority() {
        deq_prios.push(p);
        deq_labels.push(job.label);
    }

    let non_decreasing = deq_prios.windows(2).all(|w| {
        match (w.first(), w.get(1)) {
            (Some(a), Some(b)) => a <= b,
            _ => true,
        }
    });

    // 元入力と取り出し要素がマルチセットとして一致するか検証するため一時ソート（返却値としては使わない）
    let mut expected_pairs: Vec<(i32, String)> = items.iter().map(|(l, p)| (*p, l.clone())).collect();
    expected_pairs.sort();
    let mut actual_pairs: Vec<(i32, String)> = deq_prios
        .iter()
        .copied()
        .zip(deq_labels.iter().cloned())
        .collect();
    actual_pairs.sort();
    let multiset_ok = expected_pairs == actual_pairs;

    let all_ok = const_ok && iter_len_ok && iter_exhausted_ok && sorted && non_decreasing && multiset_ok;
    RpcOutcome::ok_with(|w| {
        w.write_bool(all_ok);
        w.write_i32_array(&deq_prios);
    })
}

trait PqSortedCheck {
    fn clone_items_via_sorted_vec_check(&self, expected_len: usize) -> bool;
}

impl PqSortedCheck for PriorityQueue<NonOrdJob, i32> {
    fn clone_items_via_sorted_vec_check(&self, expected_len: usize) -> bool {
        let mut copy: PriorityQueue<String, i32> = PriorityQueue::new();
        for (job, p) in self.unordered_items() {
            copy.enqueue(job.label.clone(), *p);
        }
        copy.shrink_to_fit();
        let sorted = copy.into_sorted_vec();
        if sorted.len() != expected_len {
            return false;
        }
        sorted.windows(2).all(|w| match (w.first(), w.get(1)) {
            (Some((_, p0)), Some((_, p1))) => p0 <= p1,
            _ => true,
        })
    }
}

fn handle_collection_aliases_list_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ops = match reader.read_array(|r| Ok((r.read_u8()?, r.read_i32()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut list: List<i32> = List::new();
    let mut out_w = PayloadWriter::new();

    for (op, idx, val) in ops {
        match op {
            0 => list.push(val),
            1 => {
                let ok = match usize::try_from(idx) {
                    Ok(u) if u <= list.len() => {
                        list.insert(u, val);
                        true
                    }
                    _ => false,
                };
                out_w.write_u8(1);
                out_w.write_bool(ok);
            }
            2 => {
                let removed = match usize::try_from(idx) {
                    Ok(u) if u < list.len() => Some(list.remove(u)),
                    _ => None,
                };
                out_w.write_u8(2);
                out_w.write_option(removed.as_ref(), |pw, x| pw.write_i32(*x));
            }
            3 => {
                let got = usize::try_from(idx)
                    .ok()
                    .and_then(|u| list.get(u).copied());
                out_w.write_u8(3);
                out_w.write_option(got.as_ref(), |pw, x| pw.write_i32(*x));
            }
            4 => {
                let ok = if let Some(slot) = usize::try_from(idx).ok().and_then(|u| list.get_mut(u)) {
                    *slot = val;
                    true
                } else {
                    false
                };
                out_w.write_u8(4);
                out_w.write_bool(ok);
            }
            5 => {
                out_w.write_u8(5);
                out_w.write_bool(list.contains(&val));
            }
            6 => list.clear(),
            _ => return RpcOutcome::fatal(&format!("不正な List op です: {op}")),
        }
    }

    let count = u32::try_from(list.len()).unwrap_or(u32::MAX);
    let is_empty = list.is_empty();
    let ops_bytes = out_w.into_vec();

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&ops_bytes);
        w.write_u32(count);
        w.write_bool(is_empty);
        w.write_i32_array(&list);
    })
}

fn handle_collection_aliases_queue_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ops = match reader.read_array(|r| Ok((r.read_u8()?, r.read_string()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut queue: Queue<String> = Queue::new();
    let mut out_w = PayloadWriter::new();

    for (op, val) in ops {
        match op {
            0 => queue.push_back(val),
            1 => {
                let item = queue.pop_front();
                out_w.write_u8(1);
                out_w.write_option(item.as_ref(), |pw, s| pw.write_str(s.as_str()));
            }
            2 => {
                let item = queue.front();
                out_w.write_u8(2);
                out_w.write_option(item, |pw, s| pw.write_str(s.as_str()));
            }
            3 => queue.clear(),
            _ => return RpcOutcome::fatal(&format!("不正な Queue op です: {op}")),
        }
    }

    let count = u32::try_from(queue.len()).unwrap_or(u32::MAX);
    let is_empty = queue.is_empty();
    // ソート厳禁：FIFO 順をそのまま出力
    let mut remaining = Vec::with_capacity(queue.len());
    while let Some(s) = queue.pop_front() {
        remaining.push(s);
    }

    let ops_bytes = out_w.into_vec();
    RpcOutcome::ok_with(|w| {
        w.write_bytes(&ops_bytes);
        w.write_u32(count);
        w.write_bool(is_empty);
        w.write_string_array(&remaining);
    })
}

fn handle_collection_aliases_sorted_dictionary_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ops = match reader.read_array(|r| Ok((r.read_u8()?, r.read_i32()?, r.read_string()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let range_min = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let range_max = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut sd: SortedDictionary<i32, String> = SortedDictionary::new();
    let mut out_w = PayloadWriter::new();

    for (op, key, val) in ops {
        match op {
            0 => {
                let prev = sd.insert(key, val);
                out_w.write_u8(0);
                out_w.write_option(prev.as_ref(), |pw, s| pw.write_str(s.as_str()));
            }
            1 => {
                let cur = sd.get(&key);
                out_w.write_u8(1);
                out_w.write_option(cur, |pw, s| pw.write_str(s.as_str()));
            }
            2 => {
                out_w.write_u8(2);
                out_w.write_bool(sd.contains_key(&key));
            }
            3 => {
                let prev = sd.remove(&key);
                out_w.write_u8(3);
                out_w.write_option(prev.as_ref(), |pw, s| pw.write_str(s.as_str()));
            }
            4 => sd.clear(),
            _ => return RpcOutcome::fatal(&format!("不正な SortedDictionary op です: {op}")),
        }
    }

    // ソート禁止：ネイティブ昇順をそのまま出力
    let all_items: Vec<(i32, &str)> = sd.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let range_items: Vec<(i32, &str)> = if range_min <= range_max {
        sd.range(range_min..=range_max)
            .map(|(k, v)| (*k, v.as_str()))
            .collect()
    } else {
        Vec::new()
    };

    let count = u32::try_from(sd.len()).unwrap_or(u32::MAX);
    let is_empty = sd.is_empty();
    let ops_bytes = out_w.into_vec();

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&ops_bytes);
        w.write_u32(count);
        w.write_bool(is_empty);
        w.write_array(&all_items, |pw, (k, v)| {
            pw.write_i32(*k);
            pw.write_str(v);
        });
        w.write_array(&range_items, |pw, (k, v)| {
            pw.write_i32(*k);
            pw.write_str(v);
        });
    })
}

fn handle_collection_aliases_sorted_set_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let range_min = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let range_max = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let remove_val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut set_a: SortedSet<i32> = SortedSet::new();
    let mut add_flags = Vec::with_capacity(a.len());
    for x in a {
        add_flags.push(set_a.insert(x));
    }
    let set_b: SortedSet<i32> = b.into_iter().collect();

    let min_val = set_a.first().copied();
    let max_val = set_a.last().copied();
    let view: Vec<i32> = if range_min <= range_max {
        set_a.range(range_min..=range_max).copied().collect()
    } else {
        Vec::new()
    };
    let is_subset = set_a.is_subset(&set_b);
    let is_superset = set_a.is_superset(&set_b);
    let overlaps = !set_a.is_disjoint(&set_b);
    let removed = set_a.remove(&remove_val);

    // ソート禁止：SortedSet ネイティブ昇順をそのまま出力
    let after_all: Vec<i32> = set_a.iter().copied().collect();
    let count = u32::try_from(set_a.len()).unwrap_or(u32::MAX);

    RpcOutcome::ok_with(|w| {
        w.write_array(&add_flags, |pw, flag| pw.write_bool(*flag));
        w.write_option(min_val.as_ref(), |pw, x| pw.write_i32(*x));
        w.write_option(max_val.as_ref(), |pw, x| pw.write_i32(*x));
        w.write_i32_array(&view);
        w.write_bool(is_subset);
        w.write_bool(is_superset);
        w.write_bool(overlaps);
        w.write_bool(removed);
        w.write_u32(count);
        w.write_i32_array(&after_all);
    })
}
