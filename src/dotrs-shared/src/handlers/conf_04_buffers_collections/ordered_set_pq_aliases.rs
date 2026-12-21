use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Collections::{HashSet, OrderedDictionary};
use dotrs::System::IO::IoErrorKind;

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

/// `OrderedDictionary`・`HashSet` 関連ハンドラを登録します。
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
                let pos = od
                    .index_of(key.as_str())
                    .and_then(|u| u32::try_from(u).ok());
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
    let it_ok = it.size_hint() == (3, Some(3)) && it.next() == Some((&"x", &11)) && it.len() == 2;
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

    let all_ok =
        swap_ok && eq_ok && try_get_missing && it_ok && k_ok && v_ok && into_ok && cap_zero;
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

    let all_ok = add1
        && !add_dup
        && add2
        && has_borrow
        && rem_borrow
        && iter_ok
        && count_ok
        && into_ok
        && empty_cap;
    RpcOutcome::ok_with(|w| w.write_bool(all_ok))
}
