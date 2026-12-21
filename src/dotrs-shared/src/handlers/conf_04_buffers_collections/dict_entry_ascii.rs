use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::hash::{Hash, Hasher};
use dotrs::System::Collections::{AsciiIgnoreCase, Dictionary, Entry, HashSet};
use dotrs::System::IO::IoErrorKind;

use super::byteset_dict::FnvHasher;
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `Dictionary::entry`・イテレータおよび `AsciiIgnoreCase` 関連ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Collections.Dictionary.DotrsEntryAndIter",
        handle_dictionary_dotrs_entry_and_iter,
    );

    // System.Collections: AsciiIgnoreCase
    reg.register(
        "System.Collections.AsciiIgnoreCase.CompareHash",
        handle_ascii_ignore_case_compare_hash,
    );
    reg.register(
        "System.Collections.AsciiIgnoreCase.NonAsciiAndOrdDiff",
        handle_ascii_ignore_case_non_ascii_and_ord_diff,
    );
    reg.register(
        "System.Collections.AsciiIgnoreCase.DictSetStrOps",
        handle_ascii_ignore_case_dict_set_str_ops,
    );
    reg.register(
        "System.Collections.AsciiIgnoreCase.DotrsApi",
        handle_ascii_ignore_case_dotrs_api,
    );
}

fn handle_dictionary_dotrs_entry_and_iter(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let ok = match scenario {
        0 => {
            let mut d: Dictionary<String, i32> = Dictionary::new();
            let v1 = *d.entry(String::from("a")).or_insert(10);
            let v2 = *d
                .entry(String::from("a"))
                .and_modify(|v| *v += 5)
                .or_insert(99);
            let v3 = *d.entry(String::from("b")).or_insert_with(|| 20);
            let v4 = *d
                .entry(String::from("dotrs"))
                .or_insert_with_key(|k| k.len() as i32);
            let v5 = *d.entry(String::from("def")).or_default();

            let e_vac = d.entry(String::from("unused"));
            let vac_key_match = e_vac.key() == "unused";
            let vac_into_ok = match e_vac {
                Entry::Vacant(v) => v.key() == "unused" && v.into_key() == "unused",
                Entry::Occupied(_) => false,
            };
            let not_inserted = !d.contains_key("unused");

            let vac_ins_ok = match d.entry(String::from("vac_ins")) {
                Entry::Vacant(v) => {
                    let r = v.insert(77);
                    *r += 3;
                    true
                }
                Entry::Occupied(_) => false,
            };

            let occ_ops_ok = match d.entry(String::from("a")) {
                Entry::Occupied(mut occ) => {
                    let k_ok = occ.key() == "a";
                    let g_ok = *occ.get() == 15;
                    *occ.get_mut() += 5;
                    let old = occ.insert(200);
                    let r = occ.into_mut();
                    *r += 1;
                    k_ok && g_ok && old == 20
                }
                Entry::Vacant(_) => false,
            };

            let occ_rem_ok = match d.entry(String::from("b")) {
                Entry::Occupied(occ) => occ.remove() == 20,
                Entry::Vacant(_) => false,
            };
            let occ_rem_entry_ok = match d.entry(String::from("def")) {
                Entry::Occupied(occ) => occ.remove_entry() == (String::from("def"), 0),
                Entry::Vacant(_) => false,
            };

            v1 == 10
                && v2 == 15
                && v3 == 20
                && v4 == 5
                && v5 == 0
                && vac_key_match
                && vac_into_ok
                && not_inserted
                && vac_ins_ok
                && occ_ops_ok
                && occ_rem_ok
                && occ_rem_entry_ok
                && d.get("vac_ins") == Some(&80)
                && d.get("a") == Some(&201)
                && !d.contains_key("b")
                && !d.contains_key("def")
        }
        1 => {
            // OccupiedEntry に対して and_modify のみ呼び出し末端メソッドを呼ばずドロップする境界挙動
            let mut d: Dictionary<String, i32> = Dictionary::new();
            d.insert(String::from("stg"), 10);
            d.insert(String::from("keep"), 1);

            let _ = d.entry(String::from("stg")).and_modify(|v| *v += 32);
            let get_ok = d.get("stg") == Some(&42);
            let cloned_ok = d.clone().get("stg") == Some(&42);
            let iter_sum: i32 = d.values().copied().sum();
            let keys_sum: usize = d.keys().map(|k| k.len()).sum();
            get_ok && cloned_ok && iter_sum == 43 && keys_sum == 7
        }
        2 => {
            let mut d: Dictionary<String, i32> = Dictionary::new();
            d.extend([(String::from("x"), 1), (String::from("y"), 2)]);

            let mut it = d.iter();
            let s0 = it.size_hint() == (2, Some(2)) && it.len() == 2;
            let n1 = it.next().is_some();
            let s1 = it.len() == 1;
            let n2 = it.next().is_some();
            let s2 = it.len() == 0 && it.next().is_none();

            let mut it_mut = d.iter_mut();
            let m0 = it_mut.len() == 2;
            while let Some((_, v)) = it_mut.next() {
                *v += 100;
            }

            let mut k_it = d.keys();
            let k_len = k_it.len() == 2 && k_it.next().is_some() && k_it.len() == 1;

            let mut v_it = d.values();
            let v_len = v_it.len() == 2 && v_it.next().is_some() && v_it.len() == 1;

            let mut into_it = d.into_iter();
            let i0 = into_it.len() == 2;
            let mut sum = 0;
            while let Some((_, v)) = into_it.next() {
                sum += v;
            }
            let i_end = into_it.len() == 0 && into_it.next().is_none();

            s0 && n1 && s1 && n2 && s2 && m0 && k_len && v_len && i0 && sum == 203 && i_end
        }
        _ => return RpcOutcome::fatal(&format!("不正な Entry/Iter シナリオです: {scenario}")),
    };

    RpcOutcome::ok_with(|w| w.write_bool(ok))
}

fn hash_ascii_ic(s: &str) -> u64 {
    let mut h = FnvHasher::new();
    AsciiIgnoreCase::new(s).hash(&mut h);
    h.finish()
}

fn ord_sign(ord: Ordering) -> i32 {
    match ord {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

fn handle_ascii_ignore_case_compare_hash(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let wa = AsciiIgnoreCase::new(a);
    let wb = AsciiIgnoreCase::new(b);
    let eq = wa == wb;
    let sign = ord_sign(wa.cmp(&wb));
    let hash_eq = if eq {
        hash_ascii_ic(a) == hash_ascii_ic(b)
    } else {
        true
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(eq);
        w.write_i32(sign);
        w.write_bool(hash_eq);
    })
}

fn handle_ascii_ignore_case_non_ascii_and_ord_diff(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let _ = kind;

    let wa = AsciiIgnoreCase::new(a);
    let wb = AsciiIgnoreCase::new(b);
    let eq = wa == wb;
    let sign = ord_sign(wa.cmp(&wb));

    RpcOutcome::ok_with(|w| {
        w.write_bool(eq);
        w.write_i32(sign);
    })
}

fn handle_ascii_ignore_case_dict_set_str_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let inserts = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let try_add_key = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let try_add_val = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mut_key = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let mut_delta = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let queries = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let remove_key = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut dict: Dictionary<AsciiIgnoreCase<String>, i32> = Dictionary::new();
    let mut set: HashSet<AsciiIgnoreCase<String>> = HashSet::new();

    let mut insert_prevs = Vec::with_capacity(inserts.len());
    let mut set_adds = Vec::with_capacity(inserts.len());
    for (k, v) in &inserts {
        insert_prevs.push(dict.insert_str(k.as_str(), *v));
        set_adds.push(set.insert_str(k.as_str()));
    }

    let try_add_ok = dict.try_add_str(try_add_key, try_add_val);
    let mut mut_found = false;
    if let Some(mv) = dict.get_mut_str(mut_key) {
        *mv = mv.saturating_add(mut_delta);
        mut_found = true;
    }

    let mut query_out = Vec::with_capacity(queries.len());
    for q in &queries {
        let dc = dict.contains_key_str(q.as_str());
        let dv = dict.get_str(q.as_str()).copied();
        let dor = *dict.get_or_str(q.as_str(), &-999);
        let sc = set.contains_str(q.as_str());
        query_out.push((dc, dv, dor, sc));
    }

    let removed_dict_val = dict.remove_str(remove_key);
    let removed_set_ok = set.remove_str(remove_key);

    // 全件列挙比較時のみ元の文字列表記の昇順でソートを許可
    let mut sorted_dict: Vec<(&str, i32)> = dict.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    sorted_dict.sort_by(|a, b| a.0.cmp(b.0));

    let mut sorted_set: Vec<&str> = set.iter().map(AsciiIgnoreCase::as_str).collect();
    sorted_set.sort();

    RpcOutcome::ok_with(|w| {
        w.write_array(&insert_prevs, |pw, opt| {
            pw.write_option(opt.as_ref(), |pw2, x| pw2.write_i32(*x));
        });
        w.write_array(&set_adds, |pw, b| pw.write_bool(*b));
        w.write_bool(try_add_ok);
        w.write_bool(mut_found);
        w.write_array(&query_out, |pw, (dc, dv, dor, sc)| {
            pw.write_bool(*dc);
            pw.write_option(dv.as_ref(), |pw2, x| pw2.write_i32(*x));
            pw.write_i32(*dor);
            pw.write_bool(*sc);
        });
        w.write_option(removed_dict_val.as_ref(), |pw, x| pw.write_i32(*x));
        w.write_bool(removed_set_ok);
        w.write_array(&sorted_dict, |pw, (k, v)| {
            pw.write_str(k);
            pw.write_i32(*v);
        });
        w.write_str_array(&sorted_set);
    })
}

fn handle_ascii_ignore_case_dotrs_api(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const HEADER: AsciiIgnoreCase<&'static str> = AsciiIgnoreCase::new("Content-Type");
    let owned = AsciiIgnoreCase::from(String::from("content-type"));
    let mixed_eq = HEADER == owned;
    let mixed_cmp = HEADER.cmp(&AsciiIgnoreCase::new("content-type")) == Ordering::Equal;
    let as_str_ok = HEADER.as_str() == "Content-Type";
    let display_ok = owned.to_string() == "content-type";
    let as_ref_ok: bool = owned.as_ref() == "content-type";
    let into_inner_ok = owned.into_inner() == "content-type";

    let mut dict: Dictionary<AsciiIgnoreCase<String>, i32> = Dictionary::new();
    dict.insert_str("X-Test", 42);
    let try_get_found = dict.try_get_str("x-test").ok().copied() == Some(42);
    let try_get_missing = match dict.try_get_str("missing") {
        Err(e) => e.kind() == IoErrorKind::NotFound,
        Ok(_) => false,
    };

    let all_ok = mixed_eq
        && mixed_cmp
        && as_str_ok
        && display_ok
        && as_ref_ok
        && into_inner_ok
        && try_get_found
        && try_get_missing;

    RpcOutcome::ok_with(|w| w.write_bool(all_ok))
}
