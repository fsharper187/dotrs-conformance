use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::hash::{Hash, Hasher};
use dotrs::System::Buffers::ByteSet;
use dotrs::System::Collections::{AsciiIgnoreCase, Dictionary, Entry, HashSet};
use dotrs::System::IO::IoErrorKind;

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

/// `ByteSet`・`Dictionary`・`Entry`・`AsciiIgnoreCase` 関連ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    // System.Buffers: ByteSet
    reg.register("System.Buffers.ByteSet.SearchContains", handle_byteset_search_contains);
    reg.register("System.Buffers.ByteSet.SearchIndices", handle_byteset_search_indices);
    reg.register("System.Buffers.ByteSet.SetAlgebra", handle_byteset_set_algebra);
    reg.register("System.Buffers.ByteSet.DotrsExtensions", handle_byteset_dotrs_extensions);

    // System.Collections: Dictionary & Entry
    reg.register("System.Collections.Dictionary.BasicOps", handle_dictionary_basic_ops);
    reg.register("System.Collections.Dictionary.TryGetFound", handle_dictionary_try_get_found);
    reg.register("System.Collections.Dictionary.TryGetMissing", handle_dictionary_try_get_missing);
    reg.register(
        "System.Collections.Dictionary.MissingKeySemantics",
        handle_dictionary_missing_key_semantics,
    );
    reg.register(
        "System.Collections.Dictionary.CapacityAndEquality",
        handle_dictionary_capacity_and_equality,
    );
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

fn build_byte_set(kind: u8, custom_bytes: &[u8]) -> Result<ByteSet, String> {
    match kind {
        0 => Ok(ByteSet::from_bytes(custom_bytes)),
        1 => Ok(ByteSet::ASCII_WHITESPACE),
        2 => Ok(ByteSet::ASCII_DIGITS),
        3 => Ok(ByteSet::ASCII_HEX_DIGITS),
        4 => Ok(ByteSet::ASCII_ALPHANUMERIC),
        _ => Err(format!("不正な ByteSet 種別です: {kind}")),
    }
}

fn handle_byteset_search_contains(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let needle = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let haystack = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let probes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let bs = match build_byte_set(kind, needle) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let contains_any = bs.contains_any(haystack);
    let mut probe_flags = Vec::with_capacity(probes.len());
    for &b in probes {
        probe_flags.push(if bs.contains(b) { 1 } else { 0 });
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(contains_any);
        w.write_bytes(&probe_flags);
    })
}

fn handle_byteset_search_indices(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let needle = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let haystack = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let bs = match build_byte_set(kind, needle) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let idx_any = bs.index_of_any(haystack).and_then(|i| u32::try_from(i).ok());
    let idx_except = bs
        .index_of_any_except(haystack)
        .and_then(|i| u32::try_from(i).ok());
    let last_any = bs
        .last_index_of_any(haystack)
        .and_then(|i| u32::try_from(i).ok());

    RpcOutcome::ok_with(|w| {
        w.write_option(idx_any.as_ref(), |pw, x| pw.write_u32(*x));
        w.write_option(idx_except.as_ref(), |pw, x| pw.write_u32(*x));
        w.write_option(last_any.as_ref(), |pw, x| pw.write_u32(*x));
    })
}

fn handle_byteset_set_algebra(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let r_start = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let r_end = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b1 = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b2 = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let set = match op {
        0 => ByteSet::from_range(r_start, r_end),
        1 => ByteSet::from_bytes(a).union(ByteSet::from_bytes(b)),
        2 => ByteSet::from_bytes(a).intersection(ByteSet::from_bytes(b)),
        3 => ByteSet::from_bytes(a).complement(),
        4 => ByteSet::from_bytes(a).intersection(ByteSet::from_bytes(b).complement()),
        5 => ByteSet::from_range(r_start, r_end).insert(b1).remove(b2),
        _ => return RpcOutcome::fatal(&format!("不正な SetAlgebra op です: {op}")),
    };

    let mut bitmap = [0u8; 32];
    for x in 0u16..=255u16 {
        let byte = x as u8;
        if set.contains(byte) {
            let byte_idx = (x >> 3) as usize;
            let bit_mask = 1u8 << (x & 7);
            if let Some(slot) = bitmap.get_mut(byte_idx) {
                *slot |= bit_mask;
            }
        }
    }

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&bitmap);
        w.write_bool(set.is_empty());
    })
}

fn hash_byteset(bs: ByteSet) -> u64 {
    let mut h = FnvHasher::new();
    bs.hash(&mut h);
    h.finish()
}

fn handle_byteset_dotrs_extensions(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let str_haystack = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let needle_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let inv_start = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let inv_end = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const C_EMPTY: ByteSet = ByteSet::empty();
    const C_PUNCT: ByteSet = ByteSet::from_ascii_str(".,:;!?");
    const C_COMP: ByteSet = ByteSet::from_range(b'0', b'9')
        .insert(b'_')
        .remove(b'0')
        .union(ByteSet::from_bytes(b"ab"))
        .intersection(ByteSet::from_range(b'0', b'z'))
        .complement();

    let const_ok = C_EMPTY == ByteSet::EMPTY
        && C_EMPTY.is_empty()
        && C_PUNCT.contains(b',')
        && !C_COMP.contains(b'9')
        && !C_COMP.contains(b'_')
        && C_COMP.contains(b'0');

    let inv_empty = ByteSet::from_range(inv_start, inv_end).is_empty();
    let needle_set = ByteSet::from_ascii_str(needle_str);
    let needle_non_empty = !needle_set.is_empty();

    let idx_str = needle_set
        .index_of_any_str(str_haystack)
        .and_then(|i| u32::try_from(i).ok());
    let contains_str = needle_set.contains_any_str(str_haystack);

    let copy_a = C_PUNCT;
    let copy_b = copy_a;
    let def_set = ByteSet::default();
    let trait_ok = copy_a == copy_b
        && hash_byteset(copy_a) == hash_byteset(copy_b)
        && def_set == ByteSet::EMPTY;

    RpcOutcome::ok_with(|w| {
        w.write_bool(const_ok);
        w.write_bool(inv_empty);
        w.write_bool(needle_non_empty);
        w.write_option(idx_str.as_ref(), |pw, x| pw.write_u32(*x));
        w.write_bool(contains_str);
        w.write_bool(trait_ok);
    })
}

fn handle_dictionary_basic_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let ops = match reader.read_array(|r| {
        let op = r.read_u8()?;
        let key = r.read_string()?;
        let val = r.read_i32()?;
        Ok((op, key, val))
    }) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut dict: Dictionary<String, i32> = Dictionary::new();
    let mut out_w = PayloadWriter::new();

    for (op, key, val) in ops {
        match op {
            0 => {
                let prev = dict.insert(key, val);
                out_w.write_u8(0);
                out_w.write_option(prev.as_ref(), |pw, x| pw.write_i32(*x));
            }
            1 => {
                let added = dict.try_add(key, val);
                out_w.write_u8(1);
                out_w.write_bool(added);
            }
            2 => {
                let prev = dict.remove(key.as_str());
                out_w.write_u8(2);
                out_w.write_option(prev.as_ref(), |pw, x| pw.write_i32(*x));
            }
            3 => {
                let found = dict.get(key.as_str()).copied();
                out_w.write_u8(3);
                out_w.write_option(found.as_ref(), |pw, x| pw.write_i32(*x));
            }
            4 => {
                let got = *dict.get_or(key.as_str(), &val);
                out_w.write_u8(4);
                out_w.write_i32(got);
            }
            5 => {
                let has = dict.contains_key(key.as_str());
                out_w.write_u8(5);
                out_w.write_bool(has);
            }
            6 => {
                dict.clear();
            }
            7 => {
                dict.retain(|_k, v| *v >= val);
            }
            8 => {
                let cur = *dict.get_or_add(key, || val);
                out_w.write_u8(8);
                out_w.write_i32(cur);
            }
            9 => {
                let updated = if let Some(cur) = dict.get_mut(key.as_str()) {
                    *cur = cur.saturating_add(val);
                    Some(*cur)
                } else {
                    None
                };
                out_w.write_u8(9);
                out_w.write_option(updated.as_ref(), |pw, x| pw.write_i32(*x));
            }
            _ => return RpcOutcome::fatal(&format!("不正な Dictionary op です: {op}")),
        }
    }

    // 全件列挙比較時のみキー・値昇順ソートを許可
    let mut sorted_pairs: Vec<(&str, i32)> = dict.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    sorted_pairs.sort_by(|a, b| a.0.cmp(b.0));

    let mut sorted_keys: Vec<&str> = dict.keys().map(String::as_str).collect();
    sorted_keys.sort();

    let mut sorted_values: Vec<i32> = dict.values().copied().collect();
    sorted_values.sort();

    let ops_bytes = out_w.into_vec();
    let count = u32::try_from(dict.len()).unwrap_or(u32::MAX);
    let is_empty = dict.is_empty();

    RpcOutcome::ok_with(|w| {
        w.write_bytes(&ops_bytes);
        w.write_u32(count);
        w.write_bool(is_empty);
        w.write_array(&sorted_pairs, |pw, (k, v)| {
            pw.write_str(k);
            pw.write_i32(*v);
        });
        w.write_str_array(&sorted_keys);
        w.write_i32_array(&sorted_values);
    })
}

fn handle_dictionary_try_get_found(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pairs = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let query = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut dict: Dictionary<String, i32> = Dictionary::new();
    for (k, v) in pairs {
        dict.insert(k, v);
    }
    match dict.try_get(query) {
        Ok(&val) => RpcOutcome::ok_with(|w| w.write_i32(val)),
        Err(err) => RpcOutcome::expected_error(&format!("{:?}", err.kind())),
    }
}

fn handle_dictionary_try_get_missing(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pairs = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let query = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut dict: Dictionary<String, i32> = Dictionary::new();
    for (k, v) in pairs {
        dict.insert(k, v);
    }
    match dict.try_get(query) {
        Ok(&val) => RpcOutcome::ok_with(|w| w.write_i32(val)),
        Err(err) => RpcOutcome::expected_error(&format!("{:?}", err.kind())),
    }
}

fn handle_dictionary_missing_key_semantics(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pairs = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let query = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut dict: Dictionary<String, i32> = Dictionary::new();
    for (k, v) in pairs {
        dict.insert(k, v);
    }
    let get_is_none = dict.get(query).is_none();
    let try_get_is_not_found = match dict.try_get(query) {
        Err(e) => e.kind() == IoErrorKind::NotFound,
        Ok(_) => false,
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(get_is_none);
        w.write_bool(try_get_is_not_found);
    })
}

fn handle_dictionary_capacity_and_equality(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let cap = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pairs_a = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pairs_b = match reader.read_array(|r| Ok((r.read_string()?, r.read_i32()?))) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut dict_a: Dictionary<String, i32> = Dictionary::with_capacity(cap);
    dict_a.reserve(cap.saturating_add(8));
    for (k, v) in pairs_a {
        dict_a.insert(k, v);
    }

    let dict_b: Dictionary<String, i32> = pairs_b.into_iter().collect();
    let equal = dict_a == dict_b;

    dict_a.shrink_to_fit();
    let count_after_trim = u32::try_from(dict_a.count()).unwrap_or(u32::MAX);
    dict_a.clear();
    dict_a.shrink_to_fit();

    RpcOutcome::ok_with(|w| {
        w.write_bool(equal);
        w.write_u32(count_after_trim);
        w.write_bool(dict_a.is_empty());
    })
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

struct FnvHasher(u64);

impl FnvHasher {
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Hasher for FnvHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= b as u64;
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }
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
