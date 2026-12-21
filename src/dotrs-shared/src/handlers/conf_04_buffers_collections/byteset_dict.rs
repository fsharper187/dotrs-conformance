use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::hash::{Hash, Hasher};
use dotrs::System::Buffers::ByteSet;
use dotrs::System::Collections::Dictionary;
use dotrs::System::IO::IoErrorKind;

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

/// `ByteSet`・`Dictionary` 前半関連ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    // System.Buffers: ByteSet
    reg.register(
        "System.Buffers.ByteSet.SearchContains",
        handle_byteset_search_contains,
    );
    reg.register(
        "System.Buffers.ByteSet.SearchIndices",
        handle_byteset_search_indices,
    );
    reg.register(
        "System.Buffers.ByteSet.SetAlgebra",
        handle_byteset_set_algebra,
    );
    reg.register(
        "System.Buffers.ByteSet.DotrsExtensions",
        handle_byteset_dotrs_extensions,
    );

    // System.Collections: Dictionary
    reg.register(
        "System.Collections.Dictionary.BasicOps",
        handle_dictionary_basic_ops,
    );
    reg.register(
        "System.Collections.Dictionary.TryGetFound",
        handle_dictionary_try_get_found,
    );
    reg.register(
        "System.Collections.Dictionary.TryGetMissing",
        handle_dictionary_try_get_missing,
    );
    reg.register(
        "System.Collections.Dictionary.MissingKeySemantics",
        handle_dictionary_missing_key_semantics,
    );
    reg.register(
        "System.Collections.Dictionary.CapacityAndEquality",
        handle_dictionary_capacity_and_equality,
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

    let idx_any = bs
        .index_of_any(haystack)
        .and_then(|i| u32::try_from(i).ok());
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

pub(super) struct FnvHasher(u64);

impl FnvHasher {
    pub(super) const fn new() -> Self {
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
