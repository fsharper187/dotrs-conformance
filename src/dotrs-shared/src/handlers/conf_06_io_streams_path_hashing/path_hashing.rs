use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::Hashing::{Crc32, XxHash64};
use dotrs::System::IO::{
    AsPath, File, IoResult, MAIN_SEPARATOR, Path, PathBuf, PathComponent, TempDirectory,
};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `System.IO`（`Path` / `PathBuf` / `PathComponent` / `AsPath` / `MAIN_SEPARATOR`）および
/// `System.IO.Hashing`（`Crc32` / `XxHash64`）ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    // Path / MAIN_SEPARATOR
    reg.register("System.IO.Path.MainSeparator", handle_path_main_separator);
    reg.register("System.IO.Path.FileNameExact", handle_path_file_name);
    reg.register("System.IO.Path.FileNameTrailingSep", handle_path_file_name);
    reg.register(
        "System.IO.Path.StemAndExtension",
        handle_path_stem_and_extension,
    );
    reg.register("System.IO.Path.IsAbsolute", handle_path_is_absolute);
    reg.register(
        "System.IO.Path.StartsWithEndsWith",
        handle_path_starts_with_ends_with,
    );
    reg.register("System.IO.Path.Join", handle_path_join);
    reg.register("System.IO.Path.WithExtension", handle_path_with_extension);
    reg.register("System.IO.Path.RelativeTo", handle_path_relative_to);
    reg.register("System.IO.Path.Normalize", handle_path_normalize);
    reg.register(
        "System.IO.Path.DotrsComponents",
        handle_path_dotrs_components,
    );
    reg.register(
        "System.IO.Path.DotrsPathBufAndAsPath",
        handle_path_dotrs_path_buf_and_as_path,
    );
    reg.register(
        "System.IO.Path.DotrsFsQueries",
        handle_path_dotrs_fs_queries,
    );

    // System.IO.Hashing
    reg.register("System.IO.Hashing.Crc32.Compute", handle_crc32_compute);
    reg.register(
        "System.IO.Hashing.XxHash64.Compute",
        handle_xxhash64_compute,
    );
}

fn handle_path_main_separator(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    RpcOutcome::ok_with(|w| w.write_str(&MAIN_SEPARATOR.to_string()))
}

fn handle_path_file_name(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let name = Path::new(raw).file_name();
    RpcOutcome::ok_with(|w| w.write_option(name.as_ref(), |pw, s| pw.write_str(s)))
}

fn handle_path_stem_and_extension(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let p = Path::new(raw);
    let stem = p.file_stem();
    let ext = p.extension();
    RpcOutcome::ok_with(|w| {
        w.write_option(stem.as_ref(), |pw, s| pw.write_str(s));
        w.write_option(ext.as_ref(), |pw, s| pw.write_str(s));
    })
}

fn handle_path_is_absolute(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let p = Path::new(raw);
    let is_abs = p.is_absolute();
    let is_rel = p.is_relative();
    RpcOutcome::ok_with(|w| {
        w.write_bool(is_abs);
        w.write_bool(!is_rel);
    })
}

fn handle_path_starts_with_ends_with(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let base = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let child = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let p = Path::new(raw);
    RpcOutcome::ok_with(|w| {
        w.write_bool(p.starts_with(base));
        w.write_bool(p.ends_with(child));
    })
}

fn handle_path_join(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let base = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let child = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let joined = Path::combine(base, child);
    RpcOutcome::ok_with(|w| w.write_str(joined.as_str()))
}

fn handle_path_with_extension(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ext = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let updated = Path::new(raw).with_extension(ext);
    RpcOutcome::ok_with(|w| w.write_str(updated.as_str()))
}

fn handle_path_relative_to(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let target = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let base = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let rel = Path::new(target).relative_to(base);
    RpcOutcome::ok_with(|w| w.write_option(rel.as_ref(), |pw, pb| pw.write_str(pb.as_str())))
}

fn handle_path_normalize(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let norm = Path::new(raw).normalize();
    RpcOutcome::ok_with(|w| w.write_str(norm.as_str()))
}

fn handle_path_dotrs_components(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let strip_base = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let p = Path::new(raw);
    let mut comps = p.components();
    let mut labels = Vec::new();
    let mut after_first_str = String::new();
    let mut after_first_path_str = String::new();
    let mut idx = 0usize;

    while let Some(comp) = comps.next() {
        let label = match comp {
            PathComponent::Prefix(pre) => format!("Prefix:{pre}"),
            PathComponent::RootDir => String::from("RootDir"),
            PathComponent::CurDir => String::from("CurDir"),
            PathComponent::ParentDir => String::from("ParentDir"),
            PathComponent::Normal(seg) => format!("Normal:{seg}"),
        };
        labels.push(label);
        if idx == 0 {
            after_first_str = String::from(comps.as_str());
            after_first_path_str = String::from(comps.as_path().as_str());
        }
        idx = idx.saturating_add(1);
    }
    let fused_none = comps.next().is_none() && comps.as_str().is_empty();
    let parent_opt = p.parent().map(|pp| String::from(pp.as_str()));
    let stripped_opt = p
        .strip_prefix(strip_base)
        .map(|sp| String::from(sp.as_str()));
    let normalized = p.normalize();

    RpcOutcome::ok_with(|w| {
        w.write_string_array(&labels);
        w.write_str(&after_first_str);
        w.write_str(&after_first_path_str);
        w.write_bool(fused_none);
        w.write_option(parent_opt.as_ref(), |pw, s| pw.write_str(s));
        w.write_option(stripped_opt.as_ref(), |pw, s| pw.write_str(s));
        w.write_str(normalized.as_str());
    })
}

fn accept_as_path(p: &impl AsPath) -> String {
    String::from(p.as_path().as_str())
}

fn handle_path_dotrs_path_buf_and_as_path(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let empty = PathBuf::new();
    let empty_is_empty = empty.as_str().is_empty();

    let mut pb = PathBuf::from("alpha");
    pb.push("");
    let after_empty_push = String::from(pb.as_str());
    pb.push("beta");
    pb.push("gamma.tar.gz");
    let after_push = String::from(pb.as_str());
    let ext_changed_1 = pb.set_extension("xz");
    let after_set_ext = String::from(pb.as_str());
    let popped_1 = pb.pop();
    let after_pop_1 = String::from(pb.as_str());

    let mut abs_override = pb.clone();
    abs_override.push("/override/root.txt");
    let after_abs_override = abs_override.clone().into_string();

    let mut root_only = PathBuf::from("/");
    let root_pop = root_only.pop();
    let root_set_ext = root_only.set_extension("txt");

    let joined_from_buf = pb.join("sub");
    let with_ext_from_buf = joined_from_buf.with_extension(".md");

    // AsPath 多態受け渡し確認
    let s_ref = "dir/file.txt";
    let owned_s = String::from("dir/owned.txt");
    let p_slice = Path::new("dir/slice.txt");
    let p_buf = PathBuf::from("dir/buf.txt");
    let as_path_results = [
        accept_as_path(&s_ref),
        accept_as_path(&owned_s),
        accept_as_path(&p_slice),
        accept_as_path(&p_buf),
    ];

    RpcOutcome::ok_with(|w| {
        w.write_bool(empty_is_empty);
        w.write_str(&after_empty_push);
        w.write_str(&after_push);
        w.write_bool(ext_changed_1);
        w.write_str(&after_set_ext);
        w.write_bool(popped_1);
        w.write_str(&after_pop_1);
        w.write_str(&after_abs_override);
        w.write_bool(root_pop);
        w.write_bool(root_set_ext);
        w.write_str(joined_from_buf.as_str());
        w.write_str(with_ext_from_buf.as_str());
        w.write_string_array(&as_path_results);
    })
}

fn handle_path_dotrs_fs_queries(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res: IoResult<(bool, bool, bool, bool, bool, bool, bool, bool, bool, bool)> = (|| {
        let sys_tmp = Path::temp_dir()?;
        let sys_tmp_is_dir = sys_tmp.is_dir() && sys_tmp.as_path().exists();

        let tmp = TempDirectory::create()?;
        let dir_path = tmp.path().to_path_buf();
        let file_pb = dir_path.join("sample.txt");
        File::write_all_bytes(&file_pb, b"conf06_fs")?;

        let dir_exists = dir_path.exists();
        let dir_is_dir = dir_path.is_dir();
        let dir_is_file = dir_path.is_file();

        let file_p = file_pb.as_path();
        let file_exists = file_p.exists();
        let file_is_file = file_p.is_file();
        let file_is_dir = file_p.is_dir();

        let sub_tmp = TempDirectory::create_in(&dir_path)?;
        let canon_dir = dir_path.canonicalize()?;
        let canon_file = sub_tmp
            .path()
            .join("..")
            .as_path()
            .join("sample.txt")
            .canonicalize()?;
        let canon_ok = canon_dir.is_dir() && canon_file.is_file();

        let missing_err = dir_path.join("no_such_entry_12345").canonicalize().is_err();

        Ok((
            sys_tmp_is_dir,
            dir_exists,
            dir_is_dir,
            !dir_is_file,
            file_exists,
            file_is_file,
            !file_is_dir,
            canon_ok,
            missing_err,
            file_pb.exists(),
        ))
    })();

    match res {
        Ok((a, b, c, d, e, f, g, h, i, j)) => RpcOutcome::ok_with(|w| {
            w.write_bool(a);
            w.write_bool(b);
            w.write_bool(c);
            w.write_bool(d);
            w.write_bool(e);
            w.write_bool(f);
            w.write_bool(g);
            w.write_bool(h);
            w.write_bool(i);
            w.write_bool(j);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("{e}")),
    }
}

fn handle_crc32_compute(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunk_size = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let split_at = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let noise = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let oneshot_u32 = Crc32::hash_to_u32(data);
    let oneshot_le = Crc32::hash_le_bytes(data);
    let oneshot_be = Crc32::hash_be_bytes(data);

    let step = (chunk_size as usize).max(1);
    let mut stream_hasher = Crc32::new();
    for chunk in data.chunks(step) {
        stream_hasher.update(chunk);
    }
    let stream_u32 = stream_hasher.finalize();
    let stream_le = stream_hasher.finalize_le_bytes();
    let stream_be = stream_hasher.finalize_be_bytes();

    let split_idx = (split_at as usize).min(data.len());
    let head = data.get(..split_idx).unwrap_or(&[]);
    let tail = data.get(split_idx..).unwrap_or(&[]);
    let mut first = Crc32::new();
    first.update(head);
    let mid = first.current_hash_u32();
    let mut second = Crc32::with_initial(mid);
    second.update(tail);
    let chained_u32 = second.finalize();

    let mut reused = Crc32::default();
    reused.update(noise);
    reused.reset();
    reused.update(data);
    let after_reset_u32 = reused.finalize();

    let default_empty_u32 = Crc32::default().finalize();

    RpcOutcome::ok_with(|w| {
        w.write_u32(oneshot_u32);
        w.write_bytes(&oneshot_le);
        w.write_bytes(&oneshot_be);
        w.write_u32(stream_u32);
        w.write_bytes(&stream_le);
        w.write_bytes(&stream_be);
        w.write_u32(chained_u32);
        w.write_u32(after_reset_u32);
        w.write_u32(default_empty_u32);
    })
}

fn handle_xxhash64_compute(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunk_size = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let alt_seed = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let oneshot_zero = XxHash64::hash_to_u64(data);
    let oneshot_seeded = XxHash64::hash_with_seed_to_u64(data, seed);

    let step = (chunk_size as usize).max(1);
    let mut hasher = XxHash64::with_seed(seed);
    let mut mid_checked = false;
    let mut mid_u64 = 0u64;
    for chunk in data.chunks(step) {
        hasher.update(chunk);
        if !mid_checked {
            mid_u64 = hasher.current_hash_u64();
            mid_checked = true;
        }
    }
    if !mid_checked {
        mid_u64 = hasher.current_hash_u64();
    }
    let current_before_fin = hasher.current_hash_u64();
    let cloned_le = hasher.clone().finalize_le_bytes();
    let cloned_be = hasher.clone().finalize_be_bytes();
    let stream_seeded = hasher.finalize();

    let mut reused = XxHash64::with_seed(seed);
    reused.update(b"noise_before_reset");
    reused.reset();
    reused.update(data);
    let after_reset_same_seed = reused.finalize();

    let mut switched = XxHash64::with_seed(seed);
    switched.update(data);
    switched.reset_with_seed(alt_seed);
    switched.update(data);
    let after_reset_alt_seed = switched.finalize();

    let mut def_hasher = XxHash64::default();
    def_hasher.update(data);
    let default_zero = def_hasher.finalize();

    let expected_alt = XxHash64::hash_with_seed_to_u64(data, alt_seed);
    let _ = mid_u64;

    RpcOutcome::ok_with(|w| {
        w.write_u64(oneshot_zero);
        w.write_u64(oneshot_seeded);
        w.write_u64(current_before_fin);
        w.write_bytes(&cloned_le);
        w.write_bytes(&cloned_be);
        w.write_u64(stream_seeded);
        w.write_u64(after_reset_same_seed);
        w.write_u64(after_reset_alt_seed);
        w.write_u64(expected_alt);
        w.write_u64(default_zero);
    })
}
