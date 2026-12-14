use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use dotrs::System::Diagnostics::{ProcessStartInfo, Stdio, Stopwatch};
use dotrs::System::IO::PathBuf;
use dotrs::System::Threading::{Mutex, ThreadHandle, spawn_thread};

/// 各サーバーのビルド所要時間記録です。
#[derive(Clone, Debug)]
pub struct BuildRecord {
    pub target_name: &'static str,
    pub elapsed_ms: i64,
    pub success: bool,
    pub detail: String,
}

/// 4 環境サーバーのビルド結果まとめです。
#[derive(Clone, Debug)]
pub struct BuildSummary {
    pub total_elapsed_ms: i64,
    pub skipped: bool,
    pub records: Vec<BuildRecord>,
}

/// 4 環境サーバー（csharp / dotrs-win / dotrs-glibc / dotrs-musl）を並列ビルドします。
pub fn build_all_servers(repo_root: &PathBuf) -> Result<BuildSummary, String> {
    let total_sw = Stopwatch::start_new();
    let results: Arc<Mutex<Vec<Option<BuildRecord>>>> = Arc::new(Mutex::new(alloc::vec![
        None, None, None, None
    ]));

    let specs: [(&'static str, usize); 4] = [
        ("csharp (.NET 11)", 0),
        ("dotrs-win (MSVC)", 1),
        ("dotrs-glibc (Debian)", 2),
        ("dotrs-musl (Alpine)", 3),
    ];

    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(4);
    for (label, slot_idx) in specs {
        let root_clone = repo_root.clone();
        let results_clone = Arc::clone(&results);
        let Some(handle) = spawn_thread(move || {
            let record = run_single_build(label, slot_idx, &root_clone);
            let mut guard = results_clone.lock();
            if let Some(cell) = guard.get_mut(slot_idx) {
                *cell = Some(record);
            }
        }) else {
            return Err(format!("ビルドスレッドの起動に失敗しました: {label}"));
        };
        handles.push(handle);
    }

    for handle in handles {
        let _ = handle.join();
    }

    let total_elapsed_ms = total_sw.elapsed_millis();
    let guard = results.lock();
    let mut records = Vec::with_capacity(4);
    let mut failed_msgs: Vec<String> = Vec::new();

    for opt in guard.iter() {
        if let Some(rec) = opt {
            if !rec.success {
                failed_msgs.push(format!("[{}] {}", rec.target_name, rec.detail));
            }
            records.push(rec.clone());
        }
    }

    if !failed_msgs.is_empty() {
        return Err(format!(
            "サーバー事前ビルドに失敗しました:\n{}",
            failed_msgs.join("\n")
        ));
    }

    Ok(BuildSummary {
        total_elapsed_ms,
        skipped: false,
        records,
    })
}

fn run_single_build(label: &'static str, kind: usize, repo_root: &PathBuf) -> BuildRecord {
    let sw = Stopwatch::start_new();
    let info = match kind {
        0 => ProcessStartInfo::new("dotnet")
            .arg("build")
            .arg("src/csharp/DotrsConformanceOriginal.csproj")
            .arg("-c")
            .arg("Release")
            .arg("--nologo")
            .arg("-v")
            .arg("quiet")
            .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
            .env("DOTNET_NOLOGO", "1")
            .working_dir(repo_root)
            .stdin(Stdio::Null)
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped)
            .create_no_window(true),
        1 => ProcessStartInfo::new("cargo")
            .arg("build")
            .arg("--release")
            .arg("--manifest-path")
            .arg("src/dotrs-win/Cargo.toml")
            .working_dir(repo_root)
            .stdin(Stdio::Null)
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped)
            .create_no_window(true),
        2 => ProcessStartInfo::new("wsl.exe")
            .arg("-d")
            .arg("dotrs-debian")
            .arg("--")
            .arg("sh")
            .arg("-c")
            .arg(
                "export PATH=\"$HOME/.cargo/bin:/home/dotrs/.cargo/bin:/root/.cargo/bin:$PATH\"; \
                 export CARGO_TARGET_DIR=/tmp/dotrs-conformance-target-glibc; \
                 cargo build --release --manifest-path src/dotrs-glibc/Cargo.toml",
            )
            .working_dir(repo_root)
            .stdin(Stdio::Null)
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped)
            .create_no_window(true),
        _ => ProcessStartInfo::new("wsl.exe")
            .arg("-d")
            .arg("dotrs-alpine")
            .arg("--")
            .arg("sh")
            .arg("-c")
            .arg(
                "export PATH=\"$HOME/.cargo/bin:/home/dotrs/.cargo/bin:/root/.cargo/bin:$PATH\"; \
                 export CARGO_TARGET_DIR=/tmp/dotrs-conformance-target-musl; \
                 cargo build --release --manifest-path src/dotrs-musl/Cargo.toml",
            )
            .working_dir(repo_root)
            .stdin(Stdio::Null)
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped)
            .create_no_window(true),
    };

    match info.output() {
        Ok(out) => {
            let elapsed_ms = sw.elapsed_millis();
            if out.success() {
                BuildRecord {
                    target_name: label,
                    elapsed_ms,
                    success: true,
                    detail: String::new(),
                }
            } else {
                let stdout_text = String::from_utf8_lossy(&out.stdout);
                let stderr_text = String::from_utf8_lossy(&out.stderr);
                let combined = format!(
                    "exit={} stdout={} stderr={}",
                    out.exit_code(),
                    stdout_text.trim(),
                    stderr_text.trim()
                );
                BuildRecord {
                    target_name: label,
                    elapsed_ms,
                    success: false,
                    detail: combined,
                }
            }
        }
        Err(err) => BuildRecord {
            target_name: label,
            elapsed_ms: sw.elapsed_millis(),
            success: false,
            detail: format!("プロセス起動失敗: {err}"),
        },
    }
}
