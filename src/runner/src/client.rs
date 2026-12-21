use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use dotrs::System::Collections::Dictionary;
use dotrs::System::Diagnostics::{ChildStdin, Process, ProcessStartInfo, Stdio};
use dotrs::System::IO::{File, PathBuf, Read};
use dotrs::System::Threading::{Condvar, Mutex, ThreadHandle, spawn_thread};
use dotrs::System::TimeSpan;
use dotrs_conformance_shared::{
    RpcOutcome, build_request_frame, parse_response_body, read_frame_body, write_frame_all,
};

/// 4 つの検証環境識別子です。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerKind {
    Original,
    Win,
    Glibc,
    Musl,
}

impl ServerKind {
    /// 表示名を返します。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Original => "csharp (.NET 11)",
            Self::Win => "dotrs-win",
            Self::Glibc => "dotrs-glibc",
            Self::Musl => "dotrs-musl",
        }
    }
}

struct PendingState {
    result: Option<Result<RpcOutcome, String>>,
}

struct PendingSlot {
    state: Mutex<PendingState>,
    condvar: Condvar,
}

impl PendingSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(PendingState { result: None }),
            condvar: Condvar::new(),
        }
    }

    fn complete(&self, res: Result<RpcOutcome, String>) {
        let mut guard = self.state.lock();
        if guard.result.is_none() {
            guard.result = Some(res);
        }
        drop(guard);
        self.condvar.notify_all();
    }

    fn wait_timeout(&self, max_wait_ms: u32) -> Result<RpcOutcome, String> {
        let mut waited_ms = 0u32;
        let step = Duration::from_millis(200);
        let mut guard = self.state.lock();
        loop {
            if let Some(res) = guard.result.take() {
                return res;
            }
            if waited_ms >= max_wait_ms {
                return Err(format!(
                    "RPC 応答待機がタイムアウトしました ({max_wait_ms}ms)"
                ));
            }
            let (next_guard, wait_res) = self.condvar.wait_timeout(guard, step);
            guard = next_guard;
            if wait_res.timed_out() {
                waited_ms = waited_ms.saturating_add(200);
            }
        }
    }
}

struct SharedClientState {
    kind: ServerKind,
    pending: Mutex<Dictionary<u32, Arc<PendingSlot>>>,
    stderr_diag: Mutex<String>,
}

/// 単一常駐サーバープロセスとの多重化 RPC クライアントです。
pub struct RpcClient {
    kind: ServerKind,
    next_req_id: AtomicU32,
    stdin: Mutex<Option<ChildStdin>>,
    shared: Arc<SharedClientState>,
    process: Mutex<Option<Process>>,
    reader_thread: Mutex<Option<ThreadHandle>>,
    stderr_thread: Mutex<Option<ThreadHandle>>,
}

/// 送信済みの非同期呼び出しハンドルです。
pub struct PendingCall<'a> {
    client: &'a RpcClient,
    req_id: u32,
    slot: Arc<PendingSlot>,
}

impl<'a> PendingCall<'a> {
    /// 応答フレームが到着するまで待機して結果を返します。
    pub fn wait(self) -> Result<RpcOutcome, String> {
        let res = self.slot.wait_timeout(60_000);
        if res.is_err() {
            let mut map = self.client.shared.pending.lock();
            let _ = map.remove(&self.req_id);
        }
        res
    }
}

impl RpcClient {
    /// 指定された環境サーバーを起動し、受信スレッドを常駐させます。
    pub fn spawn(kind: ServerKind, repo_root: &PathBuf) -> Result<Self, String> {
        let info = build_launch_info(kind, repo_root)?;
        let mut child = info
            .start()
            .map_err(|e| format!("[{}] サーバー起動失敗: {e}", kind.label()))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| format!("[{}] stdin パイプの取得に失敗しました", kind.label()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("[{}] stdout パイプの取得に失敗しました", kind.label()))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| format!("[{}] stderr パイプの取得に失敗しました", kind.label()))?;

        let shared = Arc::new(SharedClientState {
            kind,
            pending: Mutex::new(Dictionary::new()),
            stderr_diag: Mutex::new(String::new()),
        });

        let reader_shared = Arc::clone(&shared);
        let reader_thread = spawn_thread(move || {
            let end_reason: String;
            loop {
                match read_frame_body(&mut stdout) {
                    Ok(Some(body)) => match parse_response_body(&body) {
                        Ok((req_id, outcome)) => {
                            let slot = {
                                let mut map = reader_shared.pending.lock();
                                map.remove(&req_id)
                            };
                            if let Some(s) = slot {
                                s.complete(Ok(outcome));
                            }
                        }
                        Err(e) => {
                            end_reason = format!(
                                "[{}] レスポンスフレーム解析失敗: {e}",
                                reader_shared.kind.label()
                            );
                            break;
                        }
                    },
                    Ok(None) => {
                        end_reason = format!(
                            "[{}] サーバーが標準出力を閉じました (EOF)",
                            reader_shared.kind.label()
                        );
                        break;
                    }
                    Err(e) => {
                        end_reason = format!(
                            "[{}] 標準出力読み取りエラー: {e}",
                            reader_shared.kind.label()
                        );
                        break;
                    }
                }
            }

            let diag = {
                let g = reader_shared.stderr_diag.lock();
                g.clone()
            };
            let full_err = if diag.is_empty() {
                end_reason
            } else {
                format!("{end_reason} (stderr: {})", diag.trim())
            };
            let slots: Vec<Arc<PendingSlot>> = {
                let mut map = reader_shared.pending.lock();
                let keys: Vec<u32> = map.keys().copied().collect();
                let mut out = Vec::with_capacity(keys.len());
                for k in keys {
                    if let Some(s) = map.remove(&k) {
                        out.push(s);
                    }
                }
                out
            };
            for s in slots {
                s.complete(Err(full_err.clone()));
            }
        })
        .ok_or_else(|| format!("[{}] 受信スレッド起動失敗", kind.label()))?;

        let stderr_shared = Arc::clone(&shared);
        let stderr_thread = spawn_thread(move || {
            let mut buf = [0u8; 1024];
            loop {
                match stderr.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(slice) = buf.get(..n) {
                            let mut diag = stderr_shared.stderr_diag.lock();
                            if diag.len() < 8192 {
                                let text = String::from_utf8_lossy(slice);
                                diag.push_str(&text);
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .ok_or_else(|| format!("[{}] stderr ドレインスレッド起動失敗", kind.label()))?;

        Ok(Self {
            kind,
            next_req_id: AtomicU32::new(1),
            stdin: Mutex::new(Some(stdin)),
            shared,
            process: Mutex::new(Some(child)),
            reader_thread: Mutex::new(Some(reader_thread)),
            stderr_thread: Mutex::new(Some(stderr_thread)),
        })
    }

    /// リクエストフレームを非同期送信し、応答待機ハンドルを返します。
    pub fn begin_call(&self, api_id: &str, args: &[u8]) -> Result<PendingCall<'_>, String> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = build_request_frame(req_id, api_id, args)?;
        let slot = Arc::new(PendingSlot::new());

        {
            let mut map = self.shared.pending.lock();
            let _ = map.insert(req_id, Arc::clone(&slot));
        }

        let send_res = {
            let mut stdin_guard = self.stdin.lock();
            match stdin_guard.as_mut() {
                Some(writer) => write_frame_all(writer, &frame)
                    .map_err(|e| format!("[{}] リクエスト送信失敗: {e}", self.kind.label())),
                None => Err(format!(
                    "[{}] クライアントは既にシャットダウンされています",
                    self.kind.label()
                )),
            }
        };

        if let Err(err) = send_res {
            let mut map = self.shared.pending.lock();
            let _ = map.remove(&req_id);
            return Err(err);
        }

        Ok(PendingCall {
            client: self,
            req_id,
            slot,
        })
    }

    /// リクエストフレームを同期送信し、応答が到着するまで待機します。
    pub fn call(&self, api_id: &str, args: &[u8]) -> Result<RpcOutcome, String> {
        self.begin_call(api_id, args)?.wait()
    }

    /// `stdin` を閉じて子プロセスとスレッド群を安全に終了・回収します。
    pub fn shutdown(&self) {
        {
            let mut stdin_guard = self.stdin.lock();
            let _ = stdin_guard.take();
        }
        if let Some(handle) = self.reader_thread.lock().take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.lock().take() {
            let _ = handle.join();
        }
        if let Some(mut proc) = self.process.lock().take() {
            let _ = proc.wait_or_kill_timeout(TimeSpan::from_secs(5));
        }
    }
}

impl Drop for RpcClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn build_launch_info(kind: ServerKind, repo_root: &PathBuf) -> Result<ProcessStartInfo, String> {
    let info = match kind {
        ServerKind::Original => {
            let exe = repo_root
                .join("src")
                .join("csharp")
                .join("bin")
                .join("Release")
                .join("net11.0")
                .join("DotrsConformanceOriginal.exe");
            let dll = repo_root
                .join("src")
                .join("csharp")
                .join("bin")
                .join("Release")
                .join("net11.0")
                .join("DotrsConformanceOriginal.dll");
            if File::exists(&exe) {
                ProcessStartInfo::new(exe.as_str())
            } else if File::exists(&dll) {
                ProcessStartInfo::new("dotnet")
                    .arg("exec")
                    .arg(dll.as_str())
            } else {
                return Err(String::from(
                    "C# サーバーバイナリ（DotrsConformanceOriginal.exe / .dll）が見つかりません。先にビルドを実行してください",
                ));
            }
        }
        ServerKind::Win => {
            let exe = repo_root
                .join("src")
                .join("dotrs-win")
                .join("target")
                .join("release")
                .join("dotrs-conformance-win.exe");
            if !File::exists(&exe) {
                return Err(String::from(
                    "dotrs-win サーバーバイナリが見つかりません。先にビルドを実行してください",
                ));
            }
            ProcessStartInfo::new(exe.as_str())
        }
        ServerKind::Glibc => ProcessStartInfo::new("wsl.exe")
            .arg("-d")
            .arg("dotrs-debian")
            .arg("--")
            .arg("/tmp/dotrs-conformance-target-glibc/release/dotrs-conformance-glibc"),
        ServerKind::Musl => ProcessStartInfo::new("wsl.exe")
            .arg("-d")
            .arg("dotrs-alpine")
            .arg("--")
            .arg("/tmp/dotrs-conformance-target-musl/release/dotrs-conformance-musl"),
    };

    Ok(info
        .working_dir(repo_root)
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .create_no_window(true)
        .kill_on_parent_exit(true))
}

/// 4 環境常駐サーバー群のプールです。
pub struct ServerPool {
    pub original: RpcClient,
    pub win: RpcClient,
    pub glibc: RpcClient,
    pub musl: RpcClient,
}

/// 4 環境すべての呼び出し結果です。
#[derive(Clone, Debug)]
pub struct FourEnvResponses {
    pub original: Option<Result<RpcOutcome, String>>,
    pub win: Result<RpcOutcome, String>,
    pub glibc: Result<RpcOutcome, String>,
    pub musl: Result<RpcOutcome, String>,
}

impl ServerPool {
    /// 4 環境サーバーを並列起動します。
    pub fn start_all(repo_root: &PathBuf) -> Result<Self, String> {
        let r_orig: Arc<Mutex<Option<Result<RpcClient, String>>>> = Arc::new(Mutex::new(None));
        let r_win: Arc<Mutex<Option<Result<RpcClient, String>>>> = Arc::new(Mutex::new(None));
        let r_glibc: Arc<Mutex<Option<Result<RpcClient, String>>>> = Arc::new(Mutex::new(None));
        let r_musl: Arc<Mutex<Option<Result<RpcClient, String>>>> = Arc::new(Mutex::new(None));

        let mut handles: Vec<ThreadHandle> = Vec::with_capacity(4);
        let jobs = [
            (ServerKind::Original, Arc::clone(&r_orig)),
            (ServerKind::Win, Arc::clone(&r_win)),
            (ServerKind::Glibc, Arc::clone(&r_glibc)),
            (ServerKind::Musl, Arc::clone(&r_musl)),
        ];

        for (kind, slot) in jobs {
            let root = repo_root.clone();
            let Some(h) = spawn_thread(move || {
                let res = RpcClient::spawn(kind, &root);
                *slot.lock() = Some(res);
            }) else {
                return Err(format!(
                    "[{}] 起動スレッドの作成に失敗しました",
                    kind.label()
                ));
            };
            handles.push(h);
        }

        for h in handles {
            let _ = h.join();
        }

        let original = r_orig
            .lock()
            .take()
            .unwrap_or_else(|| Err(String::from("csharp 起動結果が未設定です")))?;
        let win = r_win
            .lock()
            .take()
            .unwrap_or_else(|| Err(String::from("dotrs-win 起動結果が未設定です")))?;
        let glibc = r_glibc
            .lock()
            .take()
            .unwrap_or_else(|| Err(String::from("dotrs-glibc 起動結果が未設定です")))?;
        let musl = r_musl
            .lock()
            .take()
            .unwrap_or_else(|| Err(String::from("dotrs-musl 起動結果が未設定です")))?;

        Ok(Self {
            original,
            win,
            glibc,
            musl,
        })
    }

    /// 4 環境すべてへ同時並行でリクエストを送信し、全応答を収集します。
    pub fn call_all_parallel(&self, api_id: &str, args: &[u8]) -> FourEnvResponses {
        let p_orig = self.original.begin_call(api_id, args);
        let p_win = self.win.begin_call(api_id, args);
        let p_glibc = self.glibc.begin_call(api_id, args);
        let p_musl = self.musl.begin_call(api_id, args);

        let original = Some(match p_orig {
            Ok(p) => p.wait(),
            Err(e) => Err(e),
        });
        let win = match p_win {
            Ok(p) => p.wait(),
            Err(e) => Err(e),
        };
        let glibc = match p_glibc {
            Ok(p) => p.wait(),
            Err(e) => Err(e),
        };
        let musl = match p_musl {
            Ok(p) => p.wait(),
            Err(e) => Err(e),
        };

        FourEnvResponses {
            original,
            win,
            glibc,
            musl,
        }
    }

    /// `dotrs` 3 環境（win / glibc / musl）のみへ同時並行でリクエストを送信します。
    pub fn call_dotrs_parallel(&self, api_id: &str, args: &[u8]) -> FourEnvResponses {
        let p_win = self.win.begin_call(api_id, args);
        let p_glibc = self.glibc.begin_call(api_id, args);
        let p_musl = self.musl.begin_call(api_id, args);

        let win = match p_win {
            Ok(p) => p.wait(),
            Err(e) => Err(e),
        };
        let glibc = match p_glibc {
            Ok(p) => p.wait(),
            Err(e) => Err(e),
        };
        let musl = match p_musl {
            Ok(p) => p.wait(),
            Err(e) => Err(e),
        };

        FourEnvResponses {
            original: None,
            win,
            glibc,
            musl,
        }
    }

    /// 全常駐サーバープロセスを終了回収します。
    pub fn shutdown_all(&self) {
        self.original.shutdown();
        self.win.shutdown();
        self.glibc.shutdown();
        self.musl.shutdown();
    }
}
