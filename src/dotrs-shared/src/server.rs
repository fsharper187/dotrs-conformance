use alloc::collections::VecDeque;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use dotrs::System::Collections::Dictionary;
use dotrs::System::Threading::{Condvar, Mutex, ThreadHandle, spawn_thread};
use dotrs::System::{Environment, Stdin, Stdout};

use crate::handlers;
use crate::protocol::{
    PayloadReader, RpcOutcome, build_response_frame, parse_request_body, read_frame_body,
    write_frame_all,
};

/// 適合テストハンドラの関数ポインタ型です。
pub type HandlerFn = fn(&mut PayloadReader<'_>) -> RpcOutcome;

/// `ApiId` とハンドラ関数の対応表を管理するレジストリです。
pub struct HandlerRegistry {
    server_id: &'static str,
    handlers: Dictionary<&'static str, HandlerFn>,
}

impl HandlerRegistry {
    /// 空のレジストリを生成します。
    pub fn new(server_id: &'static str) -> Self {
        Self {
            server_id,
            handlers: Dictionary::new(),
        }
    }

    /// 起動中のサーバー識別子（`dotrs-win` / `dotrs-glibc` / `dotrs-musl`）を返します。
    pub const fn server_id(&self) -> &'static str {
        self.server_id
    }

    /// `ApiId` に対応するハンドラを登録します。重複登録時は後の登録で上書きせず先着を保持します。
    pub fn register(&mut self, api_id: &'static str, handler: HandlerFn) {
        let _ = self.handlers.try_add(api_id, handler);
    }

    /// 指定 `ApiId` のハンドラを検索します。
    pub fn get(&self, api_id: &str) -> Option<HandlerFn> {
        self.handlers.get(api_id).copied()
    }
}

struct WorkQueue {
    items: VecDeque<Vec<u8>>,
    closed: bool,
}

impl WorkQueue {
    const fn new() -> Self {
        Self {
            items: VecDeque::new(),
            closed: false,
        }
    }
}

struct SharedServerState {
    registry: HandlerRegistry,
    queue: Mutex<WorkQueue>,
    condvar: Condvar,
    stdout: Mutex<Stdout>,
}

/// 標準入出力バイナリパイプ上で ReqId 多重化並列サーバーを起動します。
pub fn run_server(server_id: &'static str) -> i32 {
    let mut registry = HandlerRegistry::new(server_id);
    handlers::register_all(&mut registry);

    let state = Arc::new(SharedServerState {
        registry,
        queue: Mutex::new(WorkQueue::new()),
        condvar: Condvar::new(),
        stdout: Mutex::new(Stdout::new()),
    });

    let worker_count = Environment::processor_count()
        .saturating_mul(2)
        .clamp(16, 32);
    let mut handles: Vec<ThreadHandle> = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let worker_state = Arc::clone(&state);
        if let Some(handle) = spawn_thread(move || worker_loop(worker_state)) {
            handles.push(handle);
        }
    }

    let mut stdin = Stdin::new();
    let mut exit_code = 0i32;

    loop {
        match read_frame_body(&mut stdin) {
            Ok(Some(body)) => {
                if handles.is_empty() {
                    process_one_body(&state, &body);
                } else {
                    let mut guard = state.queue.lock();
                    guard.items.push_back(body);
                    drop(guard);
                    state.condvar.notify_one();
                }
            }
            Ok(None) => break,
            Err(_) => {
                exit_code = 1;
                break;
            }
        }
    }

    {
        let mut guard = state.queue.lock();
        guard.closed = true;
        drop(guard);
        state.condvar.notify_all();
    }

    for handle in handles {
        let _ = handle.join();
    }

    exit_code
}

fn worker_loop(state: Arc<SharedServerState>) {
    loop {
        let body = {
            let mut guard = state.queue.lock();
            loop {
                if let Some(item) = guard.items.pop_front() {
                    break Some(item);
                }
                if guard.closed {
                    break None;
                }
                guard = state.condvar.wait(guard);
            }
        };

        match body {
            Some(item) => process_one_body(&state, &item),
            None => break,
        }
    }
}

fn process_one_body(state: &SharedServerState, body: &[u8]) {
    let (req_id, outcome) = dispatch_body(&state.registry, body);
    if let Ok(frame) = build_response_frame(req_id, &outcome) {
        let mut out_guard = state.stdout.lock();
        let _ = write_frame_all(&mut *out_guard, &frame);
    }
}

fn dispatch_body(registry: &HandlerRegistry, body: &[u8]) -> (u32, RpcOutcome) {
    match parse_request_body(body) {
        Ok((req_id, api_id, args)) => {
            if api_id == "_Meta.ServerInfo" {
                let reader = PayloadReader::new(args);
                if let Err(err) = reader.ensure_exhausted() {
                    return (req_id, RpcOutcome::fatal(&err));
                }
                let outcome = RpcOutcome::ok_with(|w| {
                    w.write_str(registry.server_id());
                    w.write_str(Environment::os_name());
                    w.write_u32(1);
                });
                return (req_id, outcome);
            }

            match registry.get(api_id) {
                Some(handler) => {
                    let mut reader = PayloadReader::new(args);
                    let outcome = handler(&mut reader);
                    (req_id, outcome)
                }
                None => (
                    req_id,
                    RpcOutcome::fatal(&format!("未登録の ApiId です: {api_id}")),
                ),
            }
        }
        Err(err) => {
            let fallback_id = body
                .get(0..4)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map(u32::from_le_bytes)
                .unwrap_or(0);
            let detail = format!("リクエスト解析失敗: {err}");
            (fallback_id, RpcOutcome::fatal(&detail))
        }
    }
}
