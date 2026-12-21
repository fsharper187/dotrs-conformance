use super::verifiers;
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.Net.Http";

/// `conf-10` 後半（Http1WireIo, HttpClient）を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    // --- 6. Http1WireIo (DotrsOnly) ---
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.RequestRoundTrip",
        "同期GETリクエスト往復",
        CompareMode::DotrsOnly,
        "write_request + read_request_head (GET KeepAlive)",
        |w| w.write_u8(0),
        verifiers::verify_wire_req_sync_get,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.RequestRoundTrip",
        "同期POSTContentLength往復",
        CompareMode::DotrsOnly,
        "write_request + read_request_head (POST text)",
        |w| w.write_u8(1),
        verifiers::verify_wire_req_sync_post,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.RequestRoundTrip",
        "同期POSTChunked往復",
        CompareMode::DotrsOnly,
        "StreamContent::from_reader -> chunked wire",
        |w| w.write_u8(2),
        verifiers::verify_wire_req_sync_chunked,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.RequestRoundTrip",
        "同期HTTP10クローズ往復",
        CompareMode::DotrsOnly,
        "HTTP/1.0 keep_alive=false",
        |w| w.write_u8(3),
        verifiers::verify_wire_req_sync_v10,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.RequestRoundTrip",
        "非同期リクエスト往復",
        CompareMode::DotrsOnly,
        "write_request_async + read_request_head_async",
        |w| w.write_u8(4),
        verifiers::verify_wire_req_async,
    );

    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.ResponseAndFraming",
        "同期レスポンスContentLength往復",
        CompareMode::DotrsOnly,
        "write_response_head + read_response",
        |w| w.write_u8(0),
        verifiers::verify_wire_res_sync_cl,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.ResponseAndFraming",
        "非同期レスポンスContentLength往復",
        CompareMode::DotrsOnly,
        "write_response_head_async + read_response_async",
        |w| w.write_u8(1),
        verifiers::verify_wire_res_async_cl,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.ResponseAndFraming",
        "Chunked拡張・トレーラー付き受信",
        CompareMode::DotrsOnly,
        "chunk extension + trailer",
        |w| w.write_u8(2),
        verifiers::verify_wire_res_chunked,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.ResponseAndFraming",
        "HTTP10_UntilEof受信",
        CompareMode::DotrsOnly,
        "ContentLength/TE なし EOF まで読み取り",
        |w| w.write_u8(3),
        verifiers::verify_wire_res_until_eof,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.ResponseAndFraming",
        "1xx中間応答自動スキップ",
        CompareMode::DotrsOnly,
        "100 Continue + 103 Early Hints -> 200 OK",
        |w| w.write_u8(4),
        verifiers::verify_wire_res_1xx_skip,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.ResponseAndFraming",
        "101SwitchingProtocols非スキップ",
        CompareMode::DotrsOnly,
        "101 -> Empty framing, keep_alive=false",
        |w| w.write_u8(5),
        verifiers::verify_wire_res_101_keep,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.ResponseAndFraming",
        "HEAD_204_304空ボディ判定",
        CompareMode::DotrsOnly,
        "HEAD CL=999 / 204 / 304",
        |w| w.write_u8(6),
        verifiers::verify_wire_res_empty_bodies,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.Http1WireIo.ResponseAndFraming",
        "KeepAliveパイプライニング連続受信",
        CompareMode::DotrsOnly,
        "同一 read_buf で 2 応答連続デコード",
        |w| w.write_u8(7),
        verifiers::verify_wire_res_pipelining,
    );

    let wire_err_names = [
        (
            0u8,
            "TEとContentLength併用スマグリング拒否",
            "Transfer-Encoding + Content-Length",
        ),
        (1, "矛盾ContentLengthヘッダ拒否", "Content-Length: 5 & 10"),
        (2, "未知TransferEncoding拒否", "Transfer-Encoding: compress"),
        (3, "ヘッダ上限超過拒否", "max_response_headers_bytes=32"),
        (
            4,
            "固定長ボディ上限超過拒否",
            "max_response_body_bytes=8 (CL=12)",
        ),
        (
            5,
            "チャンクボディ上限超過拒否",
            "max_response_body_bytes=8 (chunk=9)",
        ),
        (6, "空EOF接続切断検出", "ConnectionClosed"),
        (
            7,
            "StreamContent固定長不足読み取り拒否",
            "宣言10 bytes / 実体3 bytes",
        ),
        (
            8,
            "StreamContent固定長超過読み取り拒否",
            "宣言4 bytes / 実体10 bytes",
        ),
        (
            9,
            "長さ不明StreamContentとCL併用拒否",
            "from_reader + Content-Length",
        ),
    ];
    for (code, cname, summary) in wire_err_names {
        reg.add_with_verifier(
            NS,
            "System.Net.Http.Http1WireIo.Errors",
            cname,
            CompareMode::DotrsOnly,
            summary,
            |w| w.write_u8(code),
            verifiers::verify_dotrs_expected_error,
        );
    }

    // --- 7. HttpClient ---
    reg.add(
        NS,
        "System.Net.Http.HttpClient.BasicMethods",
        "GET_POST_PUT_PATCH_DELETE_HEAD基本通信",
        CompareMode::Exact,
        "127.0.0.1:0 モックサーバーに対する全標準メソッド・既定ヘッダ上書き",
        |_| {},
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.StatusAndErrors",
        "404応答はgetでOk返却",
        CompareMode::Exact,
        "mode=0 (get /missing -> 404)",
        |w| w.write_u8(0),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.StatusAndErrors",
        "404応答はget_stringでエラー",
        CompareMode::Error,
        "mode=1 (get_string /missing -> Error)",
        |w| w.write_u8(1),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.StatusAndErrors",
        "未対応スキームftp拒否",
        CompareMode::Error,
        "mode=2 (ftp://127.0.0.1/file)",
        |w| w.write_u8(2),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.ChunkedAndKeepAlive",
        "チャンク受信とKeepAlive接続再利用",
        CompareMode::Exact,
        "1接続で2回chunked応答を受信",
        |_| {},
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.Redirects",
        "302リダイレクトPOSTからGET変換",
        CompareMode::Exact,
        "mode=0 (302 POST -> GET)",
        |w| w.write_u8(0),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.Redirects",
        "307リダイレクトPOSTボディ維持",
        CompareMode::Exact,
        "mode=1 (307 POST -> POST)",
        |w| w.write_u8(1),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.Redirects",
        "308リダイレクトPOSTボディ維持",
        CompareMode::Exact,
        "mode=2 (308 POST -> POST)",
        |w| w.write_u8(2),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.Redirects",
        "異オリジンリダイレクト時のAuthorization除去",
        CompareMode::Exact,
        "mode=3 (127.0.0.1:A -> 127.0.0.1:B 認証ヘッダ除去)",
        |w| w.write_u8(3),
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.RedirectLimit",
        "リダイレクト回数上限超過時の挙動差分",
        CompareMode::Changed,
        "max_automatic_redirections=2 超過",
        |_| {},
        verifiers::verify_client_redirect_limit_changed,
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.Timeout",
        "リクエスト全体タイムアウト検出",
        CompareMode::Error,
        "timeout=120ms vs 遅延800msサーバー",
        |_| {},
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.AsyncAndCancel",
        "非同期GET_POST_Bytes_String往復",
        CompareMode::Exact,
        "mode=0 (get_async/post_async/get_bytes_async/get_string_async)",
        |w| w.write_u8(0),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.AsyncAndCancel",
        "事前キャンセル済みトークンで即座に中断",
        CompareMode::Error,
        "mode=1 (pre-canceled CancellationToken)",
        |w| w.write_u8(1),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.AsyncAndCancel",
        "通信途中キャンセル中断",
        CompareMode::Error,
        "mode=2 (50ms後キャンセル vs 遅延800msサーバー)",
        |w| w.write_u8(2),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.PlainHttpProxy",
        "ローカルHTTPプロキシ経由転送",
        CompareMode::Exact,
        "http://127.0.0.1:port プロキシへの絶対URI転送",
        |_| {},
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.Streaming",
        "同期ストリーミングチャンク受信",
        CompareMode::Exact,
        "mode=0 (5バイト単位逐次read)",
        |w| w.write_u8(0),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpClient.Streaming",
        "非同期ストリーミングチャンク受信",
        CompareMode::Exact,
        "mode=1 (7バイト単位逐次read_async)",
        |w| w.write_u8(1),
    );

    // --- 7b. HttpClient DotrsOnly 機能 ---
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "ビルダー参照と接続プール管理",
        CompareMode::DotrsOnly,
        "base_address/default_request_headers/idle_connection_count/clear_idle_connections",
        |w| w.write_u8(0),
        verifiers::verify_client_dotrs_builder_pool,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "HttpProxyバイパス・環境解決・Debugマスク・Basic認証",
        CompareMode::DotrsOnly,
        "CIDR/サブドメイン/resolve_from_env_with/Proxy-Authorization",
        |w| w.write_u8(1),
        verifiers::verify_client_dotrs_proxy_unit,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "HttpRetryPolicy_503再試行と冪等性制御",
        CompareMode::DotrsOnly,
        "GET再試行成功 / POST既定非再試行・有効時再試行 / StreamContent::from_factory",
        |w| w.write_u8(2),
        verifiers::verify_client_dotrs_retry,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "ContentDecoder自動展開と未知エンコーディング透過",
        CompareMode::DotrsOnly,
        "Accept-Encoding自動付与・x-rle一括/ストリーム展開・x-unknown素通し",
        |w| w.write_u8(3),
        verifiers::verify_client_dotrs_decoder_ok,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "展開爆弾防御_一括受信上限超過",
        CompareMode::DotrsOnly,
        "max_response_body_bytes=32 vs 展開後200B -> BodyTooLarge",
        |w| w.write_u8(4),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "展開爆弾防御_ストリーミング上限超過",
        CompareMode::DotrsOnly,
        "HttpResponseStream + max_response_body_bytes=32 -> InvalidData",
        |w| w.write_u8(5),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "identityデコーダ上書き登録拒否",
        CompareMode::DotrsOnly,
        "register_content_decoder(\"identity\") -> InvalidHeader",
        |w| w.write_u8(6),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "HttpResponseStream読み取りキャンセル中断",
        CompareMode::DotrsOnly,
        "read_with_token_async -> OperationCanceled",
        |w| w.write_u8(7),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "再送不可StreamContentの307リダイレクト拒否",
        CompareMode::DotrsOnly,
        "StreamContent::from_reader + 307 -> InvalidProtocol",
        |w| w.write_u8(8),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpClient.DotrsFeatures",
        "JSON送受信ヘルパー一式",
        CompareMode::DotrsOnly,
        "post_json / put_json / patch_json / get_json",
        |w| w.write_u8(9),
        verifiers::verify_client_dotrs_json_helpers,
    );
}
