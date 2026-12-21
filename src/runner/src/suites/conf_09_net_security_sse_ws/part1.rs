use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::PayloadReader;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    NS_SEC, ensure_dotrs_outcomes_match, expect_ok_outcome, verify_four_bools_true,
    verify_single_bool_true,
};

pub fn register(reg: &mut SuiteRegistry) {
    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.CreateAndExportRoundTrip",
        "self_signed_pem_pfx_roundtrip",
        CompareMode::Exact,
        "CN=localhost, pw=pw123 で自己署名生成・PEM/PFX 往復検証",
        |w| {
            w.write_str("CN=localhost");
            w.write_str("pw123");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.CreateAndExportRoundTrip",
        "self_signed_empty_pfx_password",
        CompareMode::Exact,
        "CN=test-node, 空パスワードで PFX 往復検証",
        |w| {
            w.write_str("CN=test-node");
            w.write_str("");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.FromPfxWrongPassword",
        "wrong_pfx_password_rejected",
        CompareMode::Error,
        "誤パスワードで from_pfx 拒否",
        |w| {
            w.write_str("CN=localhost");
            w.write_str("secret");
            w.write_str("wrong");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.FromPfxRaw",
        "empty_pfx_rejected",
        CompareMode::Error,
        "空 PFX バイト列拒否",
        |w| {
            w.write_bytes(&[]);
            w.write_str("pw");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.FromPfxRaw",
        "corrupt_pfx_rejected",
        CompareMode::Error,
        "破損 PFX バイト列拒否",
        |w| {
            w.write_bytes(b"not-a-pkcs12-container");
            w.write_str("pw");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.FromPemRaw",
        "empty_pem_rejected",
        CompareMode::Error,
        "空 PEM 文字列拒否",
        |w| {
            w.write_str("");
            w.write_str("");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.FromPemRaw",
        "corrupt_pem_rejected",
        CompareMode::Error,
        "破損 PEM 文字列拒否",
        |w| {
            w.write_str("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----");
            w.write_str("bad-key");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.FromPemMismatchAndEncrypted",
        "mismatched_key_pair_rejected",
        CompareMode::Error,
        "証明書と別秘密鍵の不一致ペア拒否",
        |w| w.write_u8(0),
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.FromPemMismatchAndEncrypted",
        "encrypted_pem_key_rejected",
        CompareMode::Error,
        "暗号化済み PEM 秘密鍵拒否",
        |w| w.write_u8(1),
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsCertificate.CreateSelfSigned",
        "invalid_x500_subject_rejected",
        CompareMode::Error,
        "不正 X.500 サブジェクト名拒否",
        |w| w.write_str("INVALID_NO_EQUALS"),
    );

    reg.add_with_verifier(
        NS_SEC,
        "System.Net.Security.TlsCertificate.DotrsFeatures",
        "debug_redacted_clone_chain_empty_subject",
        CompareMode::DotrsOnly,
        "Debug秘密鍵マスク・Clone共有・チェーンPEM・空サブジェクト拒否",
        |w| w.write_u8(0),
        verify_four_bools_true,
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        "sync_system_default_utf8",
        CompareMode::Exact,
        "同期 TLS ハンドシェイク＋UTF-8双方向送受信",
        |w| {
            w.write_bool(false);
            w.write_u8(0);
            w.write_u8(0);
            w.write_str("localhost");
            w.write_bytes("hello-tls-sync-日本語🚀".as_bytes());
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        "async_system_default_utf8",
        CompareMode::Exact,
        "非同期 TLS ハンドシェイク＋UTF-8双方向送受信",
        |w| {
            w.write_bool(true);
            w.write_u8(0);
            w.write_u8(0);
            w.write_str("localhost");
            w.write_bytes("hello-tls-async-非同期✨".as_bytes());
        },
    );

    let mut large_32k = Vec::with_capacity(32_768);
    for idx in 0usize..32_768usize {
        large_32k.push(((idx.wrapping_mul(37)) & 0xFF) as u8);
    }
    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        "sync_tls12_32kb_payload",
        CompareMode::Exact,
        "TLS 1.2 明示指定・32 KiB 複数レコード送受信",
        |w| {
            w.write_bool(false);
            w.write_u8(1);
            w.write_u8(0);
            w.write_str("localhost");
            w.write_bytes(&large_32k);
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        "sync_tls13_basic",
        CompareMode::Exact,
        "TLS 1.3 明示指定・送受信",
        |w| {
            w.write_bool(false);
            w.write_u8(2);
            w.write_u8(0);
            w.write_str("localhost");
            w.write_bytes(b"tls13-ok");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        "sync_tls12or13_empty_payload",
        CompareMode::Exact,
        "Tls12Or13・空ペイロード境界送受信",
        |w| {
            w.write_bool(false);
            w.write_u8(3);
            w.write_u8(0);
            w.write_str("localhost");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        "sync_untrusted_cert_rejected",
        CompareMode::Error,
        "未信頼自己署名証明書拒否 (同期)",
        |w| {
            w.write_bool(false);
            w.write_u8(0);
            w.write_u8(1);
            w.write_str("localhost");
            w.write_bytes(b"x");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        "async_untrusted_cert_rejected",
        CompareMode::Error,
        "未信頼自己署名証明書拒否 (非同期)",
        |w| {
            w.write_bool(true);
            w.write_u8(0);
            w.write_u8(1);
            w.write_str("localhost");
            w.write_bytes(b"x");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        "sync_hostname_mismatch_rejected",
        CompareMode::Error,
        "ホスト名不一致 (wrong.example.com) 拒否",
        |w| {
            w.write_bool(false);
            w.write_u8(0);
            w.write_u8(0);
            w.write_str("wrong.example.com");
            w.write_bytes(b"x");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.LoopbackRoundTrip",
        "sync_danger_accept_invalid_certs",
        CompareMode::Exact,
        "danger_accept_invalid_certs(true) で未信頼・ホスト名不一致許可",
        |w| {
            w.write_bool(false);
            w.write_u8(0);
            w.write_u8(2);
            w.write_str("wrong.example.com");
            w.write_bytes(b"insecure-ok");
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.AlpnNegotiation",
        "server_preference_h2_over_http11",
        CompareMode::Exact,
        "ALPN サーバー優先交渉 (server=[h2,http/1.1], client=[http/1.1,h2])",
        |w| {
            w.write_str_array(&["h2", "http/1.1"]);
            w.write_str_array(&["http/1.1", "h2"]);
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.AlpnNegotiation",
        "single_http11",
        CompareMode::Exact,
        "ALPN 単一プロトコル交渉 (http/1.1)",
        |w| {
            w.write_str_array(&["http/1.1"]);
            w.write_str_array(&["http/1.1"]);
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.AlpnNegotiation",
        "no_alpn_on_server",
        CompareMode::Exact,
        "サーバー ALPN 未設定時は None",
        |w| {
            w.write_str_array(&[]);
            w.write_str_array(&["http/1.1"]);
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.MutualTls",
        "required_trusted_client_cert_succeeds",
        CompareMode::Exact,
        "mTLS Required + 信頼済みクライアント証明書成功",
        |w| {
            w.write_u8(2);
            w.write_u8(1);
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.MutualTls",
        "required_missing_client_cert_rejected",
        CompareMode::Error,
        "mTLS Required + クライアント証明書未提示拒否",
        |w| {
            w.write_u8(2);
            w.write_u8(0);
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.MutualTls",
        "required_untrusted_client_cert_rejected",
        CompareMode::Error,
        "mTLS Required + 未信頼クライアント証明書拒否",
        |w| {
            w.write_u8(2);
            w.write_u8(2);
        },
    );

    reg.add(
        NS_SEC,
        "System.Net.Security.TlsStream.MutualTls",
        "none_policy_without_client_cert",
        CompareMode::Exact,
        "mTLS None + クライアント証明書未提示成功",
        |w| {
            w.write_u8(0);
            w.write_u8(0);
        },
    );

    reg.add_with_verifier(
        NS_SEC,
        "System.Net.Security.TlsStream.MutualTls",
        "optional_without_client_cert",
        CompareMode::Changed,
        "ClientAuthPolicy::Optional + 証明書未提示で peer_certificate_present()==false",
        |w| {
            w.write_u8(1);
            w.write_u8(0);
        },
        verify_mtls_optional_no_cert,
    );

    reg.add_with_verifier(
        NS_SEC,
        "System.Net.Security.TlsStream.MutualTls",
        "optional_with_trusted_client_cert",
        CompareMode::Changed,
        "ClientAuthPolicy::Optional + 信頼証明書提示で peer_certificate_present()==true",
        |w| {
            w.write_u8(1);
            w.write_u8(1);
        },
        verify_mtls_optional_with_cert,
    );

    reg.add_with_verifier(
        NS_SEC,
        "System.Net.Security.TlsStream.DotrsFeatures",
        "server_configs_and_default_connect_error",
        CompareMode::DotrsOnly,
        "TlsServerConfig 4種構築・既定connect自己署名拒否",
        |w| w.write_u8(0),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_SEC,
        "System.Net.Security.TlsStream.DotrsFeatures",
        "stream_accessors_and_shutdown_idempotent",
        CompareMode::DotrsOnly,
        "get_ref/get_mut/into_inner/negotiated_alpn/shutdown_tls冪等性",
        |w| w.write_u8(1),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_SEC,
        "System.Net.Security.TlsStream.DotrsFeatures",
        "config_invalid_alpn_and_empty_ca_rejected",
        CompareMode::DotrsOnly,
        "空・256バイト超ALPNと空CA PEM拒否",
        |w| w.write_u8(2),
        verify_single_bool_true,
    );

    reg.add_with_verifier(
        NS_SEC,
        "System.Net.Security.TlsStream.DotrsFeatures",
        "async_shutdown_idempotent_and_not_connected",
        CompareMode::DotrsOnly,
        "shutdown_tls_async 冪等性と NotConnected 拒否",
        |w| w.write_u8(3),
        verify_single_bool_true,
    );
}

fn decode_mtls_tuple(env: &str, payload: &[u8]) -> Result<(bool, String), String> {
    let mut r = PayloadReader::new(payload);
    let saw = r
        .read_bool()
        .map_err(|e| format!("[{env}] saw_cert デコード失敗: {e}"))?;
    let pong = r
        .read_string()
        .map_err(|e| format!("[{env}] pong デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
    Ok((saw, pong))
}

fn verify_mtls_optional_no_cert(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok_outcome("csharp", orig)?;
    let (o_saw, o_pong) = decode_mtls_tuple("csharp", &o.payload)?;
    if o_saw || o_pong != "mtls-pong" {
        return Err(format!(
            "[csharp] Optional未提示期待値不一致: saw={o_saw}, pong={o_pong}"
        ));
    }

    let w = ensure_dotrs_outcomes_match(resp)?;
    let (w_saw, w_pong) = decode_mtls_tuple("dotrs-win", &w.payload)?;
    if w_saw || w_pong != "mtls-pong" {
        return Err(format!(
            "[dotrs] Optional未提示期待値不一致: saw={w_saw}, pong={w_pong}"
        ));
    }
    Ok(())
}

fn verify_mtls_optional_with_cert(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok_outcome("csharp", orig)?;
    let (o_saw, o_pong) = decode_mtls_tuple("csharp", &o.payload)?;
    if !o_saw || o_pong != "mtls-pong" {
        return Err(format!(
            "[csharp] Optional提示期待値不一致: saw={o_saw}, pong={o_pong}"
        ));
    }

    let w = ensure_dotrs_outcomes_match(resp)?;
    let (w_saw, w_pong) = decode_mtls_tuple("dotrs-win", &w.payload)?;
    if !w_saw || w_pong != "mtls-pong" {
        return Err(format!(
            "[dotrs] Optional提示期待値不一致: saw={w_saw}, pong={w_pong}"
        ));
    }
    Ok(())
}
