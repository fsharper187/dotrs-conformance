use alloc::format;
use dotrs::System::IO::IoError;
use dotrs::System::Net::Security::TlsCertificate;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.Security.TlsCertificate.CreateAndExportRoundTrip",
        handle_cert_create_and_export_round_trip,
    );
    reg.register(
        "System.Net.Security.TlsCertificate.FromPfxWrongPassword",
        handle_cert_from_pfx_wrong_password,
    );
    reg.register(
        "System.Net.Security.TlsCertificate.FromPfxRaw",
        handle_cert_from_pfx_raw,
    );
    reg.register(
        "System.Net.Security.TlsCertificate.FromPemRaw",
        handle_cert_from_pem_raw,
    );
    reg.register(
        "System.Net.Security.TlsCertificate.FromPemMismatchAndEncrypted",
        handle_cert_from_pem_mismatch_and_encrypted,
    );
    reg.register(
        "System.Net.Security.TlsCertificate.CreateSelfSigned",
        handle_cert_create_self_signed,
    );
    reg.register(
        "System.Net.Security.TlsCertificate.DotrsFeatures",
        handle_cert_dotrs_features,
    );
}

fn expected_io(err: &IoError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{err}"))
}

fn handle_cert_create_and_export_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let subject = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pfx_password = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cert = match TlsCertificate::create_self_signed(subject) {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let cert_pem = match cert.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let (exp_cert_pem, key_pem) = match cert.export_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let has_pem_markers = cert_pem.contains("-----BEGIN CERTIFICATE-----")
        && cert_pem.contains("-----END CERTIFICATE-----")
        && exp_cert_pem == cert_pem
        && key_pem.contains("PRIVATE KEY-----");

    let from_pem = match TlsCertificate::from_pem(&exp_cert_pem, &key_pem) {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let pem_roundtrip_cert = match from_pem.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let pem_roundtrip_match = pem_roundtrip_cert == cert_pem;

    let pfx_bytes = match cert.export_pfx(pfx_password) {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let has_pfx_bytes = !pfx_bytes.is_empty();

    let from_pfx = match TlsCertificate::from_pfx(&pfx_bytes, pfx_password) {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let pfx_roundtrip_cert = match from_pfx.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let pfx_roundtrip_match = pfx_roundtrip_cert == cert_pem;

    RpcOutcome::ok_with(|w| {
        w.write_bool(has_pem_markers);
        w.write_bool(pem_roundtrip_match);
        w.write_bool(has_pfx_bytes);
        w.write_bool(pfx_roundtrip_match);
    })
}

fn handle_cert_from_pfx_wrong_password(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let subject = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let correct_pw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let wrong_pw = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cert = match TlsCertificate::create_self_signed(subject) {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let pfx = match cert.export_pfx(correct_pw) {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    match TlsCertificate::from_pfx(&pfx, wrong_pw) {
        Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => expected_io(&e),
    }
}

fn handle_cert_from_pfx_raw(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let pfx_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let password = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match TlsCertificate::from_pfx(pfx_bytes, password) {
        Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => expected_io(&e),
    }
}

fn handle_cert_from_pem_raw(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let cert_pem = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_pem = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match TlsCertificate::from_pem(cert_pem, key_pem) {
        Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => expected_io(&e),
    }
}

fn handle_cert_from_pem_mismatch_and_encrypted(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cert_a = match TlsCertificate::create_self_signed("CN=cert-a") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let cert_a_pem = match cert_a.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };

    if mode == 0 {
        let cert_b = match TlsCertificate::create_self_signed("CN=cert-b") {
            Ok(v) => v,
            Err(e) => return expected_io(&e),
        };
        let (_, key_b_pem) = match cert_b.export_pem() {
            Ok(v) => v,
            Err(e) => return expected_io(&e),
        };
        match TlsCertificate::from_pem(&cert_a_pem, &key_b_pem) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => expected_io(&e),
        }
    } else {
        let encrypted_key = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
            MIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQIMTIzNDU2Nzg5MDEy\n\
            MzQ1Ng==\n\
            -----END ENCRYPTED PRIVATE KEY-----\n";
        match TlsCertificate::from_pem(&cert_a_pem, encrypted_key) {
            Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
            Err(e) => expected_io(&e),
        }
    }
}

fn handle_cert_create_self_signed(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let subject = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match TlsCertificate::create_self_signed(subject) {
        Ok(_) => RpcOutcome::ok_with(|w| w.write_bool(true)),
        Err(e) => expected_io(&e),
    }
}

fn handle_cert_dotrs_features(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let subcase = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if subcase != 0 {
        return RpcOutcome::expected_error("未知のサブケース");
    }

    let cert = match TlsCertificate::create_self_signed("CN=localhost") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let dbg_str = format!("{cert:?}");
    let debug_redacted = dbg_str.contains("[REDACTED]") && !dbg_str.contains("BEGIN PRIVATE KEY");

    let cloned = cert.clone();
    drop(cert);
    let (leaf_pem, leaf_key) = match cloned.export_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let clone_ok = leaf_pem.contains("-----BEGIN CERTIFICATE-----");

    let ca_cert = match TlsCertificate::create_self_signed("CN=extra-ca") {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let ca_pem = match ca_cert.to_cert_pem() {
        Ok(v) => v,
        Err(e) => return expected_io(&e),
    };
    let chain_pem = format!("{leaf_pem}\n{ca_pem}");
    let chain_ok = TlsCertificate::from_pem(&chain_pem, &leaf_key).is_ok();
    let empty_subject_rejected = TlsCertificate::create_self_signed("").is_err();

    RpcOutcome::ok_with(|w| {
        w.write_bool(debug_redacted);
        w.write_bool(clone_ok);
        w.write_bool(chain_ok);
        w.write_bool(empty_subject_rejected);
    })
}
