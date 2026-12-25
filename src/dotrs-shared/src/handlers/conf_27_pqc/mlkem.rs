use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Security::Cryptography::{MLKem, MLKemAlgorithm, fixed_time_eq};

use super::as_utf8;
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Security.Cryptography.MLKem.DeriveAndExport",
        handle_derive_and_export,
    );
    reg.register(
        "System.Security.Cryptography.MLKem.ImportAndInspect",
        handle_import_and_inspect,
    );
    reg.register(
        "System.Security.Cryptography.MLKem.ProducePkcs8Both",
        handle_produce_pkcs8_both,
    );
    reg.register(
        "System.Security.Cryptography.MLKem.ProduceEncapsulate",
        handle_produce_encapsulate,
    );
    reg.register(
        "System.Security.Cryptography.MLKem.ProduceEncapsulateDeterministic",
        handle_produce_encapsulate_det,
    );
    reg.register(
        "System.Security.Cryptography.MLKem.DecapsulateAndCompare",
        handle_decapsulate_and_compare,
    );
    reg.register(
        "System.Security.Cryptography.MLKem.DecapsulateRaw",
        handle_decapsulate_raw,
    );
    reg.register(
        "System.Security.Cryptography.MLKem.LiveSmoke",
        handle_live_smoke,
    );
}

fn parse_alg(code: u8) -> Result<MLKemAlgorithm, RpcOutcome> {
    match code {
        0 => Ok(MLKemAlgorithm::MLKem512),
        1 => Ok(MLKemAlgorithm::MLKem768),
        2 => Ok(MLKemAlgorithm::MLKem1024),
        _ => Err(RpcOutcome::fatal(&format!(
            "未知の ML-KEM アルゴリズム識別子です: {code}"
        ))),
    }
}

fn load_by_fmt(alg: MLKemAlgorithm, fmt: u8, data: &[u8]) -> Result<MLKem, RpcOutcome> {
    let res = match fmt {
        0 => MLKem::import_private_seed(alg, data),
        1 => MLKem::import_decapsulation_key(alg, data),
        2 => MLKem::from_pkcs8_der(data),
        3 => MLKem::import_encapsulation_key(alg, data),
        _ => {
            return Err(RpcOutcome::fatal(&format!(
                "未知の ML-KEM 鍵読み込み形式です: {fmt}"
            )));
        }
    };
    res.map_err(|e| RpcOutcome::expected_error(e.message()))
}

fn handle_derive_and_export(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let kem = match MLKem::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };

    let output: Vec<u8> = match fmt {
        0 => kem.export_encapsulation_key(),
        1 => match kem.export_decapsulation_key() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        2 => match kem.export_private_seed() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        3 => kem.to_spki_der(),
        4 => kem.to_spki_pem().into_bytes(),
        5 => match kem.to_pkcs8_der() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        6 => match kem.to_pkcs8_pem() {
            Ok(s) => s.as_bytes().to_vec(),
            Err(e) => return RpcOutcome::expected_error(e.message()),
        },
        7 => {
            let dk = match kem.export_decapsulation_key() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            let exp = match MLKem::import_decapsulation_key(alg, &dk) {
                Ok(k) => k,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            match exp.to_pkcs8_der() {
                Ok(v) => v.to_vec(),
                Err(e) => return RpcOutcome::expected_error(e.message()),
            }
        }
        8 => {
            let dk = match kem.export_decapsulation_key() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            let exp = match MLKem::import_decapsulation_key(alg, &dk) {
                Ok(k) => k,
                Err(e) => return RpcOutcome::expected_error(e.message()),
            };
            match exp.to_pkcs8_pem() {
                Ok(s) => s.as_bytes().to_vec(),
                Err(e) => return RpcOutcome::expected_error(e.message()),
            }
        }
        _ => return RpcOutcome::fatal(&format!("未知の ML-KEM 出力形式です: {fmt}")),
    };
    RpcOutcome::ok_with(|w| w.write_bytes(&output))
}

fn handle_import_and_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let check_alg = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let action = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let kem = match fmt {
        0 => MLKem::import_encapsulation_key(alg, key_data),
        1 => MLKem::import_decapsulation_key(alg, key_data),
        2 => MLKem::from_spki_der(key_data),
        3 => {
            let s = match as_utf8(key_data) {
                Ok(v) => v,
                Err(r) => return r,
            };
            MLKem::from_spki_pem(s)
        }
        4 => MLKem::from_pkcs8_der(key_data),
        5 => {
            let s = match as_utf8(key_data) {
                Ok(v) => v,
                Err(r) => return r,
            };
            MLKem::from_pkcs8_pem(s)
        }
        6 => {
            let s = match as_utf8(key_data) {
                Ok(v) => v,
                Err(r) => return r,
            };
            MLKem::from_pem(s)
        }
        _ => return RpcOutcome::fatal(&format!("未知の ML-KEM インポート形式です: {fmt}")),
    };
    let kem = match kem {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    if check_alg && kem.algorithm() != alg {
        return RpcOutcome::expected_error("ML-KEM アルゴリズム OID が期待値と一致しません");
    }

    match action {
        0 => {
            let ek = kem.export_encapsulation_key();
            let spki = kem.to_spki_der();
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&ek);
                w.write_bytes(&spki);
            })
        }
        1 => match kem.export_decapsulation_key() {
            Ok(dk) => RpcOutcome::ok_with(|w| w.write_bytes(&dk)),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        2 => match kem.export_private_seed() {
            Ok(seed) => RpcOutcome::ok_with(|w| w.write_bytes(&seed)),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        3 => match kem.to_pkcs8_der() {
            Ok(p8) => RpcOutcome::ok_with(|w| w.write_bytes(&p8)),
            Err(e) => RpcOutcome::expected_error(e.message()),
        },
        _ => RpcOutcome::fatal(&format!("未知の ML-KEM アクションです: {action}")),
    }
}

fn handle_produce_pkcs8_both(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seed = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let kem = match MLKem::import_private_seed(alg, seed) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match kem.to_pkcs8_both_der() {
        Ok(der) => RpcOutcome::ok_with(|w| w.write_bytes(&der)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_produce_encapsulate(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ek = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let kem = match MLKem::import_encapsulation_key(alg, ek) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match kem.encapsulate() {
        Ok((ct, ss)) => RpcOutcome::ok_with(|w| {
            w.write_bytes(&ct);
            w.write_bytes(&ss);
        }),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_produce_encapsulate_det(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ek = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let m = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let tamper_mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let kem = match MLKem::import_encapsulation_key(alg, ek) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let (mut ct, ss) = match kem.encapsulate_deterministic(m) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    match tamper_mode {
        0 => {}
        1 => {
            if let Some(b) = ct.get_mut(0) {
                *b ^= 0x01;
            }
        }
        2 => {
            let mid = ct.len() / 2;
            if let Some(b) = ct.get_mut(mid) {
                *b ^= 0x04;
            }
        }
        3 => {
            let last = ct.len().saturating_sub(1);
            if let Some(b) = ct.get_mut(last) {
                *b ^= 0x80;
            }
        }
        _ => return RpcOutcome::fatal(&format!("未知の改ざんモードです: {tamper_mode}")),
    }
    RpcOutcome::ok_with(|w| {
        w.write_bytes(&ct);
        w.write_bytes(&ss);
    })
}

fn handle_decapsulate_and_compare(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ct = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ref_ss = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let kem = match load_by_fmt(alg, key_fmt, key_data) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if kem.algorithm() != alg {
        return RpcOutcome::expected_error("ML-KEM アルゴリズム OID が期待値と一致しません");
    }
    match kem.decapsulate(ct) {
        Ok(dec_ss) => {
            let eq = fixed_time_eq(&dec_ss, ref_ss);
            RpcOutcome::ok_with(|w| {
                w.write_bytes(&dec_ss);
                w.write_bool(eq);
            })
        }
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_decapsulate_raw(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_fmt = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let key_data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let ct = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let kem = match load_by_fmt(alg, key_fmt, key_data) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if kem.algorithm() != alg {
        return RpcOutcome::expected_error("ML-KEM アルゴリズム OID が期待値と一致しません");
    }
    match kem.decapsulate(ct) {
        Ok(dec_ss) => RpcOutcome::ok_with(|w| w.write_bytes(&dec_ss)),
        Err(e) => RpcOutcome::expected_error(e.message()),
    }
}

fn handle_live_smoke(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let alg_code = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let alg = match parse_alg(alg_code) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let kem = match MLKem::generate_key(alg) {
        Ok(k) => k,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let ek = kem.export_encapsulation_key();
    let (ct, ss1) = match kem.encapsulate() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let ss2 = match kem.decapsulate(&ct) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(e.message()),
    };
    let ok = fixed_time_eq(&ss1, &ss2);
    RpcOutcome::ok_with(|w| {
        w.write_bool(ok);
        w.write_u32(ek.len() as u32);
        w.write_u32(ct.len() as u32);
        w.write_u32(ss1.len() as u32);
    })
}
