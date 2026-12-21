use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::IO::Hashing::Crc32;
use dotrs_conformance_shared::PayloadWriter;

/// 反復テキストを生成します。
pub fn make_repetitive_text(target_len: usize) -> Vec<u8> {
    let unit = b"dotrs-compression conformance test payload 0123456789 ABCDEFGHIJ \r\n";
    let mut out = Vec::with_capacity(target_len);
    while out.len() < target_len {
        let rem = target_len.saturating_sub(out.len());
        let take = rem.min(unit.len());
        if let Some(slice) = unit.get(..take) {
            out.extend_from_slice(slice);
        }
    }
    out
}

/// 構造化 JSON テキストを生成します。
pub fn make_structured_json(record_count: usize) -> Vec<u8> {
    let mut s = String::from("{\"service\":\"dotrs-compression\",\"version\":1,\"items\":[");
    for i in 0..record_count {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"id\":{i},\"name\":\"報告書_項目_{i:03}\",\"status\":\"active\",\"amount\":{},\"tags\":[\"rust\",\"no_std\",\"dotnet11\"]}}",
            i.saturating_mul(1250)
        ));
    }
    s.push_str("]}");
    s.into_bytes()
}

/// FastCover 辞書学習用の類似 JSON サンプル群を生成します。
pub fn make_json_dict_samples(count: usize) -> Vec<Vec<u8>> {
    let regions = ["tokyo", "osaka", "nagoya", "fukuoka", "sapporo"];
    let statuses = ["accepted", "processing", "completed", "archived"];
    let mut samples = Vec::with_capacity(count);
    for i in 0..count {
        let region = regions.get(i % regions.len()).copied().unwrap_or("tokyo");
        let status = statuses
            .get(i % statuses.len())
            .copied()
            .unwrap_or("accepted");
        let text = format!(
            "{{\"schema\":\"order.v2\",\"tenant\":\"acme-jp\",\"region\":\"{region}\",\"order_id\":\"ORD-2026-{i:06}\",\"status\":\"{status}\",\"currency\":\"JPY\",\"total\":{},\"note\":\"通常配送リクエスト\"}}",
            1000usize.saturating_add(i.saturating_mul(37))
        );
        samples.push(text.into_bytes());
    }
    samples
}

/// 決定論的な疑似乱数（xorshift64）高エントロピーバイト列を生成します。
pub fn make_pseudo_random(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.push((seed & 0xFF) as u8);
    }
    out
}

/// `write_bytes` で包んだ期待応答ペイロードを構築します。
pub fn expected_bytes_payload(data: &[u8]) -> Vec<u8> {
    let mut w = PayloadWriter::new();
    w.write_bytes(data);
    w.into_vec()
}

/// バイト配列中の指定オフセットを 1 ビット反転したコピーを返します。
pub fn flip_bit(data: &[u8], offset: usize, mask: u8) -> Vec<u8> {
    let mut copy = data.to_vec();
    if let Some(b) = copy.get_mut(offset) {
        *b ^= mask;
    }
    copy
}

/// 手組み単一エントリ Stored ZIP（フラグ・Host OS・生ファイル名・Extra Field を自由指定可能）を生成します。
pub struct RawZipEntrySpec<'a> {
    pub raw_name: &'a [u8],
    pub flags: u16,
    pub host_os: u8,
    pub extra: &'a [u8],
    pub data: &'a [u8],
    pub corrupt_crc: bool,
}

pub fn build_raw_stored_zip(entries: &[RawZipEntrySpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for e in entries {
        let lfh_off = u32::try_from(out.len()).unwrap_or(0);
        let real_crc = Crc32::hash_to_u32(e.data);
        let crc = if e.corrupt_crc {
            real_crc ^ 0x0001
        } else {
            real_crc
        };
        let size = u32::try_from(e.data.len()).unwrap_or(0);
        let name_len = u16::try_from(e.raw_name.len()).unwrap_or(0);
        let extra_len = u16::try_from(e.extra.len()).unwrap_or(0);

        // Local File Header
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&e.flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // Stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&extra_len.to_le_bytes());
        out.extend_from_slice(e.raw_name);
        out.extend_from_slice(e.extra);
        out.extend_from_slice(e.data);

        // Central Directory Header
        let ver_made = (u16::from(e.host_os) << 8) | 20u16;
        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&ver_made.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&e.flags.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0x5421u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&extra_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attr
        cd.extend_from_slice(&lfh_off.to_le_bytes());
        cd.extend_from_slice(e.raw_name);
        cd.extend_from_slice(e.extra);
    }

    let cd_offset = u32::try_from(out.len()).unwrap_or(0);
    let cd_size = u32::try_from(cd.len()).unwrap_or(0);
    let count = u16::try_from(entries.len()).unwrap_or(0);
    out.extend_from_slice(&cd);

    // EOCD
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Info-ZIP `0x7075` Unicode Path Extra Field を構築します。
pub fn build_x7075_field(crc32: u32, utf8_name: &str) -> Vec<u8> {
    let nb = utf8_name.as_bytes();
    let data_len = u16::try_from(5usize.saturating_add(nb.len())).unwrap_or(0);
    let mut out = Vec::with_capacity(4usize.saturating_add(data_len as usize));
    out.extend_from_slice(&0x7075u16.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.push(1); // version
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(nb);
    out
}

/// 手組み 512 バイト USTAR ヘッダを作成し、任意データブロックと終端 1024B ゼロを付与します。
pub fn build_raw_ustar_entry_block(
    raw_name: &[u8],
    typeflag: u8,
    link_name: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    copy_into(&mut hdr, 0, raw_name, 100);
    copy_into(&mut hdr, 100, b"0000644\0", 8);
    copy_into(&mut hdr, 108, b"0001750\0", 8);
    copy_into(&mut hdr, 116, b"0001750\0", 8);
    let size_oct = format!("{:011o}\0", data.len());
    copy_into(&mut hdr, 124, size_oct.as_bytes(), 12);
    copy_into(&mut hdr, 136, b"14500000000\0", 12);
    copy_into(&mut hdr, 148, b"        ", 8);
    if let Some(tf) = hdr.get_mut(156) {
        *tf = typeflag;
    }
    copy_into(&mut hdr, 157, link_name, 100);
    copy_into(&mut hdr, 257, b"ustar\0", 6);
    copy_into(&mut hdr, 263, b"00", 2);

    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let sum_oct = format!("{sum:06o}\0 ");
    copy_into(&mut hdr, 148, sum_oct.as_bytes(), 8);

    let mut out = Vec::new();
    out.extend_from_slice(&hdr);
    if (typeflag == b'0' || typeflag == b'x') && !data.is_empty() {
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len().saturating_add(512 - rem), 0);
        }
    }
    out
}

/// 手組み PAX 拡張レコードブロック（typeflag = 'x'）＋後続本体ヘッダを生成します。
pub fn build_raw_pax_with_attr(
    attr_key: &str,
    attr_val: &str,
    raw_name: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let body_part = format!(" {attr_key}={attr_val}\n");
    let mut total_len = body_part.len().saturating_add(2);
    loop {
        let candidate = format!("{total_len}{body_part}");
        if candidate.len() == total_len {
            let mut out =
                build_raw_ustar_entry_block(b"PaxHeaders/entry", b'x', &[], candidate.as_bytes());
            out.extend_from_slice(&build_raw_ustar_entry_block(raw_name, b'0', &[], data));
            out.resize(out.len().saturating_add(1024), 0);
            return out;
        }
        total_len = candidate.len();
    }
}

/// 終端 1024 バイトゼロを付与して TAR バイト列を完了させます。
pub fn finish_raw_tar(mut blocks: Vec<u8>) -> Vec<u8> {
    blocks.resize(blocks.len().saturating_add(1024), 0);
    blocks
}

fn copy_into(dst: &mut [u8], offset: usize, src: &[u8], max_len: usize) {
    let take = src.len().min(max_len);
    let end = offset.saturating_add(take);
    if let (Some(d), Some(s)) = (dst.get_mut(offset..end), src.get(..take)) {
        d.copy_from_slice(s);
    }
}
