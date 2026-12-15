use dotrs::System::Text::{Encoding, GlyphStyle};

use crate::server::HandlerRegistry;

mod encoding_core;
mod kv_glob_width;
mod stream_rw;

/// フェーズ 2 ユニット `conf-13`（`System.Text`）のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    kv_glob_width::register(reg);
    encoding_core::register(reg);
    stream_rw::register(reg);
}

pub(crate) fn id_to_encoding(id: u8) -> Result<Encoding, alloc::string::String> {
    match id {
        0 => Ok(Encoding::Utf8),
        1 => Ok(Encoding::Utf8Bom),
        2 => Ok(Encoding::Utf16Le),
        3 => Ok(Encoding::Utf16Be),
        4 => Ok(Encoding::Utf32Le),
        5 => Ok(Encoding::Utf32Be),
        6 => Ok(Encoding::Ascii),
        7 => Ok(Encoding::Latin1),
        8 => Ok(Encoding::ShiftJis),
        9 => Ok(Encoding::EucJp),
        10 => Ok(Encoding::Iso2022Jp),
        11 => Ok(Encoding::Cp930),
        12 => Ok(Encoding::Cp939),
        _ => Err(alloc::format!("未知の Encoding ID です: {id}")),
    }
}

pub(crate) const fn encoding_to_id(enc: Encoding) -> u8 {
    match enc {
        Encoding::Utf8 => 0,
        Encoding::Utf8Bom => 1,
        Encoding::Utf16Le => 2,
        Encoding::Utf16Be => 3,
        Encoding::Utf32Le => 4,
        Encoding::Utf32Be => 5,
        Encoding::Ascii => 6,
        Encoding::Latin1 => 7,
        Encoding::ShiftJis => 8,
        Encoding::EucJp => 9,
        Encoding::Iso2022Jp => 10,
        Encoding::Cp930 => 11,
        Encoding::Cp939 => 12,
    }
}

pub(crate) fn id_to_glyph_style(id: u8) -> Result<GlyphStyle, alloc::string::String> {
    match id {
        0 => Ok(GlyphStyle::Standard),
        1 => Ok(GlyphStyle::PreferWindows31J),
        2 => Ok(GlyphStyle::PreferJisStandard),
        _ => Err(alloc::format!("未知の GlyphStyle ID です: {id}")),
    }
}
