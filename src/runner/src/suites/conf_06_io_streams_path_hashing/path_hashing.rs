use alloc::vec::Vec;

use crate::engine::{CompareMode, SuiteRegistry};

use super::verifiers_path_hash as verifiers;

/// `System.IO`（パス関連）および `System.IO.Hashing` 適合テストスイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    // =========================================================================
    // Path / PathBuf / PathComponent / AsPath / MAIN_SEPARATOR
    // =========================================================================
    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.MainSeparator",
        "main_separator_os_specific",
        CompareMode::OsSpecific,
        "MAIN_SEPARATOR (Win '\\' vs Linux '/')",
        |_| {},
        verifiers::verify_path_main_separator,
    );

    reg.add(
        "System.IO",
        "System.IO.Path.FileNameExact",
        "file_name_unix_like",
        CompareMode::Exact,
        "\"/var/log/app.log\" の file_name",
        |w| w.write_str("/var/log/app.log"),
    );

    reg.add(
        "System.IO",
        "System.IO.Path.FileNameExact",
        "file_name_utf8_multibyte",
        CompareMode::Exact,
        "日本語マルチバイトファイル名の file_name",
        |w| w.write_str("設定フォルダ/構成ファイル.toml"),
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.FileNameTrailingSep",
        "file_name_trailing_separator_removed",
        CompareMode::Changed,
        "\"/var/log/\" 末尾区切り除去 vs .NET 空文字",
        |w| w.write_str("/var/log/"),
        verifiers::verify_path_file_name_trailing_sep,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.FileNameTrailingSep",
        "file_name_root_and_empty",
        CompareMode::Changed,
        "ルートパス \"/\" の file_name=None vs .NET 空文字",
        |w| w.write_str("/"),
        verifiers::verify_path_file_name_root_empty,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.StemAndExtension",
        "dotfile_gitignore_safe_stem",
        CompareMode::Changed,
        "\".gitignore\" の file_stem=\".gitignore\", extension=None",
        |w| w.write_str(".gitignore"),
        verifiers::verify_stem_ext_gitignore,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.StemAndExtension",
        "multi_dot_archive_tar_gz",
        CompareMode::Changed,
        "\"archive.tar.gz\" の file_stem=\"archive.tar\", extension=\"gz\" (先頭'.'なし)",
        |w| w.write_str("archive.tar.gz"),
        verifiers::verify_stem_ext_tar_gz,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.StemAndExtension",
        "trailing_dot_filename",
        CompareMode::Changed,
        "\"file.\" の file_stem=\"file\", extension=None",
        |w| w.write_str("file."),
        verifiers::verify_stem_ext_trailing_dot,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.IsAbsolute",
        "drive_relative_not_absolute",
        CompareMode::Changed,
        "\"D:rel.txt\" の is_absolute=false vs .NET IsPathRooted=true",
        |w| w.write_str("D:rel.txt"),
        verifiers::verify_is_absolute_drive_rel,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.IsAbsolute",
        "posix_root_cross_platform_absolute",
        CompareMode::Changed,
        "\"/var/log\" のクロスプラットフォーム絶対パス判定",
        |w| w.write_str("/var/log"),
        verifiers::verify_is_absolute_posix_root,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.StartsWithEndsWith",
        "starts_with_component_boundary_var_app2",
        CompareMode::Changed,
        "\"/var/app2/sub\".starts_with(\"/var/app\") == false (コンポーネント境界)",
        |w| {
            w.write_str("/var/app2/sub");
            w.write_str("/var/app");
            w.write_str("other");
        },
        verifiers::verify_starts_ends_component_boundary,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.StartsWithEndsWith",
        "ends_with_component_boundary_xc_txt",
        CompareMode::Changed,
        "\"/a/b/xc.txt\".ends_with(\"c.txt\") == false (コンポーネント境界)",
        |w| {
            w.write_str("/a/b/xc.txt");
            w.write_str("/other");
            w.write_str("c.txt");
        },
        verifiers::verify_ends_with_boundary_diff,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.StartsWithEndsWith",
        "starts_with_win_drive_case_insensitive_and_slash",
        CompareMode::Changed,
        "\"D:\\\\Dev\\\\App\\\\main.rs\".starts_with(\"d:/Dev/App\") == true",
        |w| {
            w.write_str("D:\\Dev\\App\\main.rs");
            w.write_str("d:/Dev/App");
            w.write_str("main.rs");
        },
        verifiers::verify_starts_with_win_case_slash,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.Join",
        "join_relative_segments_os_separator",
        CompareMode::OsSpecific,
        "\"var\" + \"log\" -> OS ごとの MAIN_SEPARATOR",
        |w| {
            w.write_str("var");
            w.write_str("log");
        },
        verifiers::verify_path_join_var_log,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.Join",
        "join_nested_os_specific",
        CompareMode::OsSpecific,
        "\"var\\\\log\" + \"app.log\" (OS別区切り確認)",
        |w| {
            w.write_str("var\\log");
            w.write_str("app.log");
        },
        verifiers::verify_path_join_nested,
    );

    reg.add(
        "System.IO",
        "System.IO.Path.Join",
        "join_absolute_child_overrides_base",
        CompareMode::Exact,
        "child が絶対パスの場合は base を置換",
        |w| {
            w.write_str("/var/log");
            w.write_str("/etc/app.conf");
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Path.WithExtension",
        "with_extension_replace_dot_csv",
        CompareMode::Exact,
        "\"report.xlsx\".with_extension(\".csv\") -> \"report.csv\"",
        |w| {
            w.write_str("report.xlsx");
            w.write_str(".csv");
        },
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.WithExtension",
        "with_extension_empty_removes_ext",
        CompareMode::Changed,
        "\"report.xlsx\".with_extension(\"\") -> \"report\" vs .NET \"report.\"",
        |w| {
            w.write_str("report.xlsx");
            w.write_str("");
        },
        verifiers::verify_with_extension_empty_removal,
    );

    reg.add(
        "System.IO",
        "System.IO.Path.RelativeTo",
        "relative_to_same_path_dot",
        CompareMode::Exact,
        "同一パスの relative_to -> \".\"",
        |w| {
            w.write_str("/a/b");
            w.write_str("/a/b");
        },
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.RelativeTo",
        "relative_to_sibling_os_specific",
        CompareMode::OsSpecific,
        "\"/a/b/c.txt\".relative_to(\"/a/d/e\") -> OS別相対パス",
        |w| {
            w.write_str("/a/b/c.txt");
            w.write_str("/a/d/e");
        },
        verifiers::verify_relative_to_os_specific,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.RelativeTo",
        "relative_to_different_drives_none",
        CompareMode::Changed,
        "異ドライブ \"D:\\\\a\" vs \"E:\\\\a\" -> None vs .NET \"D:\\\\a\"",
        |w| {
            w.write_str("D:\\a");
            w.write_str("E:\\a");
        },
        verifiers::verify_relative_to_different_drive_none,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.Normalize",
        "normalize_drive_dots_os_specific",
        CompareMode::OsSpecific,
        "\"C:\\\\a\\\\.\\\\b\\\\..\\\\c\" の論理正規化 (Win '\\' vs Linux '/')",
        |w| w.write_str("C:\\a\\.\\b\\..\\c"),
        verifiers::verify_path_normalize_os_specific,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.DotrsComponents",
        "components_win_drive_mixed_separators",
        CompareMode::DotrsOnly,
        "\"D:\\\\a//./b\\\\..\\\\file.txt\" の components/strip_prefix/parent/normalize",
        |w| {
            w.write_str("D:\\a//./b\\..\\file.txt");
            w.write_str("D:/a");
        },
        verifiers::verify_dotrs_components_win_mixed,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.DotrsComponents",
        "components_unc_path",
        CompareMode::DotrsOnly,
        "UNC パス \"\\\\\\\\srv\\\\share\\\\dir\\\\doc.md\" の components/strip_prefix/normalize",
        |w| {
            w.write_str("\\\\srv\\share\\dir\\doc.md");
            w.write_str("\\\\srv\\share\\");
        },
        verifiers::verify_dotrs_components_unc,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.DotrsComponents",
        "components_leading_curdir_and_parentdir",
        CompareMode::DotrsOnly,
        "\"./a/../../b/.\" の components/normalize 境界",
        |w| {
            w.write_str("./a/../../b/.");
            w.write_str("./a");
        },
        verifiers::verify_dotrs_components_cur_parent,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.DotrsPathBufAndAsPath",
        "path_buf_push_pop_set_extension_and_as_path",
        CompareMode::DotrsOnly,
        "PathBuf::{new,push,pop,set_extension,join,with_extension,into_string} ＆ AsPath 多態",
        |_| {},
        verifiers::verify_dotrs_path_buf_and_as_path,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Path.DotrsFsQueries",
        "path_exists_is_file_is_dir_canonicalize_temp_dir",
        CompareMode::DotrsOnly,
        "TempDirectory 隔離環境での exists/is_file/is_dir/canonicalize/temp_dir",
        |_| {},
        verifiers::verify_dotrs_fs_queries,
    );

    // =========================================================================
    // System.IO.Hashing::Crc32
    // =========================================================================
    reg.add_with_verifier(
        "System.IO.Hashing",
        "System.IO.Hashing.Crc32.Compute",
        "crc32_ieee802_3_empty",
        CompareMode::DotrsOnly,
        "空入力 -> 0x0000_0000",
        |w| {
            w.write_bytes(&[]);
            w.write_u32(1);
            w.write_u32(0);
            w.write_bytes(b"reset_noise");
        },
        verifiers::verify_crc32_empty,
    );

    reg.add_with_verifier(
        "System.IO.Hashing",
        "System.IO.Hashing.Crc32.Compute",
        "crc32_ieee802_3_123456789",
        CompareMode::DotrsOnly,
        "\"123456789\" -> 0xCBF4_3926 (1Bチャンク, with_initial, reset)",
        |w| {
            w.write_bytes(b"123456789");
            w.write_u32(1);
            w.write_u32(4);
            w.write_bytes(b"before_reset");
        },
        verifiers::verify_crc32_123456789,
    );

    reg.add_with_verifier(
        "System.IO.Hashing",
        "System.IO.Hashing.Crc32.Compute",
        "crc32_utf8_multibyte_and_large_chunk",
        CompareMode::DotrsOnly,
        "日本語UTF-8＋1024Bチャンク分割・with_initial・reset 一致",
        |w| {
            let mut payload = Vec::from("日本語CRC32適合テスト🚀".as_bytes());
            for idx in 0usize..1000usize {
                payload.push(((idx.wrapping_mul(29)) & 0xFF) as u8);
            }
            w.write_bytes(&payload);
            w.write_u32(7);
            w.write_u32(313);
            w.write_bytes(b"noise_payload");
        },
        verifiers::verify_crc32_consistency,
    );

    // =========================================================================
    // System.IO.Hashing::XxHash64
    // =========================================================================
    reg.add_with_verifier(
        "System.IO.Hashing",
        "System.IO.Hashing.XxHash64.Compute",
        "xxhash64_empty_zero_and_golden_ratio_seed",
        CompareMode::DotrsOnly,
        "b\"\" seed=0 -> 0xEF46_DB37_51D8_E999 / seed=0x9E37_79B1 -> 0xAC75_FDA2_929B_17EF",
        |w| {
            w.write_bytes(&[]);
            w.write_u64(0x9E37_79B1);
            w.write_u32(1);
            w.write_u64(0xCAFE_BABE);
        },
        verifiers::verify_xxhash64_empty_seeded,
    );

    reg.add_with_verifier(
        "System.IO.Hashing",
        "System.IO.Hashing.XxHash64.Compute",
        "xxhash64_abc_official_vector",
        CompareMode::DotrsOnly,
        "b\"abc\" seed=0 -> 0x44BC_2CF5_AD77_0999",
        |w| {
            w.write_bytes(b"abc");
            w.write_u64(0);
            w.write_u32(1);
            w.write_u64(42);
        },
        verifiers::verify_xxhash64_abc,
    );

    reg.add_with_verifier(
        "System.IO.Hashing",
        "System.IO.Hashing.XxHash64.Compute",
        "xxhash64_hello_world_official_vector",
        CompareMode::DotrsOnly,
        "b\"hello world\" seed=0 -> 0x45AB_6734_B21E_6968",
        |w| {
            w.write_bytes(b"hello world");
            w.write_u64(0);
            w.write_u32(3);
            w.write_u64(0x1234_5678_9ABC_DEF0);
        },
        verifiers::verify_xxhash64_hello_world,
    );

    reg.add_with_verifier(
        "System.IO.Hashing",
        "System.IO.Hashing.XxHash64.Compute",
        "xxhash64_quick_brown_fox_43_bytes",
        CompareMode::DotrsOnly,
        "43B (32Bストライプ超) -> 0x0B24_2D36_1FDA_71BC",
        |w| {
            w.write_bytes(b"The quick brown fox jumps over the lazy dog");
            w.write_u64(0);
            w.write_u32(7);
            w.write_u64(0xDEAD_BEEF_CAFE_BABE);
        },
        verifiers::verify_xxhash64_fox,
    );

    reg.add_with_verifier(
        "System.IO.Hashing",
        "System.IO.Hashing.XxHash64.Compute",
        "xxhash64_stripe_31_32_33_and_128_bytes_seeded",
        CompareMode::DotrsOnly,
        "128B (4×32Bストライプ) 非ゼロシード＋7B分割＋reset_with_seed",
        |w| {
            let mut payload = Vec::with_capacity(128);
            for i in 0usize..128usize {
                payload.push(((i.wrapping_mul(37)).wrapping_add(11) & 0xFF) as u8);
            }
            w.write_bytes(&payload);
            w.write_u64(0xCAFE_BABE_1234_5678);
            w.write_u32(7);
            w.write_u64(0x0102_0304_0506_0708);
        },
        verifiers::verify_xxhash64_consistency,
    );
}
