use alloc::format;
use alloc::string::{String, ToString};
use dotrs::System::Environment;
use dotrs::System::IO::{File, Path, PathBuf};

/// `runner` のコマンドライン設定です。
#[derive(Clone, Debug)]
pub struct RunnerConfig {
    pub jobs: usize,
    pub output_path: String,
    pub filter: Option<String>,
    pub skip_build: bool,
    pub show_help: bool,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            jobs: 16,
            output_path: String::from("results/conformance-report.md"),
            filter: None,
            skip_build: false,
            show_help: false,
        }
    }
}

/// コマンドライン引数を解析します。
pub fn parse_args() -> Result<RunnerConfig, String> {
    let args = Environment::args();
    parse_args_slice(&args)
}

/// 引数スライスから `RunnerConfig` を解析します。
pub fn parse_args_slice(args: &[String]) -> Result<RunnerConfig, String> {
    let mut cfg = RunnerConfig::default();
    let mut i = 1usize;

    while i < args.len() {
        let Some(arg) = args.get(i) else {
            break;
        };
        if arg == "--help" || arg == "-h" {
            cfg.show_help = true;
            return Ok(cfg);
        } else if arg == "--skip-build" {
            cfg.skip_build = true;
        } else if arg == "--jobs" || arg == "-j" {
            i = i.saturating_add(1);
            let val = args
                .get(i)
                .ok_or_else(|| String::from("--jobs / -j の後に並列数が必要です"))?;
            cfg.jobs = parse_jobs(val)?;
        } else if let Some(val) = arg.strip_prefix("--jobs=") {
            cfg.jobs = parse_jobs(val)?;
        } else if let Some(val) = arg.strip_prefix("-j=") {
            cfg.jobs = parse_jobs(val)?;
        } else if arg == "--output" || arg == "-o" {
            i = i.saturating_add(1);
            let val = args
                .get(i)
                .ok_or_else(|| String::from("--output / -o の後にパスが必要です"))?;
            if val.is_empty() {
                return Err(String::from("--output に空文字列は指定できません"));
            }
            cfg.output_path = val.clone();
        } else if let Some(val) = arg.strip_prefix("--output=") {
            if val.is_empty() {
                return Err(String::from("--output= に空文字列は指定できません"));
            }
            cfg.output_path = val.to_string();
        } else if arg == "--filter" || arg == "-f" {
            i = i.saturating_add(1);
            let val = args
                .get(i)
                .ok_or_else(|| String::from("--filter / -f の後に文字列が必要です"))?;
            if !val.is_empty() {
                cfg.filter = Some(val.clone());
            }
        } else if let Some(val) = arg.strip_prefix("--filter=") {
            if !val.is_empty() {
                cfg.filter = Some(val.to_string());
            }
        } else {
            return Err(format!("不明なオプションです: {arg}"));
        }

        i = i.saturating_add(1);
    }

    Ok(cfg)
}

fn parse_jobs(raw: &str) -> Result<usize, String> {
    let n: usize = raw
        .parse()
        .map_err(|_| format!("--jobs に正の整数を指定してください: {raw}"))?;
    if n == 0 || n > 256 {
        return Err(format!("--jobs は 1〜256 の範囲で指定してください: {n}"));
    }
    Ok(n)
}

/// ヘルプ文字列を返します。
pub const fn help_text() -> &'static str {
    "使い方: cargo conformance [オプション]\n\n\
オプション:\n\
  -j, --jobs <N>      同時並列テスト実行数（既定: 16、範囲: 1〜256）\n\
  -o, --output <PATH> 完了後に書き出すレポートパス（既定: results/conformance-report.md）\n\
  -f, --filter <TEXT> 名前空間または API 名の部分一致フィルタ\n\
      --skip-build    4 環境サーバーの事前ビルドを省略\n\
  -h, --help          このヘルプを表示\n"
}

/// `dotrs-conformance` リポジトリルートをカレントディレクトリまたは実行ファイル親階層から検出します。
pub fn detect_repo_root() -> Result<PathBuf, String> {
    if let Ok(cwd) = Environment::current_dir() {
        if let Some(found) = search_ancestors(&cwd) {
            return Ok(found);
        }
    }
    if let Ok(exe) = Environment::current_exe() {
        if let Some(found) = search_ancestors(&exe) {
            return Ok(found);
        }
    }
    Err(String::from(
        "リポジトリルート（src/csharp/DotrsConformanceOriginal.csproj を含む階層）が見つかりませんでした",
    ))
}

fn search_ancestors(start: &PathBuf) -> Option<PathBuf> {
    let mut cur: Option<Path<'_>> = Some(start.as_path());
    for _ in 0..8 {
        let p = cur?;
        let marker = p
            .join("src")
            .join("csharp")
            .join("DotrsConformanceOriginal.csproj");
        if File::exists(&marker) {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

/// 指定された出力パスを絶対パスへ解決します。
pub fn resolve_output_path(repo_root: &PathBuf, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        repo_root.join(raw)
    }
}
