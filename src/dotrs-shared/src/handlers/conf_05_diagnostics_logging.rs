mod part1_stopwatch_signal;
mod part2_process;
mod part2a_process_control;
mod part2b_process_encoding;
mod part3_logging;

use crate::server::HandlerRegistry;

/// フェーズ 2 ユニット `conf-05`（`System.Diagnostics` ＆ `System.Logging`）のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1_stopwatch_signal::register(reg);
    part2_process::register(reg);
    part2a_process_control::register(reg);
    part2b_process_encoding::register(reg);
    part3_logging::register(reg);
}
