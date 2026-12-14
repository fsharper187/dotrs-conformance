#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![windows_subsystem = "console"]

use dotrs_conformance_shared::run_server;

fn server_main() -> i32 {
    run_server("dotrs-glibc")
}

dotrs::entry!(server_main);
