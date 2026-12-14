#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

pub use crate::protocol::{
    MAX_BODY_LEN, PayloadReader, PayloadWriter, RpcOutcome, RpcStatus, build_request_frame,
    build_response_frame, parse_request_body, parse_response_body, read_frame_body,
    write_frame_all,
};
#[cfg(feature = "server")]
pub use crate::server::{HandlerFn, HandlerRegistry, run_server};

#[cfg(feature = "server")]
pub mod handlers;
pub mod protocol;
#[cfg(feature = "server")]
pub mod server;
