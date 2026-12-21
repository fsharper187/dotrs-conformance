use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::{AsyncRead, Cursor, IoError, IoErrorKind, IoResult, Read};
use dotrs::System::Net::ServerSentEvents::{SseEvent, SseOptions, SseParser, SseReader};
use dotrs::System::Threading::block_on;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Net.ServerSentEvents.SseParser.ParseEvents",
        handle_sse_parser_parse_events,
    );
    reg.register(
        "System.Net.ServerSentEvents.SseReader.ReadEvents",
        handle_sse_reader_read_events,
    );
    reg.register(
        "System.Net.ServerSentEvents.SseParser.DotrsLimits",
        handle_sse_dotrs_limits,
    );
}

fn expected_io(err: &IoError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{err}"))
}

struct OneByteReader<'a> {
    cursor: Cursor<&'a [u8]>,
}

impl<'a> OneByteReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            cursor: Cursor::new(data),
        }
    }
}

impl Read for OneByteReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let Some(first) = buf.get_mut(0) else {
            return Ok(0);
        };
        self.cursor.read(core::slice::from_mut(first))
    }
}

impl AsyncRead for OneByteReader<'_> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let Some(first) = buf.get_mut(0) else {
            return Ok(0);
        };
        self.cursor.read_async(core::slice::from_mut(first)).await
    }
}

fn handle_sse_parser_parse_events(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let chunk_size = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let include_meta = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut parser = SseParser::new();
    let mut events: Vec<SseEvent> = Vec::new();

    if chunk_size == 0 {
        if let Err(e) = parser.push_bytes(input) {
            return expected_io(&e);
        }
        while let Some(ev) = parser.pop_event() {
            events.push(ev);
        }
    } else {
        let step = (chunk_size as usize).max(1);
        for chunk in input.chunks(step) {
            if let Err(e) = parser.push_bytes(chunk) {
                return expected_io(&e);
            }
            while let Some(ev) = parser.pop_event() {
                events.push(ev);
            }
        }
    }

    if let Err(e) = parser.finish() {
        return expected_io(&e);
    }
    while let Some(ev) = parser.pop_event() {
        events.push(ev);
    }

    let count = u32::try_from(events.len()).unwrap_or(u32::MAX);
    let last_id = parser.last_event_id().map(ToString::to_string);
    let reconn_ms = parser
        .reconnection_time()
        .and_then(|d| i64::try_from(d.as_millis()).ok());

    RpcOutcome::ok_with(|w| {
        w.write_u32(count);
        for ev in &events {
            w.write_str(ev.event_type());
            w.write_str(ev.data());
            if include_meta {
                let ev_id = ev.last_event_id().map(ToString::to_string);
                let retry_ms = ev.retry().and_then(|d| i64::try_from(d.as_millis()).ok());
                w.write_option(ev_id.as_ref(), |pw, s| pw.write_str(s));
                w.write_option(retry_ms.as_ref(), |pw, v| pw.write_i64(*v));
            }
        }
        if include_meta {
            w.write_option(last_id.as_ref(), |pw, s| pw.write_str(s));
            w.write_option(reconn_ms.as_ref(), |pw, v| pw.write_i64(*v));
        }
    })
}

fn handle_sse_reader_read_events(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let is_async = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let one_byte_read = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut events: Vec<(String, String)> = Vec::new();
    let eof_idempotent: bool;

    if is_async {
        let res = block_on(async {
            if one_byte_read {
                let mut sse = SseReader::new(OneByteReader::new(input));
                while let Some(ev) = sse.next_event_async().await? {
                    events.push((String::from(ev.event_type()), String::from(ev.data())));
                }
                let e1 = sse.next_event_async().await?.is_none();
                let e2 = sse.next_event_async().await?.is_none();
                Ok::<bool, IoError>(e1 && e2)
            } else {
                let mut sse = SseReader::new(Cursor::new(input));
                while let Some(ev) = sse.next_event_async().await? {
                    events.push((String::from(ev.event_type()), String::from(ev.data())));
                }
                let e1 = sse.next_event_async().await?.is_none();
                let e2 = sse.next_event_async().await?.is_none();
                Ok::<bool, IoError>(e1 && e2)
            }
        });
        match res {
            Ok(v) => eof_idempotent = v,
            Err(e) => return expected_io(&e),
        }
    } else if one_byte_read {
        let mut sse = SseReader::new(OneByteReader::new(input));
        loop {
            match sse.next_event() {
                Ok(Some(ev)) => {
                    events.push((String::from(ev.event_type()), String::from(ev.data())));
                }
                Ok(None) => break,
                Err(e) => return expected_io(&e),
            }
        }
        let e1 = matches!(sse.next_event(), Ok(None));
        let e2 = matches!(sse.next_event(), Ok(None));
        eof_idempotent = e1 && e2;
    } else {
        let mut sse = SseReader::new(Cursor::new(input));
        loop {
            match sse.next_event() {
                Ok(Some(ev)) => {
                    events.push((String::from(ev.event_type()), String::from(ev.data())));
                }
                Ok(None) => break,
                Err(e) => return expected_io(&e),
            }
        }
        let e1 = matches!(sse.next_event(), Ok(None));
        let e2 = matches!(sse.next_event(), Ok(None));
        eof_idempotent = e1 && e2;
    }

    let count = u32::try_from(events.len()).unwrap_or(u32::MAX);
    RpcOutcome::ok_with(|w| {
        w.write_u32(count);
        for (ev_type, data) in &events {
            w.write_str(ev_type);
            w.write_str(data);
        }
        w.write_bool(eof_idempotent);
    })
}

fn handle_sse_dotrs_limits(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let subcase = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match subcase {
        0 => {
            let opts = SseOptions::new().with_max_line_bytes(16);
            let mut parser = SseParser::with_options(opts);
            match parser.push_bytes(b"data: 12345678901\n\n") {
                Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(e) if e.kind() == IoErrorKind::InvalidData => expected_io(&e),
                Err(e) => RpcOutcome::fatal(&format!("想定外のエラー種別: {e}")),
            }
        }
        1 => {
            let opts = SseOptions::new().with_max_event_data_bytes(10);
            let mut parser = SseParser::with_options(opts);
            match parser.push_bytes(b"data: 123456\ndata: 7890\n\n") {
                Ok(()) => RpcOutcome::ok_with(|w| w.write_bool(true)),
                Err(e) if e.kind() == IoErrorKind::InvalidData => expected_io(&e),
                Err(e) => RpcOutcome::fatal(&format!("想定外のエラー種別: {e}")),
            }
        }
        2 => {
            let opts_line = SseOptions::new().with_max_line_bytes(16);
            let mut p1 = SseParser::with_options(opts_line);
            let line_ok = p1.push_bytes(b"data: 1234567890\n\n").is_ok()
                && p1.finish().is_ok()
                && p1
                    .pop_event()
                    .map(|e| e.data() == "1234567890")
                    .unwrap_or(false);

            let opts_data = SseOptions::new().with_max_event_data_bytes(10);
            let mut p2 = SseParser::with_options(opts_data);
            let data_ok = p2.push_bytes(b"data: 12345\ndata: 6789\n\n").is_ok()
                && p2.finish().is_ok()
                && p2
                    .pop_event()
                    .map(|e| e.data() == "12345\n6789")
                    .unwrap_or(false);

            RpcOutcome::ok_with(|w| w.write_bool(line_ok && data_ok))
        }
        3 => {
            let raw = b"id: 77\nretry: 1200\ndata: ok\n\n";
            let opts = SseOptions::new()
                .with_max_line_bytes(1024)
                .with_max_event_data_bytes(4096);
            let mut sse = SseReader::with_options(Cursor::new(raw.as_slice()), opts);
            let ev_ok = match sse.next_event() {
                Ok(Some(ev)) => ev.data() == "ok" && ev.last_event_id() == Some("77"),
                _ => false,
            };
            let eof_ok = matches!(sse.next_event(), Ok(None));
            let parser_ok = sse.parser().last_event_id() == Some("77")
                && sse.parser().reconnection_time().map(|d| d.as_millis()) == Some(1200);
            let pos = sse.into_inner().position();
            let pos_ok = pos == raw.len() as u64;
            RpcOutcome::ok_with(|w| w.write_bool(ev_ok && eof_ok && parser_ok && pos_ok))
        }
        _ => RpcOutcome::expected_error("未知のサブケース"),
    }
}
