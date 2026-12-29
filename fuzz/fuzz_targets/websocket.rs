#![no_main]
//! Fuzz the HTTP and WebSocket parsers of the RD Gateway's bytes (#613). Sibling of
//! `feed_never_panics_and_does_not_depend_on_the_split` and
//! `parse_upgrade_response_never_panics` in `justrdp_tokio::websocket`, and of
//! `a_body_reads_the_same_however_it_is_split` and `parse_out_response_never_panics` in
//! `justrdp_tokio::two_connections` (#825).
//!
//! `parse_upgrade_response` reads the HTTP answer to the upgrade request, and
//! `parse_unauthorized` a 401 among them, whose challenge `base64_decode` reads.
//! `FrameDecoder::feed` reads frame headers with 7-bit, 16-bit and 64-bit lengths and tracks fragmentation; whatever
//! it reads from the input whole it must read from the same input in pieces. `BodyDecoder::feed` reads
//! the body of the 200 a gateway without WebSocket answers with, held to the same rule.
//! `HttpCookies::collect` reads the cookies a response sets, which go out in one `Cookie` header:
//! sibling of `cookies_never_panic_and_stay_one_header` in `justrdp_tokio::gateway_http`.

use justrdp_tokio::fuzzing::{
    base64_decode, parse_in_response, parse_out_response, parse_unauthorized,
    parse_upgrade_response, ChunkError, Control, FrameDecoder, FrameError, HttpCookies,
};
use libfuzzer_sys::fuzz_target;

fn decode(input: &[u8], read_len: usize) -> Result<(Vec<u8>, Vec<Control>), FrameError> {
    let mut decoder = FrameDecoder::new();
    let mut data = Vec::new();
    let mut control = Vec::new();
    for read in input.chunks(read_len) {
        if let Err(error) = decoder.feed(read, &mut data, &mut control) {
            // A refused stream stays refused, whatever follows.
            assert_eq!(decoder.feed(input, &mut data, &mut control), Err(error));
            return Err(error);
        }
    }
    Ok((data, control))
}

const CHUNKED_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

fn body(input: &[u8], read_len: usize) -> Result<(Vec<u8>, bool), ChunkError> {
    let (_, mut decoder) = parse_out_response(CHUNKED_RESPONSE).expect("a 200 with a body");
    let mut data = Vec::new();
    let mut ended = false;
    for read in input.chunks(read_len) {
        match decoder.feed(read, &mut data) {
            Ok(now) => ended = now,
            Err(error) => {
                assert_eq!(decoder.feed(input, &mut data), Err(error));
                return Err(error);
            }
        }
    }
    assert!(data.len() <= input.len());
    Ok((data, ended))
}

fn cookies(data: &[u8]) {
    let response = [b"HTTP/1.1 200 OK\r\nSet-Cookie: ", data, b"\r\n\r\n"].concat();
    let mut cookies = HttpCookies::default();
    cookies.collect(&response);
    let mut header = Vec::new();
    cookies.write_header(&mut header);
    if let Some(line) = header.strip_suffix(b"\r\n") {
        assert!(line.starts_with(b"Cookie: "));
        assert!(!line.iter().any(|b| b.is_ascii_control() && *b != b'\t'));
    } else {
        assert!(header.is_empty());
    }
    cookies.collect(&response);
    let mut again = Vec::new();
    cookies.write_header(&mut again);
    assert_eq!(again, header);
}

fuzz_target!(|data: &[u8]| {
    cookies(data);
    if let Ok(Some(header_len)) = parse_upgrade_response(data, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") {
        assert!(header_len <= data.len());
    }
    if let Some(answer) = parse_unauthorized(data) {
        assert!(answer.header_len <= data.len());
        let _ = answer.challenge("NTLM").and_then(base64_decode);
    }

    if let Some((header_len, mut decoder)) = parse_out_response(data) {
        assert!(header_len <= data.len());
        assert_eq!(parse_in_response(data), Ok(Some(header_len)));
        let _ = decoder.feed(&data[header_len..], &mut Vec::new());
    }

    let Some((&read_len, frames)) = data.split_first() else {
        return;
    };
    let whole = decode(frames, frames.len().max(1));
    let split = decode(frames, usize::from(read_len) + 1);
    assert_eq!(whole, split);

    let whole = body(frames, frames.len().max(1));
    let split = body(frames, usize::from(read_len) + 1);
    assert_eq!(whole, split);
});
