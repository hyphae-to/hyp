//! Opt-in framing for metadata summaries larger than one socket line.
//!
//! `responseChunks: true` permits `summary.chunk` frames (zero-based `index`, UTF-8
//! `data`, boolean `last`). Small replies retain their original wire format. Old
//! clients get a bounded error instead of an unreadable oversized line. New clients
//! also accept legacy single-line replies. Limits apply to both frames and assembly:
//! 1 MiB per NDJSON line, 32 KiB of decoded data per chunk, 4096 chunks and 64 MiB
//! per complete response/snapshot. Each watch snapshot restarts the chunk index.
//! Responses above the assembly limit fail with `response_too_large` even for new
//! clients; data is never truncated. TCP summaries still exclude privileged KV.

use crate::sock::{
    MAX_SOCKET_LINE_BYTES, SockError, read_bounded_line_async, read_bounded_line_sync,
    write_ndjson_line_async,
};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};

pub const MAX_SUMMARY_BYTES: usize = 64 * 1024 * 1024;
const CHUNK_BYTES: usize = 32 * 1024;
const MAX_CHUNKS: usize = 4096;

pub(crate) fn is_summary_request(packet: &Value) -> bool {
    matches!(
        packet["type"].as_str(),
        Some("session.summary" | "sessions.summary" | "inspect.watch")
    )
}

/// Advertise support only on summary requests; unrelated protocols stay unchanged.
pub fn summary_request(packet: &Value) -> Value {
    let mut packet = packet.clone();
    if is_summary_request(&packet) {
        packet["responseChunks"] = json!(true);
    }
    packet
}

// Stop serialization at the negotiated limit instead of allocating an unbounded
// serialized copy of a large in-memory snapshot.
struct SummaryBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for SummaryBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit - self.bytes.len() {
            return Err(io::Error::other("Summary response limit exceeded"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Returns false after a bounded size error, so a watcher can close cleanly.
pub async fn write_summary_async(
    writer: &mut (impl AsyncWrite + Unpin),
    packet: &Value,
    chunks: bool,
) -> Result<bool, SockError> {
    let limit = if chunks {
        MAX_SUMMARY_BYTES
    } else {
        MAX_SOCKET_LINE_BYTES
    };
    let mut buffer = SummaryBuffer {
        bytes: Vec::new(),
        limit,
    };
    let too_large = match serde_json::to_writer(&mut buffer, packet) {
        Ok(()) => false,
        Err(e) if e.is_io() => true,
        Err(e) => return Err(e.into()),
    };
    if too_large {
        let error = format!(
            "Summary exceeds {limit} byte response limit; use a session selector or upgrade the client/daemon for chunked summaries"
        );
        let packet = if packet["type"] == "inspect.snapshot" {
            json!({"type":"inspect.error", "code":"response_too_large", "error":error})
        } else {
            json!({"ok":false, "code":"response_too_large", "error":error})
        };
        write_ndjson_line_async(writer, &packet).await?;
        return Ok(false);
    }
    let data = String::from_utf8(buffer.bytes).map_err(|_| SockError::InvalidUtf8)?;
    if data.len() <= MAX_SOCKET_LINE_BYTES {
        writer.write_all(data.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
        return Ok(true);
    }
    let mut start = 0;
    let mut index = 0;
    while start < data.len() {
        let mut end = (start + CHUNK_BYTES).min(data.len());
        while !data.is_char_boundary(end) {
            end -= 1;
        }
        write_ndjson_line_async(
            writer,
            &json!({
                "type":"summary.chunk", "index":index, "data": &data[start..end],
                "last":end == data.len(),
            }),
        )
        .await?;
        start = end;
        index += 1;
    }
    Ok(true)
}

#[derive(Default)]
struct Assembly {
    data: String,
    index: usize,
}

impl Assembly {
    fn push(&mut self, line: String) -> Result<Option<String>, SockError> {
        let packet: Value = serde_json::from_str(&line)?;
        if packet["type"] != "summary.chunk" {
            if self.index != 0 {
                return Err(SockError::Protocol("Interrupted summary chunks".into()));
            }
            return Ok(Some(line));
        }
        let invalid = || SockError::Protocol("Invalid summary chunk sequence".into());
        let data = packet["data"].as_str().ok_or_else(invalid)?;
        let last = packet["last"].as_bool().ok_or_else(invalid)?;
        if packet["index"].as_u64() != Some(self.index as u64)
            || self.index >= MAX_CHUNKS
            || data.is_empty()
            || data.len() > CHUNK_BYTES
        {
            return Err(invalid());
        }
        if self.data.len() + data.len() > MAX_SUMMARY_BYTES {
            return Err(SockError::LineTooLarge {
                max: MAX_SUMMARY_BYTES,
            });
        }
        self.data.push_str(data);
        self.index += 1;
        if last {
            // Validate before exposing a completed snapshot to any consumer.
            let _: Value = serde_json::from_str(&self.data)?;
            Ok(Some(std::mem::take(&mut self.data)))
        } else {
            Ok(None)
        }
    }

    fn eof(&self) -> Result<Option<String>, SockError> {
        if self.index == 0 {
            Ok(None)
        } else {
            Err(SockError::Protocol("Truncated summary chunks".into()))
        }
    }
}

pub fn read_summary_sync(reader: &mut impl BufRead) -> Result<Option<String>, SockError> {
    let mut assembly = Assembly::default();
    loop {
        match read_bounded_line_sync(reader, MAX_SOCKET_LINE_BYTES)? {
            Some(line) => {
                if let Some(data) = assembly.push(line)? {
                    return Ok(Some(data));
                }
            }
            None => return assembly.eof(),
        }
    }
}

/// Keep this future alive across timeout checks: it owns partial frame/assembly state.
pub async fn read_summary_async(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> Result<Option<String>, SockError> {
    let mut assembly = Assembly::default();
    loop {
        match read_bounded_line_async(reader, MAX_SOCKET_LINE_BYTES).await? {
            Some(line) => {
                if let Some(data) = assembly.push(line)? {
                    return Ok(Some(data));
                }
            }
            None => return assembly.eof(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn oversized_unicode_summary_round_trips_in_bounded_frames_and_preserves_legacy() {
        let packet = json!({"ok":true, "result":{"value":"界\n\"\\".repeat(180_000)}});
        assert!(serde_json::to_vec(&packet).unwrap().len() > MAX_SOCKET_LINE_BYTES);
        let mut wire = Vec::new();
        assert!(write_summary_async(&mut wire, &packet, true).await.unwrap());
        for line in wire.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            assert!(line.len() <= MAX_SOCKET_LINE_BYTES);
        }
        let sync = read_summary_sync(&mut Cursor::new(&wire)).unwrap().unwrap();
        let asynchronous = read_summary_async(&mut Cursor::new(&wire))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sync, asynchronous);
        assert_eq!(serde_json::from_str::<Value>(&sync).unwrap(), packet);

        let mut legacy = Vec::new();
        assert!(
            !write_summary_async(&mut legacy, &packet, false)
                .await
                .unwrap()
        );
        let legacy: Value = serde_json::from_slice(&legacy).unwrap();
        assert_eq!(legacy["code"], "response_too_large");
        assert_eq!(legacy["ok"], false);

        for chunks in [true, false] {
            let small = json!({"ok":true,"result":{"session":null}});
            let mut wire = Vec::new();
            write_summary_async(&mut wire, &small, chunks)
                .await
                .unwrap();
            assert_eq!(wire, format!("{small}\n").as_bytes());
        }
    }

    #[tokio::test]
    async fn malformed_truncated_and_oversized_chunks_fail_closed_in_both_readers() {
        let chunk = |index, data, last| json!({"type":"summary.chunk","index":index,"data":data,"last":last});
        let cases = [
            vec![chunk(1, "{}", true)],
            vec![chunk(0, "{", false)],
            vec![chunk(0, "{", false), chunk(0, "}", true)],
            vec![chunk(0, "{", false), json!({"ok":true})],
            vec![chunk(0, "", true)],
            vec![chunk(0, "bad JSON", true)],
            vec![
                chunk(0, "{}", false),
                json!({"type":"summary.chunk","index":1,"data":" "}),
            ],
        ];
        for packets in cases {
            let wire = packets.iter().map(|p| format!("{p}\n")).collect::<String>();
            assert!(
                read_summary_sync(&mut Cursor::new(&wire)).is_err(),
                "{wire}"
            );
            assert!(
                read_summary_async(&mut Cursor::new(&wire)).await.is_err(),
                "{wire}"
            );
        }
        // Exercise assembly bounds without generating enormous test fixtures.
        let mut assembly = Assembly {
            data: "x".repeat(MAX_SUMMARY_BYTES),
            index: 1,
        };
        assert!(matches!(
            assembly.push(chunk(1, "x", true).to_string()),
            Err(SockError::LineTooLarge {
                max: MAX_SUMMARY_BYTES
            })
        ));
        let mut assembly = Assembly {
            data: String::new(),
            index: MAX_CHUNKS,
        };
        assert!(
            assembly
                .push(chunk(MAX_CHUNKS, "{}", true).to_string())
                .is_err()
        );
    }

    #[tokio::test]
    async fn serialization_limit_returns_one_error_without_partial_chunks() {
        let packet = json!({"ok":true, "result":{"value":"\n".repeat(MAX_SUMMARY_BYTES / 2)}});
        let mut wire = Vec::new();
        assert!(!write_summary_async(&mut wire, &packet, true).await.unwrap());
        let response: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(response["code"], "response_too_large");
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains(&MAX_SUMMARY_BYTES.to_string())
        );
        assert!(wire.len() < MAX_SOCKET_LINE_BYTES);
    }

    #[tokio::test]
    async fn oversized_watch_error_retains_stream_error_shape() {
        let mut wire = Vec::new();
        write_summary_async(
            &mut wire,
            &json!({"type":"inspect.snapshot", "data":"x".repeat(MAX_SOCKET_LINE_BYTES)}),
            false,
        )
        .await
        .unwrap();
        let error: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(error["type"], "inspect.error");
        assert_eq!(error["code"], "response_too_large");
    }
}
