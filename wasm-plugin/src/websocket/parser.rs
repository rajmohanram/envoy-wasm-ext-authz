//! WebSocket frame parser - RFC 6455 compliant
//!
//! Parses binary WebSocket frames from buffers, handling incomplete frames gracefully.
//!
//! # Features
//!
//! - **Variable-length headers**: 2-14 bytes depending on payload size and masking
//! - **Masking validation**: Client→server must be masked, server→client must not be masked
//! - **Control frame validation**: FIN=1, payload ≤ 125 bytes
//! - **Reserved bits validation**: RSV1-3 must be 0 (no extensions)
//! - **UTF-8 validation**: Text frames must contain valid UTF-8
//! - **Frame size limits**: Configurable maximum frame size (default: 512KB)
//!
//! # Usage
//!
//! ```no_run
//! use websocket::parser::{parse_websocket_frames_with_config, ParserConfig};
//!
//! // Parse client-to-server frames (masked)
//! let config = ParserConfig::client_to_server();
//! let (frames, bytes_consumed) = parse_websocket_frames_with_config(buffer, &config)?;
//!
//! // Parse server-to-client frames (unmasked)
//! let config = ParserConfig::server_to_client();
//! let (frames, bytes_consumed) = parse_websocket_frames_with_config(buffer, &config)?;
//! ```
//!
//! # Incomplete Frames
//!
//! When a buffer contains incomplete frames (e.g., header without payload),
//! the parser returns all complete frames and stops, allowing the caller to:
//! 1. Drain processed bytes (using `bytes_consumed`)
//! 2. Wait for more data
//! 3. Call parser again with updated buffer

use super::config::{ParseError, ParserConfig};
use super::frame::WebSocketFrame;
use super::{header, validation};

/// Parse WebSocket frames from buffer with RFC 6455 compliance
///
/// Parses all complete WebSocket frames from the buffer, stopping at the first incomplete frame.
/// The caller should drain `bytes_consumed` from the buffer and call again when more data arrives.
///
/// # Arguments
///
/// * `buffer` - Raw bytes containing WebSocket frames (may be incomplete)
/// * `config` - Parser configuration (masking requirements, validation rules, size limits)
///
/// # Returns
///
/// * `Ok((frames, bytes_consumed))` - All complete frames and number of bytes to drain from buffer
/// * `Err(ParseError)` - RFC 6455 validation error (invalid opcode, masking, control frame, etc.)
///
/// # Validation Errors
///
/// The parser enforces RFC 6455 compliance and returns errors for:
/// - Invalid opcodes (reserved values 0x3-0x7, 0xB-0xF)
/// - Masking violations (client frames must be masked, server frames must not be)
/// - Control frame violations (FIN must be 1, payload must be ≤ 125 bytes)
/// - Reserved bits set (RSV1-3 must be 0 without extension negotiation)
/// - Invalid UTF-8 in text frames
/// - Frames exceeding maximum size limit
///
/// # Example
///
/// ```no_run
/// // Buffer with 2 complete frames: "Hello" + "World"
/// let buffer = vec![
///     0x81, 0x05, b'H', b'e', b'l', b'l', b'o',  // Frame 1
///     0x81, 0x05, b'W', b'o', b'r', b'l', b'd',  // Frame 2
/// ];
///
/// let config = ParserConfig::server_to_client();
/// let (frames, consumed) = parse_websocket_frames_with_config(&buffer, &config)?;
///
/// assert_eq!(frames.len(), 2);
/// assert_eq!(consumed, 14);  // All bytes consumed
/// assert_eq!(frames[0].payload, b"Hello");
/// assert_eq!(frames[1].payload, b"World");
/// ```
///
/// # Arguments
///
/// * `buffer` - Raw bytes containing WebSocket frames
/// * `config` - Parser configuration (masking, validation options)
///
/// # Returns
///
/// `Ok((frames, bytes_consumed))` - Successfully parsed frames and bytes consumed
/// `Err(ParseError)` - Parsing or validation error
///
/// # Example
///
/// ```no_run
/// let config = ParserConfig::client_to_server(); // Expect masked frames
/// let (frames, consumed) = parse_websocket_frames_with_config(buffer, &config)?;
/// ```
pub fn parse_websocket_frames_with_config(
    buffer: &[u8],
    config: &ParserConfig,
) -> Result<(Vec<WebSocketFrame>, usize), ParseError> {
    let mut frames = Vec::new();
    let mut offset = 0;

    while offset < buffer.len() {
        // Parse frame header
        let (frame_info, header_size) = match header::parse_frame_header(&buffer[offset..], config)
        {
            Ok(result) => result,
            Err(ParseError::IncompleteFrame) => break, // Wait for more data
            Err(e) => return Err(e),                   // Validation error
        };

        // header.rs already bounds payload_length <= max_frame_size, so these adds
        // cannot overflow; checked_add is defense-in-depth on untrusted input.
        let frame_end = match header_size
            .checked_add(frame_info.payload_length)
            .and_then(|total| offset.checked_add(total))
        {
            Some(end) => end,
            None => break, // overflow → treat as incomplete, wait for more data
        };

        // Check if full frame is available
        if frame_end > buffer.len() {
            break; // Incomplete payload - wait for more data
        }

        // Extract payload
        let payload_start = offset + header_size;
        let payload_end = frame_end;
        let payload = if let Some(key) = frame_info.masking_key {
            header::unmask_payload(&buffer[payload_start..payload_end], &key)
        } else {
            buffer[payload_start..payload_end].to_vec()
        };

        // Validate payload (UTF-8 for text frames)
        validation::validate_payload(&payload, frame_info.opcode, config)?;

        log::debug!(
            "[websocket] Parsed frame: opcode={:?}, fin={}, masked={}, payload_len={}",
            frame_info.opcode,
            frame_info.fin,
            frame_info.masked,
            frame_info.payload_length
        );

        frames.push(WebSocketFrame {
            fin: frame_info.fin,
            opcode: frame_info.opcode,
            payload,
        });

        offset = frame_end;

        // Per-callback batch cap (in-flight budget): leave the rest unconsumed
        // so the caller drains only `offset` and re-parses on the next callback.
        if frames.len() >= config.max_frames {
            break;
        }
    }

    Ok((frames, offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an unmasked (server→client) text frame, FIN=1, payload ≤ 125.
    fn unmasked_text(payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= 125);
        let mut v = vec![0x81, payload.len() as u8];
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn parses_two_complete_frames() {
        let mut buf = unmasked_text(b"Hello");
        buf.extend(unmasked_text(b"World"));
        let cfg = ParserConfig::server_to_client();
        let (frames, consumed) = parse_websocket_frames_with_config(&buf, &cfg).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(consumed, buf.len());
        assert_eq!(frames[0].payload, b"Hello");
        assert_eq!(frames[1].payload, b"World");
    }

    #[test]
    fn max_frames_caps_batch_and_consumed_bytes() {
        let mut buf = unmasked_text(b"a");
        let one = buf.len();
        buf.extend(unmasked_text(b"b"));
        buf.extend(unmasked_text(b"c"));
        let mut cfg = ParserConfig::server_to_client();
        cfg.max_frames = 2;
        let (frames, consumed) = parse_websocket_frames_with_config(&buf, &cfg).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(
            consumed,
            2 * one,
            "third frame left unconsumed for next callback"
        );
    }

    #[test]
    fn adversarial_64bit_length_is_rejected_without_panic() {
        // Binary frame, 127 indicator, declared length = u64::MAX. The old code
        // overflowed the total-frame-size add and could panic on the slice.
        let mut buf = vec![0x82, 127];
        buf.extend_from_slice(&u64::MAX.to_be_bytes());
        buf.extend_from_slice(b"only a few bytes");
        let cfg = ParserConfig::server_to_client();
        let res = parse_websocket_frames_with_config(&buf, &cfg);
        assert!(matches!(res, Err(ParseError::FrameTooLarge)));
    }

    #[test]
    fn payload_length_just_over_max_is_rejected() {
        let cfg = ParserConfig::server_to_client();
        let over = cfg.max_frame_size + 1;
        // 127 indicator with a 64-bit length just past the limit.
        let mut buf = vec![0x82, 127];
        buf.extend_from_slice(&(over as u64).to_be_bytes());
        let res = parse_websocket_frames_with_config(&buf, &cfg);
        assert!(matches!(res, Err(ParseError::FrameTooLarge)));
    }

    #[test]
    fn incomplete_extended_length_header_waits() {
        // 127 indicator but fewer than the 8 length bytes present → wait, no panic.
        let buf = vec![0x82, 127, 0, 0];
        let cfg = ParserConfig::server_to_client();
        let (frames, consumed) = parse_websocket_frames_with_config(&buf, &cfg).unwrap();
        assert!(frames.is_empty());
        assert_eq!(consumed, 0);
    }

    #[test]
    fn incomplete_payload_waits_for_more_data() {
        let mut buf = unmasked_text(b"Hello");
        buf.truncate(4); // header + 2 of 5 payload bytes
        let cfg = ParserConfig::server_to_client();
        let (frames, consumed) = parse_websocket_frames_with_config(&buf, &cfg).unwrap();
        assert!(frames.is_empty());
        assert_eq!(consumed, 0);
    }

    #[test]
    fn unmasked_client_frame_is_rejected() {
        // client_to_server expects masking; an unmasked frame must error, not panic.
        let buf = unmasked_text(b"hi");
        let cfg = ParserConfig::client_to_server();
        assert!(parse_websocket_frames_with_config(&buf, &cfg).is_err());
    }
}
