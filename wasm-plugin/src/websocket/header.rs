//! WebSocket frame header parsing
//!
//! This module handles parsing of WebSocket frame headers according to RFC 6455.

use super::config::{ParseError, ParserConfig};
use super::frame::WebSocketOpCode;
use crate::constants::LOG_SAMPLE_EVERY;
use crate::warn_sampled;

/// Parsed frame header information
pub struct FrameInfo {
    pub fin: bool,
    pub opcode: WebSocketOpCode,
    pub masked: bool,
    pub payload_length: usize,
    pub masking_key: Option<[u8; 4]>,
}

/// Parse WebSocket frame header
///
/// Returns: (FrameInfo, header_size_in_bytes)
///
/// # Frame Header Format (RFC 6455)
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-------+-+-------------+-------------------------------+
/// |F|R|R|R| opcode|M| Payload len |    Extended payload length    |
/// |I|S|S|S|  (4)  |A|     (7)     |             (16/64)           |
/// |N|V|V|V|       |S|             |   (if payload len==126/127)   |
/// | |1|2|3|       |K|             |                               |
/// +-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - - +
/// |     Extended payload length continued, if payload len == 127  |
/// + - - - - - - - - - - - - - - - +-------------------------------+
/// |                               |Masking-key, if MASK set to 1  |
/// +-------------------------------+-------------------------------+
/// ```
pub fn parse_frame_header(
    buffer: &[u8],
    config: &ParserConfig,
) -> Result<(FrameInfo, usize), ParseError> {
    // Need at least 2 bytes for basic header
    if buffer.len() < 2 {
        return Err(ParseError::IncompleteFrame);
    }

    // Parse byte 1: FIN + RSV + Opcode
    let byte1 = buffer[0];
    let fin = (byte1 & 0x80) != 0;
    let rsv1 = (byte1 & 0x40) != 0;
    let rsv2 = (byte1 & 0x20) != 0;
    let rsv3 = (byte1 & 0x10) != 0;
    let opcode_value = byte1 & 0x0F;

    // RFC 6455 Section 5.2: Reserved bits must be 0 unless extension negotiated
    if config.enforce_reserved_bits && (rsv1 || rsv2 || rsv3) {
        warn_sampled!(
            LOG_SAMPLE_EVERY,
            "[websocket] Reserved bits set (RSV1={}, RSV2={}, RSV3={}) without extension",
            rsv1,
            rsv2,
            rsv3
        );
        return Err(ParseError::ReservedBitsSet);
    }

    // Validate and convert opcode
    let opcode = match WebSocketOpCode::from_u8(opcode_value) {
        Some(op) => op,
        None => {
            warn_sampled!(
                LOG_SAMPLE_EVERY,
                "[websocket] Invalid opcode: 0x{:02X}",
                opcode_value
            );
            return Err(ParseError::InvalidOpCode(opcode_value));
        }
    };

    // Parse byte 2: MASK + Payload length
    let byte2 = buffer[1];
    let masked = (byte2 & 0x80) != 0;
    let payload_len_indicator = byte2 & 0x7F;

    // RFC 6455 Section 5.1: Masking validation
    validate_masking(masked, config)?;

    // Calculate payload length (variable encoding)
    let (payload_length, header_size) = parse_payload_length(buffer, payload_len_indicator)?;

    // Reject oversized payloads BEFORE any size arithmetic. An attacker-controlled
    // 64-bit length (indicator 127) could otherwise overflow `usize` on the
    // total-frame-size computation (wasm32 is 32-bit), wrap to a small value,
    // bypass the max_frame_size check below, and panic on the later payload slice.
    if payload_length > config.max_frame_size {
        warn_sampled!(
            LOG_SAMPLE_EVERY,
            "[websocket] Payload length {} exceeds maximum {} bytes",
            payload_length,
            config.max_frame_size
        );
        return Err(ParseError::FrameTooLarge);
    }

    // RFC 6455 Section 5.5: Control frames validation
    validate_control_frame(opcode, fin, payload_length)?;

    // Validate total frame size against the limit. payload_length is already
    // bounded above, so this saturating sum cannot overflow.
    let total_frame_size = header_size
        .saturating_add(if masked { 4 } else { 0 })
        .saturating_add(payload_length);
    if total_frame_size > config.max_frame_size {
        warn_sampled!(
            LOG_SAMPLE_EVERY,
            "[websocket] Frame size {} exceeds maximum {} bytes",
            total_frame_size,
            config.max_frame_size
        );
        return Err(ParseError::FrameTooLarge);
    }

    // Parse masking key if present
    let (masking_key, mask_size) = if masked {
        if buffer.len() < header_size + 4 {
            return Err(ParseError::IncompleteFrame);
        }
        let key = [
            buffer[header_size],
            buffer[header_size + 1],
            buffer[header_size + 2],
            buffer[header_size + 3],
        ];
        (Some(key), 4)
    } else {
        (None, 0)
    };

    let total_header_size = header_size + mask_size;

    Ok((
        FrameInfo {
            fin,
            opcode,
            masked,
            payload_length,
            masking_key,
        },
        total_header_size,
    ))
}

/// Parse payload length with variable-length encoding
///
/// RFC 6455 Section 5.2:
/// - 0-125: Actual length
/// - 126: Next 2 bytes are 16-bit unsigned length
/// - 127: Next 8 bytes are 64-bit unsigned length
fn parse_payload_length(
    buffer: &[u8],
    payload_len_indicator: u8,
) -> Result<(usize, usize), ParseError> {
    if payload_len_indicator <= 125 {
        Ok((payload_len_indicator as usize, 2))
    } else if payload_len_indicator == 126 {
        // 16-bit extended length
        if buffer.len() < 4 {
            return Err(ParseError::IncompleteFrame);
        }
        let len = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
        Ok((len, 4))
    } else {
        // 64-bit extended length (payload_len_indicator == 127)
        if buffer.len() < 10 {
            return Err(ParseError::IncompleteFrame);
        }
        let len = u64::from_be_bytes([
            buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7], buffer[8], buffer[9],
        ]) as usize;
        Ok((len, 10))
    }
}

/// Validate masking according to RFC 6455 Section 5.1
///
/// Client-to-server frames MUST be masked.
/// Server-to-client frames MUST NOT be masked.
fn validate_masking(masked: bool, config: &ParserConfig) -> Result<(), ParseError> {
    if config.expect_masked && !masked {
        warn_sampled!(
            LOG_SAMPLE_EVERY,
            "[websocket] Client-to-server frame is not masked (violation of RFC 6455)"
        );
        return Err(ParseError::UnmaskedClientFrame);
    }
    if !config.expect_masked && masked {
        warn_sampled!(
            LOG_SAMPLE_EVERY,
            "[websocket] Server-to-client frame is masked (violation of RFC 6455)"
        );
        return Err(ParseError::MaskedServerFrame);
    }
    Ok(())
}

/// Validate control frame according to RFC 6455 Section 5.5
///
/// Control frames MUST:
/// - Have FIN=1 (no fragmentation)
/// - Have payload length <= 125 bytes
fn validate_control_frame(
    opcode: WebSocketOpCode,
    fin: bool,
    payload_length: usize,
) -> Result<(), ParseError> {
    let is_control = matches!(
        opcode,
        WebSocketOpCode::Close | WebSocketOpCode::Ping | WebSocketOpCode::Pong
    );

    if is_control {
        // Control frames MUST have FIN=1
        if !fin {
            warn_sampled!(
                LOG_SAMPLE_EVERY,
                "[websocket] Control frame with FIN=0 (fragmented control frame)"
            );
            return Err(ParseError::FragmentedControlFrame);
        }
        // Control frames MUST have payload length <= 125 bytes
        if payload_length > 125 {
            warn_sampled!(
                LOG_SAMPLE_EVERY,
                "[websocket] Control frame payload too large: {} bytes (max 125)",
                payload_length
            );
            return Err(ParseError::ControlFrameTooLarge);
        }
    }

    Ok(())
}

/// Unmask WebSocket payload using XOR with masking key
///
/// RFC 6455 Section 5.3: Masking algorithm
/// ```text
/// j = i MOD 4
/// transformed-octet-i = original-octet-i XOR masking-key-octet-j
/// ```
#[inline]
pub fn unmask_payload(payload: &[u8], masking_key: &[u8; 4]) -> Vec<u8> {
    payload
        .iter()
        .enumerate()
        .map(|(i, byte)| byte ^ masking_key[i % 4])
        .collect()
}
