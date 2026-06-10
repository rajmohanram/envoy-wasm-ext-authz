//! RFC 6455 validation logic
//!
//! This module contains payload validation (UTF-8, etc.)

use super::config::{ParseError, ParserConfig};
use super::frame::WebSocketOpCode;
use crate::constants::LOG_SAMPLE_EVERY;
use crate::warn_sampled;

/// Validate frame payload
///
/// # Validations:
///
/// - **Text frames**: UTF-8 validation (RFC 6455 Section 5.6)
/// - **Binary frames**: No validation needed
/// - **Control frames**: Already validated in header parsing
pub fn validate_payload(
    payload: &[u8],
    opcode: WebSocketOpCode,
    config: &ParserConfig,
) -> Result<(), ParseError> {
    // RFC 6455 Section 5.6: UTF-8 validation for text frames
    if config.validate_utf8
        && opcode == WebSocketOpCode::Text
        && std::str::from_utf8(payload).is_err()
    {
        warn_sampled!(
            LOG_SAMPLE_EVERY,
            "[websocket] Text frame contains invalid UTF-8"
        );
        return Err(ParseError::InvalidUtf8);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_utf8_valid() {
        let payload = b"Hello, World!";
        let config = ParserConfig::default();
        let result = validate_payload(payload, WebSocketOpCode::Text, &config);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_utf8_invalid() {
        let payload = &[0xFF, 0xFE, 0xFD]; // Invalid UTF-8
        let config = ParserConfig::default();
        let result = validate_payload(payload, WebSocketOpCode::Text, &config);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), ParseError::InvalidUtf8);
    }

    #[test]
    fn test_validate_utf8_skip_for_binary() {
        let payload = &[0xFF, 0xFE, 0xFD]; // Would be invalid UTF-8
        let config = ParserConfig::default();
        let result = validate_payload(payload, WebSocketOpCode::Binary, &config);
        assert!(result.is_ok()); // Binary frames don't require UTF-8
    }

    #[test]
    fn test_validate_utf8_disabled() {
        let payload = &[0xFF, 0xFE, 0xFD]; // Invalid UTF-8
        let config = ParserConfig {
            validate_utf8: false,
            ..Default::default()
        };
        let result = validate_payload(payload, WebSocketOpCode::Text, &config);
        assert!(result.is_ok()); // Validation disabled
    }
}
