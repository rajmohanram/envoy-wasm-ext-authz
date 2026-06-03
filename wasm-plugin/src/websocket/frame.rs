//! WebSocket frame data structures
//!
//! Defines RFC 6455 compliant WebSocket frame types used for parsing and authorization.
//!
//! # Frame Types
//!
//! - **Data frames**: Text, Binary (require authorization)
//! - **Control frames**: Ping, Pong, Close (protocol-level, skipped in authorization)
//! - **Continuation frames**: Currently not supported (fragmentation TODO)
//!
//! # Frame Structure
//!
//! ```text
//! WebSocketFrame {
//!     fin: bool,              // Final fragment indicator
//!     opcode: WebSocketOpCode, // Frame type
//!     payload: Vec<u8>,       // Unmasked payload data
//! }
//! ```

/// WebSocket frame opcodes (RFC 6455 Section 5.2)
///
/// Defines frame types and how payloads should be interpreted.
///
/// ## Data Frames (require authorization)
/// - `Text`: UTF-8 encoded text payload
/// - `Binary`: Arbitrary binary payload
///
/// ## Control Frames (skip authorization)
/// - `Close`: Connection termination
/// - `Ping`: Keepalive request
/// - `Pong`: Keepalive response
///
/// ## Fragmentation (not yet supported)
/// - `Continuation`: Fragment of previous message
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WebSocketOpCode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl WebSocketOpCode {
    /// Parse opcode from raw u8 value (RFC 6455 Section 5.2)
    ///
    /// Returns None for reserved/invalid opcodes (0x3-0x7, 0xB-0xF).
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x0 => Some(WebSocketOpCode::Continuation),
            0x1 => Some(WebSocketOpCode::Text),
            0x2 => Some(WebSocketOpCode::Binary),
            0x8 => Some(WebSocketOpCode::Close),
            0x9 => Some(WebSocketOpCode::Ping),
            0xA => Some(WebSocketOpCode::Pong),
            _ => None,
        }
    }

    /// Get string representation for logging and header metadata
    pub fn as_str(&self) -> &'static str {
        match self {
            WebSocketOpCode::Continuation => "continuation",
            WebSocketOpCode::Text => "text",
            WebSocketOpCode::Binary => "binary",
            WebSocketOpCode::Close => "close",
            WebSocketOpCode::Ping => "ping",
            WebSocketOpCode::Pong => "pong",
        }
    }
}

/// Parsed WebSocket frame with unmasked payload
///
/// This struct contains the minimal information needed for frame authorization.
/// All frames are unmasked during parsing per RFC 6455 Section 5.3.
#[derive(Debug, Clone)]
pub struct WebSocketFrame {
    /// FIN bit: true if final fragment, false if more fragments follow
    pub fin: bool,

    /// Frame type (text, binary, control frames)
    pub opcode: WebSocketOpCode,

    /// Unmasked payload data ready for authorization
    pub payload: Vec<u8>,
}

impl WebSocketFrame {
    /// Check if this is a control frame that should skip authorization
    ///
    /// Control frames (ping/pong/close) are protocol-level and don't contain
    /// application data, so they bypass the authorization service.
    pub fn is_control_frame(&self) -> bool {
        matches!(
            self.opcode,
            WebSocketOpCode::Close | WebSocketOpCode::Ping | WebSocketOpCode::Pong
        )
    }
}
