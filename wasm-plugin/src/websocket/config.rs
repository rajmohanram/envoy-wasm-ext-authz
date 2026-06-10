//! Parser configuration and error types

/// WebSocket frame parsing errors (RFC 6455 compliance)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ParseError {
    /// Invalid opcode value
    InvalidOpCode(u8),
    /// Reserved bits (RSV1-3) must be 0 unless extension negotiated
    ReservedBitsSet,
    /// Control frames must have FIN=1
    FragmentedControlFrame,
    /// Control frames must have payload <= 125 bytes
    ControlFrameTooLarge,
    /// Client-to-server frames must be masked (RFC 6455 Section 5.1)
    UnmaskedClientFrame,
    /// Server-to-client frames must NOT be masked (RFC 6455 Section 5.1)
    MaskedServerFrame,
    /// Text frame contains invalid UTF-8
    InvalidUtf8,
    /// Frame exceeds maximum allowed size
    FrameTooLarge,
    /// Buffer too small to parse complete frame
    IncompleteFrame,
}

/// Configuration for WebSocket frame parser
///
/// Controls validation and limits for frame parsing.
///
/// # Examples
///
/// ```no_run
/// // Client to server (masked frames)
/// let config = ParserConfig::client_to_server();
///
/// // Server to client (unmasked frames)
/// let config = ParserConfig::server_to_client();
///
/// // Custom configuration
/// let config = ParserConfig {
///     max_frame_size: 1_048_576,  // 1MB
///     expect_masked: true,
///     validate_utf8: true,
///     enforce_reserved_bits: false,  // Skip for performance
///     max_frames: usize::MAX,
/// };
/// ```
#[derive(Debug, Clone)]
pub struct ParserConfig {
    /// Maximum frame size (default: 512KB)
    pub max_frame_size: usize,
    /// Whether frames should be masked (true for client-to-server)
    pub expect_masked: bool,
    /// Whether to validate UTF-8 for text frames
    pub validate_utf8: bool,
    /// Whether to enforce reserved bit validation
    pub enforce_reserved_bits: bool,
    /// Maximum frames to parse per call (default: unlimited). The caller uses
    /// this as a per-callback batch cap: parsing stops once the cap is reached
    /// and the remaining bytes stay in the buffer for the next callback.
    pub max_frames: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_frame_size: 524_288, // 512KB
            expect_masked: false,    // Default to server-to-client (unmasked)
            validate_utf8: true,
            enforce_reserved_bits: true,
            max_frames: usize::MAX,
        }
    }
}

impl ParserConfig {
    /// Create configuration for client-to-server frames (masked)
    ///
    /// Client-to-server frames MUST be masked per RFC 6455 Section 5.1.
    pub fn client_to_server() -> Self {
        Self {
            expect_masked: true,
            ..Default::default()
        }
    }

    /// Create configuration for server-to-client frames (unmasked)
    ///
    /// Server-to-client frames MUST NOT be masked per RFC 6455 Section 5.1.
    pub fn server_to_client() -> Self {
        Self {
            expect_masked: false,
            ..Default::default()
        }
    }
}
