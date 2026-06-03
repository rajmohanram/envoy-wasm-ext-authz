//! WebSocket frame parsing and authorization
//!
//! This module provides RFC 6455 compliant WebSocket frame parsing for authorization.
//!
//! # Module Organization (Flat Structure)
//!
//! - `frame` - Frame data structures (`WebSocketFrame`, `WebSocketOpCode`)
//! - `parser` - Main parsing logic with RFC 6455 compliance
//! - `config` - Parser configuration and error types
//! - `header` - Frame header parsing (variable-length encoding)
//! - `validation` - Payload validation (UTF-8 for text frames)
//!
//! # Quick Start
//!
//! ```no_run
//! use websocket::{parse_websocket_frames_with_config, ParserConfig};
//!
//! // Parse client→server frames (must be masked)
//! let config = ParserConfig::client_to_server();
//! let (frames, consumed) = parse_websocket_frames_with_config(buffer, &config)?;
//!
//! // Parse server→client frames (must NOT be masked)
//! let config = ParserConfig::server_to_client();
//! let (frames, consumed) = parse_websocket_frames_with_config(buffer, &config)?;
//! ```

mod config;
mod frame;
mod header;
mod parser;
mod validation;

pub use config::ParserConfig;
pub use frame::{WebSocketFrame, WebSocketOpCode};
pub use parser::parse_websocket_frames_with_config;
