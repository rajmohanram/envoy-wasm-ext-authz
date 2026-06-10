use proxy_wasm::traits::*;

// Module declarations
mod authz;
mod budget;
mod config;
mod constants;
mod context;
mod handlers;
mod metrics;
mod types;
mod utils;
mod websocket;

// Re-export for use in main macro
use config::GrpcAuthzRoot;

// Main WASM entry point
proxy_wasm::main! {{
    // Note: Log level is set dynamically in config.rs based on configuration
    proxy_wasm::set_log_level(proxy_wasm::types::LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> {
        Box::new(GrpcAuthzRoot::default())
    });
}}
