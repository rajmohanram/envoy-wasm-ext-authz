#!/bin/bash

# Quick start script for building and deploying the WASM plugin

set -e

echo "Building Rust WASM Plugin for Envoy..."
echo ""

# Check if Rust is installed
if ! command -v rustc &> /dev/null; then
    echo "Rust is not installed"
    echo ""
    echo "Install with:"
    echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    echo ""
    exit 1
fi

# Check if wasm32-wasip1 target is installed
if ! rustup target list --installed | grep -q "wasm32-wasip1"; then
    echo "Installing wasm32-wasip1 target..."
    rustup target add wasm32-wasip1
fi

# Build the plugin
echo "Building WASM plugin..."
cd "$(dirname "$0")"
make build-rust

echo ""
echo "Build complete!"
echo ""
echo "Next steps:"
echo "  1. Start services:    docker-compose up -d"
echo "  2. View Envoy logs:   docker logs -f envoy-frontend"
echo ""
