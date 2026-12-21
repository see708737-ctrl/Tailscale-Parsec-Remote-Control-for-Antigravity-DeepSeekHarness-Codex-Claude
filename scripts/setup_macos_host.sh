#!/usr/bin/env bash
set -euo pipefail

# Bootstrap a macOS machine for both Host & Controller roles.
# Primary Stack: Tailscale + Parsec + Remote Login (SSH 22) + cliclick + dsh.

if command -v brew >/dev/null 2>&1; then
    echo "[1/3] Installing dsh and cliclick via Homebrew..."
    brew install dsh cliclick
    echo "[*] Optional cask install: brew install --cask tailscale parsec"
fi

echo "[2/3] Enabling macOS Remote Login (SSH TCP 22)..."
sudo systemsetup -setremotelogin on || echo "Toggle Remote Login manually in System Settings > General > Sharing."

echo "[3/3] Controller GUI permissions note:"
echo "Grant Accessibility and Screen Recording permissions to your Terminal / Agent host in System Settings > Privacy & Security."
