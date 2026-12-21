#!/usr/bin/env bash
set -euo pipefail

# Default GitHub slug & repository description matching project title:
# "Tailscale+ Parsec remote control for Antigravity&DeepSeekHarness&Codex&Claude"
DEFAULT_SLUG="Tailscale-Parsec-Remote-Control-for-Antigravity-DeepSeekHarness-Codex-Claude"
DEFAULT_DESC="Tailscale+ Parsec remote control for Antigravity&DeepSeekHarness&Codex&Claude (Win7/Win10/Win11/macOS/Linux + Multi-Mesh & Multi-GUI MCP)"

REPO_NAME="${1:-${DEFAULT_SLUG}}"
VISIBILITY="${2:-public}" # public or private
DESCRIPTION="${3:-${DEFAULT_DESC}}"

if ! command -v gh >/dev/null 2>&1; then
    echo "GitHub CLI (gh) not found. Install via: brew install gh" >&2
    exit 1
fi

if ! gh auth status >/dev/null 2>&1; then
    echo "[*] Not logged in to GitHub. Launching browser OAuth (8-digit code auto-copied to clipboard)..."
    gh auth login --hostname github.com --git-protocol https --web --clipboard
fi
gh auth setup-git || true

if git remote get-url origin >/dev/null 2>&1; then
    echo "[*] Remote 'origin' already exists. Pushing main..."
    git push -u origin main
else
    echo "[*] Creating GitHub repository '${REPO_NAME}' (${VISIBILITY})..."
    gh repo create "${REPO_NAME}" \
        --"${VISIBILITY}" \
        --description "${DESCRIPTION}" \
        --source=. \
        --remote=origin \
        --push

    echo "[*] Applying GitHub repository topics..."
    gh repo edit \
        --add-topic tailscale \
        --add-topic parsec \
        --add-topic antigravity \
        --add-topic deepseek-harness \
        --add-topic codex \
        --add-topic claude \
        --add-topic mcp \
        --add-topic remote-control || true
fi

echo "[+] Successfully published to GitHub!"
gh repo view --web 2>/dev/null || gh repo view || true
