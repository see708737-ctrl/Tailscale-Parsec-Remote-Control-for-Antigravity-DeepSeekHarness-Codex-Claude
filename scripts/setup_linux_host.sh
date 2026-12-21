#!/usr/bin/env bash
set -euo pipefail

# Bootstrap a Linux machine (Debian/Ubuntu/Fedora/Arch) for both Host & Controller roles.
# Primary Stack: Tailscale (`--ssh`) + Sunshine/Moonlight/Parsec/xrdp + xdotool & maim/scrot.

if ! command -v tailscale >/dev/null 2>&1; then
    echo "[1/3] Installing Tailscale..."
    curl -fsSL https://tailscale.com/install.sh | sh
fi

echo "[2/3] Installing SSH, xrdp (Host) and xdotool/scrot/maim/freerdp (Controller)..."
if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update
    sudo apt-get install -y openssh-server dsh xdotool scrot maim freerdp2-x11 xrdp
elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y openssh-server pdsh xdotool scrot maim freerdp xrdp
elif command -v pacman >/dev/null 2>&1; then
    sudo pacman -Sy --noconfirm openssh xdotool scrot maim freerdp
fi

echo "[3/3] Enabling Tailscale SSH..."
if [[ -n "${TAILSCALE_AUTH_KEY:-}" ]]; then
    sudo tailscale up --authkey="${TAILSCALE_AUTH_KEY}" --ssh
else
    sudo tailscale up --ssh || true
fi

tailscale ip -4 || true
echo "[+] Linux Host & Controller bootstrap complete."
