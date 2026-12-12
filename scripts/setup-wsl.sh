#!/usr/bin/env bash
# One-time setup of a SchemaRisk development environment inside WSL (Ubuntu 22.04+).
#
# Run from Windows PowerShell:
#   wsl -d Ubuntu-24.04 -- bash scripts/setup-wsl.sh
# or from inside WSL, in the repo folder:
#   bash scripts/setup-wsl.sh
#
# Installs:
#   - C toolchain + clang/libclang  (needed by libpg_query / the pg_query crate in Phase 1)
#   - PostgreSQL client tools       (psql, pg_dump)
#   - Rust via rustup               (no sudo needed for this part)
#   - Docker Engine                 (optional, skip with: SKIP_DOCKER=1)
#
# Safe to re-run: every step checks whether it is already done.

set -euo pipefail

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

if ! grep -qi microsoft /proc/version 2>/dev/null; then
  echo "note: this does not look like WSL; continuing anyway (works on any Ubuntu/Debian)."
fi

say "Installing build tools (you will be asked for your Linux password)"
sudo apt-get update -y
sudo apt-get install -y --no-install-recommends \
  build-essential pkg-config libssl-dev \
  clang libclang-dev \
  git curl ca-certificates \
  postgresql-client

if ! command -v cargo >/dev/null 2>&1 && [ ! -x "$HOME/.cargo/bin/cargo" ]; then
  say "Installing Rust (rustup, stable toolchain)"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal \
    --component rustfmt --component clippy
else
  say "Rust already installed, skipping"
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env"

if [ "${SKIP_DOCKER:-0}" != "1" ]; then
  if command -v docker >/dev/null 2>&1; then
    say "Docker already installed, skipping"
  else
    say "Installing Docker Engine (Ubuntu package docker.io)"
    sudo apt-get install -y docker.io docker-compose-v2 || sudo apt-get install -y docker.io
    sudo usermod -aG docker "$USER"
    # WSL distributions without systemd need the daemon started by hand.
    if ! pidof systemd >/dev/null 2>&1; then
      sudo service docker start || true
    else
      sudo systemctl enable --now docker || true
    fi
    echo "Docker installed. Close and reopen your WSL terminal so the 'docker' group applies."
  fi
fi

say "Versions"
cargo --version
rustc --version
clang --version | head -1
psql --version
command -v docker >/dev/null 2>&1 && docker --version || echo "docker: not installed"

cat <<'EOF'

Done. Next steps (inside WSL, in the repo folder):

  cargo build
  cargo test
  make smoke

Tip: building on the Windows drive (/mnt/c/...) works but is slow.
For faster builds, clone into your WSL home instead:
  git clone https://github.com/Keystones-Lab/Schema-risk ~/Schema-risk
EOF
