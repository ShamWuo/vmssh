#!/usr/bin/env bash
# =============================================================================
#  vmssh — POSIX launcher for macOS (VMware Fusion/Workstation) & Linux
# -----------------------------------------------------------------------------
#  Symlinked to ~/.local/bin/vmssh by Tools/vmssh/install.sh, or run directly:
#      bash Tools/vmssh/vmssh.sh [command] [args...]
# =============================================================================

set -euo pipefail

resolve_script_dir() {
    local src="${BASH_SOURCE[0]}"
    local dir=""
    while [[ -L "$src" ]]; do
        dir="$(cd -P "$(dirname "$src")" && pwd)"
        src="$(readlink "$src")"
        [[ "$src" != /* ]] && src="$dir/$src"
    done
    cd -P "$(dirname "$src")" && pwd
}

SCRIPT_DIR="$(resolve_script_dir)"
ENGINE="$SCRIPT_DIR/vmssh.py"

if [[ ! -f "$ENGINE" ]]; then
    echo "[FAIL] vmssh.py not found next to vmssh.sh ($ENGINE)" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[FAIL] python3 is required on macOS/Linux to run vmssh." >&2
    exit 1
fi

exec python3 "$ENGINE" "$@"
