#!/usr/bin/env bash
# =============================================================================
#  vmssh installer for macOS & Linux (local checkout OR one-line remote install)
# -----------------------------------------------------------------------------
#  One-line remote install:
#      curl -fsSL https://raw.githubusercontent.com/ShamWuo/vmssh/main/install.sh | bash
#
#  Local install:
#      bash install.sh [--bin-dir DIR] [--user DEFAULT_USER] [--no-init]
#
#  Uninstall:
#      bash install.sh --uninstall
# =============================================================================

set -euo pipefail

REPO_SLUG="${VMSSH_REPO:-ShamWuo/vmssh}"
BRANCH="${VMSSH_BRANCH:-main}"
RAW_BASE="https://raw.githubusercontent.com/${REPO_SLUG}/${BRANCH}"

BIN_DIR="${HOME}/.local/bin"
SHARE_DIR="${HOME}/.local/share/vmssh"
DEFAULT_USER=""
SKIP_INIT=0
SKIP_PATH=0
UNINSTALL=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir)
            BIN_DIR="${2:?--bin-dir requires a path}"
            shift 2
            ;;
        --user|-u)
            DEFAULT_USER="${2:?--user requires a username}"
            shift 2
            ;;
        --no-init)
            SKIP_INIT=1
            shift
            ;;
        --no-path)
            SKIP_PATH=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        -h|--help)
            echo "Usage: install.sh [--bin-dir DIR] [--user DEFAULT_USER] [--no-init] [--no-path] [--uninstall]"
            exit 0
            ;;
        *)
            echo "[FAIL] Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$UNINSTALL" -eq 1 ]]; then
    rm -f "${BIN_DIR}/vmssh"
    rm -rf "${SHARE_DIR}"
    echo "[ OK ] Removed ${BIN_DIR}/vmssh and ${SHARE_DIR}"
    echo "[ *  ] Your SSH keys and ~/.ssh/config were left untouched."
    exit 0
fi

download_file() {
    local url="$1"
    local dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        echo "[FAIL] curl or wget is required for remote installation." >&2
        exit 1
    fi
}

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/vmssh.sh" && -f "${SCRIPT_DIR}/vmssh.py" ]]; then
    TARGET_LAUNCHER="${SCRIPT_DIR}/vmssh.sh"
    TARGET_ENGINE="${SCRIPT_DIR}/vmssh.py"
    echo "[ *  ] Installing from local directory: ${SCRIPT_DIR}"
else
    echo "[ *  ] Downloading vmssh from https://github.com/${REPO_SLUG} (${BRANCH}) ..."
    mkdir -p "$SHARE_DIR"
    TARGET_LAUNCHER="${SHARE_DIR}/vmssh.sh"
    TARGET_ENGINE="${SHARE_DIR}/vmssh.py"
    download_file "${RAW_BASE}/vmssh.py" "$TARGET_ENGINE"
    download_file "${RAW_BASE}/vmssh.sh" "$TARGET_LAUNCHER"
fi

chmod +x "$TARGET_LAUNCHER" "$TARGET_ENGINE"
mkdir -p "$BIN_DIR"
ln -sf "$TARGET_LAUNCHER" "${BIN_DIR}/vmssh"
echo "[ OK ] Installed: ${BIN_DIR}/vmssh -> ${TARGET_LAUNCHER}"

add_path_to_file() {
    local rc_file="$1"
    local line="$2"
    local dir_escaped="${BIN_DIR}"
    if [[ -f "$rc_file" ]] && (grep -Fq "$dir_escaped" "$rc_file" || { [[ "$BIN_DIR" == "${HOME}/.local/bin" ]] && grep -Fq '.local/bin' "$rc_file"; }); then
        return 1
    fi
    mkdir -p "$(dirname "$rc_file")"
    {
        echo ""
        echo "# Added by vmssh"
        echo "$line"
    } >> "$rc_file"
    return 0
}

configure_shell_path() {
    local export_line="export PATH=\"${BIN_DIR}:\$PATH\""
    if [[ "$BIN_DIR" == "${HOME}/.local/bin" ]]; then
        export_line='export PATH="$HOME/.local/bin:$PATH"'
    fi

    local updated=()
    local shell_name
    shell_name="$(basename "${SHELL:-}")"
    local os_name
    os_name="$(uname -s 2>/dev/null || echo "")"

    if [[ -f "${HOME}/.zshrc" || "$shell_name" == "zsh" || "$os_name" == "Darwin" ]]; then
        if add_path_to_file "${HOME}/.zshrc" "$export_line"; then
            updated+=("${HOME}/.zshrc")
        fi
    fi

    if [[ -f "${HOME}/.bashrc" || "$shell_name" == "bash" ]]; then
        if add_path_to_file "${HOME}/.bashrc" "$export_line"; then
            updated+=("${HOME}/.bashrc")
        fi
    fi

    if [[ -f "${HOME}/.bash_profile" ]]; then
        if add_path_to_file "${HOME}/.bash_profile" "$export_line"; then
            updated+=("${HOME}/.bash_profile")
        fi
    fi

    if [[ -f "${HOME}/.config/fish/config.fish" || "$shell_name" == "fish" ]]; then
        local fish_line="fish_add_path -m \"${BIN_DIR}\""
        if add_path_to_file "${HOME}/.config/fish/config.fish" "$fish_line"; then
            updated+=("${HOME}/.config/fish/config.fish")
        fi
    fi

    if [[ ${#updated[@]} -eq 0 && ! -f "${HOME}/.zshrc" && ! -f "${HOME}/.bashrc" && ! -f "${HOME}/.bash_profile" ]]; then
        if add_path_to_file "${HOME}/.profile" "$export_line"; then
            updated+=("${HOME}/.profile")
        fi
    fi

    if [[ ${#updated[@]} -gt 0 ]]; then
        echo "[ OK ] Added ${BIN_DIR} to PATH in: ${updated[*]}"
        echo "[ *  ] Restart your terminal or run: source ${updated[0]}"
    else
        echo "[ OK ] ${BIN_DIR} is already configured in your shell rc file(s)."
    fi
}

case ":${PATH}:" in
    *":${BIN_DIR}:"*)
        echo "[ OK ] ${BIN_DIR} is already on PATH."
        ;;
    *)
        if [[ "$SKIP_PATH" -eq 0 ]]; then
            configure_shell_path
        else
            echo "[WARN] ${BIN_DIR} is not on your PATH yet."
            echo "       Add this line to ~/.zshrc or ~/.bashrc:"
            echo "           export PATH=\"${BIN_DIR}:\$PATH\""
        fi
        ;;
esac

if [[ "$SKIP_INIT" -eq 0 ]]; then
    echo "[ *  ] Running initial vmssh setup ..."
    if [[ -n "$DEFAULT_USER" ]]; then
        "${BIN_DIR}/vmssh" init --user "$DEFAULT_USER"
    else
        "${BIN_DIR}/vmssh" init
    fi
fi
