#!/bin/sh
# Fossils user-level installer for Linux and macOS.
#
# What this script does:
#   1. Checks prerequisites in PATH: Git, OpenSSH 8.1+ (ssh-keygen -Y), and optional age.
#   2. Checks for uv; if missing, asks once before downloading and running the official
#      uv installer from https://astral.sh/uv/install.sh for the current user.
#   3. Checks for existing installations (re-validates uv installs; refuses to overwrite conflicts).
#   4. Runs `uv tool install --python 3.12 --managed-python fossils` and `uv tool update-shell`.
#   5. Verifies the installed binary directly from `uv tool dir --bin` and checks PATH shadowing.

set -eu

UV_INSTALLER_URL="https://astral.sh/uv/install.sh"
REINSTALL_CMD="uv tool install --reinstall --python 3.12 --managed-python fossils"
TMP_UV_INSTALLER=""

cleanup() {
    if [ -n "${TMP_UV_INSTALLER:-}" ] && [ -f "$TMP_UV_INSTALLER" ]; then
        rm -f -- "$TMP_UV_INSTALLER"
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

ssh_supports_y() {
    usage_out="$("$1" '-?' 2>&1 || true)"
    case "$usage_out" in
        *"-Y sign"*"-Y verify"* | *"-Y verify"*"-Y sign"*) return 0 ;;
        *) return 1 ;;
    esac
}

find_uv() {
    if found="$(command -v uv 2>/dev/null)"; then
        printf '%s\n' "$found"
        return 0
    fi
    for candidate in \
        "${UV_INSTALL_DIR:-}/uv" \
        "${XDG_BIN_HOME:-}/uv" \
        "${HOME:-}/.local/bin/uv" \
        "${HOME:-}/.cargo/bin/uv"
    do
        if [ -n "$candidate" ] && [ "$candidate" != "/uv" ] && [ -x "$candidate" ] && [ ! -d "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

verify_uv() {
    uv_ver="$("$1" --version 2>/dev/null)" || return 1
    uv_ver="$(printf '%s\n' "$uv_ver" | sed -n '1p')"
    [ -n "$uv_ver" ] || return 1
    UV_VER="$uv_ver"
    return 0
}

confirm_install_uv() {
    if ! ( : </dev/tty ) 2>/dev/null || ! ( : >/dev/tty ) 2>/dev/null; then
        return 2
    fi
    printf 'Install uv for the current user? [y/N] ' >/dev/tty
    if ! read -r answer </dev/tty; then
        return 1
    fi
    case "$answer" in
        y|Y|yes|YES|Yes) return 0 ;;
        *) return 1 ;;
    esac
}

same_file_path() {
    if [ "$1" -ef "$2" ] 2>/dev/null; then
        return 0
    fi
    dir_a="$(CDPATH= cd -- "$(dirname -- "$1")" 2>/dev/null && pwd -P)" || return 1
    dir_b="$(CDPATH= cd -- "$(dirname -- "$2")" 2>/dev/null && pwd -P)" || return 1
    [ "$dir_a/$(basename -- "$1")" = "$dir_b/$(basename -- "$2")" ]
}

check_requirements() {
    missing_req=0
    git_missing=0
    ssh_issue=""
    uv_broken=0
    UV_BIN=""
    UV_VER=""

    if GIT_BIN="$(command -v git 2>/dev/null)"; then
        printf '  [OK] Git (%s)\n' "$GIT_BIN"
    else
        printf '  [!!] Git not found\n'
        missing_req=1
        git_missing=1
    fi

    if SSH_KEYGEN_BIN="$(command -v ssh-keygen 2>/dev/null)"; then
        if ssh_supports_y "$SSH_KEYGEN_BIN"; then
            printf '  [OK] OpenSSH (%s)\n' "$SSH_KEYGEN_BIN"
        else
            printf '  [!!] OpenSSH too old (%s does not support -Y sign/verify; OpenSSH 8.1+ required)\n' "$SSH_KEYGEN_BIN"
            missing_req=1
            ssh_issue="old"
        fi
    else
        printf '  [!!] OpenSSH (ssh-keygen) not found\n'
        missing_req=1
        ssh_issue="missing"
    fi

    if AGE_BIN="$(command -v age 2>/dev/null)"; then
        printf '  [OK] age (%s)\n' "$AGE_BIN"
    else
        printf '  [--] age (optional, required for encrypted sync)\n'
    fi

    if UV_BIN="$(find_uv)"; then
        if verify_uv "$UV_BIN"; then
            printf '  [OK] %s (%s)\n' "$UV_VER" "$UV_BIN"
        else
            printf '  [!!] uv at %s failed to run `--version`\n' "$UV_BIN"
            missing_req=1
            uv_broken=1
        fi
    else
        printf '  [!!] uv not found\n'
    fi

    if [ "$missing_req" -ne 0 ]; then
        printf '\nPrerequisite check failed:\n' >&2
        if [ "$git_missing" -ne 0 ]; then
            printf '  - Install Git and ensure `git` is in PATH.\n' >&2
        fi
        if [ "$ssh_issue" = "missing" ]; then
            printf '  - Install OpenSSH 8.1+ and ensure `ssh-keygen` is in PATH.\n' >&2
        elif [ "$ssh_issue" = "old" ]; then
            printf '  - Upgrade OpenSSH to 8.1+ (e.g. `openssh-client` on Linux, or `brew install openssh` on older macOS).\n' >&2
        fi
        if [ "$uv_broken" -ne 0 ]; then
            printf '  - Fix or reinstall the broken `uv` binary at %s.\n' "$UV_BIN" >&2
        fi
        printf '\nPlease resolve the issue(s) above and run this installer again.\n' >&2
        exit 1
    fi
}

install_uv() {
    cat <<EOF

Fossils uses uv to manage its own isolated Python 3.12 environment.
Your existing Python environments will remain untouched.
If you agree, this script will download and run the official uv installer from:
  $UV_INSTALLER_URL

EOF
    set +e
    confirm_install_uv
    confirm_rc=$?
    set -e

    if [ "$confirm_rc" -eq 2 ]; then
        cat >&2 <<'EOF'
Non-interactive shell detected; refusing to download uv without confirmation.

Please install uv first (see https://docs.astral.sh/uv/getting-started/installation/)
and then run:

  uv tool install --python 3.12 --managed-python fossils
EOF
        exit 1
    elif [ "$confirm_rc" -ne 0 ]; then
        cat <<'EOF'

Installation cancelled.

Please install uv or activate an environment where uv is available,
then run this installer again.
EOF
        exit 1
    fi

    printf '\nInstalling uv...\n'
    TMP_UV_INSTALLER="$(mktemp "${TMPDIR:-/tmp}/fossils-uv-install.XXXXXX")"

    if command -v curl >/dev/null 2>&1; then
        if ! curl -LsSf --output "$TMP_UV_INSTALLER" "$UV_INSTALLER_URL"; then
            printf 'Error: failed to download %s.\n' "$UV_INSTALLER_URL" >&2
            exit 1
        fi
    elif command -v wget >/dev/null 2>&1; then
        if ! wget -qO "$TMP_UV_INSTALLER" "$UV_INSTALLER_URL"; then
            printf 'Error: failed to download %s.\n' "$UV_INSTALLER_URL" >&2
            exit 1
        fi
    else
        printf 'Error: neither curl nor wget is available to download %s.\n' "$UV_INSTALLER_URL" >&2
        exit 1
    fi

    if [ ! -s "$TMP_UV_INSTALLER" ]; then
        printf 'Error: downloaded uv installer script is empty.\n' >&2
        exit 1
    fi

    if ! sh "$TMP_UV_INSTALLER"; then
        printf 'Error: uv installation failed.\n' >&2
        exit 1
    fi

    if ! UV_BIN="$(find_uv)"; then
        printf 'Error: uv installer finished, but the `uv` binary could not be located.\n' >&2
        printf 'Open a new terminal, verify `uv --version`, and run this installer again.\n' >&2
        exit 1
    fi

    if ! verify_uv "$UV_BIN"; then
        printf 'Error: failed to verify uv at %s.\n' "$UV_BIN" >&2
        exit 1
    fi
    printf '  [OK] %s (%s)\n' "$UV_VER" "$UV_BIN"
}

check_no_conflict() {
    conflict=""
    if found_fossils="$(command -v fossils 2>/dev/null)"; then
        conflict="$found_fossils"
    elif [ -e "$TARGET_FOSSILS" ] || [ -L "$TARGET_FOSSILS" ]; then
        conflict="$TARGET_FOSSILS"
    fi

    if [ -n "$conflict" ]; then
        printf '\nFound an existing `fossils` command or file not managed by this uv installation:\n' >&2
        printf '  %s\n\n' "$conflict" >&2
        printf 'Leaving it untouched to avoid overwriting or PATH conflicts.\n' >&2
        printf 'Remove or uninstall it first if you want uv to manage Fossils.\n' >&2
        exit 1
    fi
}

install_fossils() {
    printf '\nInstalling Fossils (PyPI package + uv-managed Python 3.12)...\n'
    if ! "$UV_BIN" tool install --python 3.12 --managed-python fossils; then
        printf '\nError: failed to install Fossils via uv.\n' >&2
        printf 'If your platform does not support uv-managed Python builds, install Python 3.12+ and run:\n' >&2
        printf '  uv tool install --python 3.12 fossils\n' >&2
        exit 1
    fi

    SHELL_UPDATED=1
    if ! "$UV_BIN" tool update-shell; then
        SHELL_UPDATED=0
        printf 'Note: `uv tool update-shell` did not update your shell profile automatically.\n' >&2
    fi
}

verify_installation() {
    install_mode="$1"
    existing_label="${2:-}"
    recorded_entrypoint="${3:-}"

    if [ "$install_mode" = "existing" ]; then
        if [ -z "$recorded_entrypoint" ]; then
            printf '\nError: uv lists fossils as installed, but no `fossils` executable path was recorded.\n\n' >&2
            printf 'To repair the uv installation, run:\n\n  %s\n' "$REINSTALL_CMD" >&2
            exit 1
        fi
        if ! same_file_path "$recorded_entrypoint" "$TARGET_FOSSILS"; then
            printf '\nError: uv recorded the `fossils` executable at a different location than `uv tool dir --bin`:\n' >&2
            printf '  uv recorded:     %s\n' "$recorded_entrypoint" >&2
            printf '  current bin dir: %s\n\n' "$TARGET_FOSSILS" >&2
            printf 'Check UV_TOOL_BIN_DIR or repair the installation with:\n\n  %s\n' "$REINSTALL_CMD" >&2
            exit 1
        fi
    fi

    if [ ! -x "$TARGET_FOSSILS" ] || [ -d "$TARGET_FOSSILS" ]; then
        printf '\nError: Fossils command is missing or not executable at:\n' >&2
        printf '  %s\n\n' "$TARGET_FOSSILS" >&2
        printf 'To repair the uv installation, run:\n\n  %s\n' "$REINSTALL_CMD" >&2
        exit 1
    fi

    if ! INSTALLED_VER="$("$TARGET_FOSSILS" --version 2>/dev/null)" || [ -z "$INSTALLED_VER" ]; then
        printf '\nError: Fossils command at %s failed to run `--version`.\n\n' "$TARGET_FOSSILS" >&2
        printf 'To repair the uv installation, run:\n\n  %s\n' "$REINSTALL_CMD" >&2
        exit 1
    fi
    INSTALLED_VER="$(printf '%s\n' "$INSTALLED_VER" | sed -n '1p')"

    printf '\n  [OK] %s (%s)\n' "$INSTALLED_VER" "$TARGET_FOSSILS"

    hash -r 2>/dev/null || true
    path_fossils="$(command -v fossils 2>/dev/null || true)"

    if [ -n "$path_fossils" ] && ! same_file_path "$path_fossils" "$TARGET_FOSSILS"; then
        printf '\nError: `fossils` in your current PATH resolves to a different location:\n' >&2
        printf '  PATH resolves to: %s\n' "$path_fossils" >&2
        printf '  uv installed at:  %s\n\n' "$TARGET_FOSSILS" >&2
        printf 'Remove the conflicting command or place `%s` earlier in your PATH.\n' "$TOOL_BIN_DIR" >&2
        exit 1
    fi

    if [ "$install_mode" = "existing" ]; then
        printf '\nFossils is already installed via uv (%s).\n' "$existing_label"
        if [ -z "$path_fossils" ]; then
            printf '\nNote: `%s` is not yet in your current PATH.\n' "$TOOL_BIN_DIR"
            printf 'Run `uv tool update-shell` and open a new terminal (or add `%s` to PATH).\n' "$TOOL_BIN_DIR"
        fi
        cat <<'EOF'

To upgrade to the latest release, run:

  uv tool upgrade fossils
EOF
        exit 0
    fi

    printf '\nInstallation complete.\n\n'
    if [ -n "$path_fossils" ]; then
        cat <<'EOF'
Verify the installation with:

  fossils --version

To get started, enter a Git repository and run:

  fossils init
EOF
    else
        if [ "${SHELL_UPDATED:-1}" -eq 0 ]; then
            printf 'Add this directory to your PATH:\n\n  %s\n\n' "$TOOL_BIN_DIR"
        fi
        cat <<'EOF'
Open a new terminal and run:

  fossils --version

To get started, enter a Git repository and run:

  fossils init
EOF
    fi
}

main() {
    cat <<EOF
Fossils Installer

What this script will do:
  - Check local prerequisites: Git, OpenSSH 8.1+ (ssh-keygen -Y), and optional age
  - Check for uv; if missing, ask before downloading the official uv installer from:
    $UV_INSTALLER_URL
  - Use uv to download a uv-managed Python 3.12 and install Fossils from PyPI
  - Register the \`fossils\` command for the current user (no sudo; leaves existing Python untouched)

Checking requirements...

EOF

    check_requirements

    if [ -z "$UV_BIN" ]; then
        install_uv
    fi

    TOOL_BIN_DIR="$("$UV_BIN" tool dir --bin --color never)"
    if [ -z "$TOOL_BIN_DIR" ]; then
        printf 'Error: failed to determine uv tool bin directory via `uv tool dir --bin`.\n' >&2
        exit 1
    fi
    TARGET_FOSSILS="$TOOL_BIN_DIR/fossils"

    if ! uv_tools="$("$UV_BIN" tool list --show-paths --color never)"; then
        printf 'Error: failed to query installed uv tools via `uv tool list --show-paths`.\n' >&2
        exit 1
    fi

    existing_uv_line="$(printf '%s\n' "$uv_tools" | awk '$1 == "fossils" { print; exit }')"
    if [ -n "$existing_uv_line" ]; then
        recorded_entrypoint="$(printf '%s\n' "$uv_tools" | awk '
            $1 == "fossils" { in_pkg = 1; next }
            in_pkg && /^[^[:space:]-]/ { exit }
            in_pkg && $1 == "-" && ($2 == "fossils" || $2 == "fossils.exe") {
                sub(/^[[:space:]]*-[[:space:]]+[^[:space:]]+[[:space:]]+\(/, "")
                sub(/\)[[:space:]]*$/, "")
                print
                exit
            }
        ')"
        verify_installation "existing" "$existing_uv_line" "$recorded_entrypoint"
    fi

    check_no_conflict
    install_fossils
    verify_installation "installed"
}

main "$@"
