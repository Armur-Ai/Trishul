#!/bin/sh
# trishul — Universal Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/Armur-Ai/trishul/main/scripts/install.sh | sh

set -e

REPO="Armur-Ai/trishul"
INSTALL_DIR="${TRISHUL_INSTALL_DIR:-/usr/local/bin}"
BINARY_NAME="trishul"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

info() { printf "${CYAN}→${NC} %s\n" "$1"; }
success() { printf "${GREEN}✓${NC} %s\n" "$1"; }
error() { printf "${RED}✗${NC} %s\n" "$1"; exit 1; }

# Detect OS
detect_os() {
    case "$(uname -s)" in
        Linux*)  echo "linux" ;;
        Darwin*) echo "darwin" ;;
        MINGW*|MSYS*|CYGWIN*) echo "windows" ;;
        *) error "Unsupported OS: $(uname -s)" ;;
    esac
}

# Detect architecture
detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        arm64|aarch64) echo "arm64" ;;
        *) error "Unsupported architecture: $(uname -m)" ;;
    esac
}

# Download helper
fetch() {
    if command -v curl > /dev/null 2>&1; then
        curl -fsSL -o "$2" "$1"
    elif command -v wget > /dev/null 2>&1; then
        wget -qO "$2" "$1"
    else
        error "curl or wget required for installation"
    fi
}

# Get latest release version
get_latest_version() {
    local tmpfile
    tmpfile=$(mktemp)
    if command -v curl > /dev/null 2>&1; then
        curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
            -H "User-Agent: trishul-installer" > "$tmpfile" 2>/dev/null
    elif command -v wget > /dev/null 2>&1; then
        wget -qO "$tmpfile" "https://api.github.com/repos/${REPO}/releases/latest" \
            --header="User-Agent: trishul-installer" 2>/dev/null
    else
        error "curl or wget required for installation"
    fi
    grep '"tag_name"' "$tmpfile" | head -1 | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/'
    rm -f "$tmpfile"
}

# install_one PREFIX BINARY: download PREFIX_<ver>_<os>_<arch>, verify its
# sha256 against checksums.txt (exact filename match), and install BINARY.
install_one() {
    prefix="$1"; bin="$2"
    FILENAME="${prefix}_${TAG}_${OS}_${ARCH}.${EXT}"
    URL="https://github.com/${REPO}/releases/download/${VERSION}/${FILENAME}"
    info "Downloading ${FILENAME}..."
    fetch "$URL" "${TMP_DIR}/${FILENAME}" || return 1

    if [ -s "${TMP_DIR}/checksums.txt" ]; then
        EXPECTED=$(awk -v f="$FILENAME" '$2 == f {print $1}' "${TMP_DIR}/checksums.txt")
        if [ -n "$EXPECTED" ]; then
            ACTUAL=""
            if command -v sha256sum > /dev/null 2>&1; then
                ACTUAL=$(sha256sum "${TMP_DIR}/${FILENAME}" | awk '{print $1}')
            elif command -v shasum > /dev/null 2>&1; then
                ACTUAL=$(shasum -a 256 "${TMP_DIR}/${FILENAME}" | awk '{print $1}')
            fi
            if [ -n "$ACTUAL" ] && [ "$EXPECTED" != "$ACTUAL" ]; then
                error "Checksum mismatch for ${FILENAME}! Expected: ${EXPECTED}, Got: ${ACTUAL}"
            fi
            success "Checksum verified (${FILENAME})"
        fi
    fi

    mkdir -p "${TMP_DIR}/x-${prefix}"
    if [ "$EXT" = "tar.gz" ]; then
        tar -xzf "${TMP_DIR}/${FILENAME}" -C "${TMP_DIR}/x-${prefix}"
    else
        unzip -q "${TMP_DIR}/${FILENAME}" -d "${TMP_DIR}/x-${prefix}"
    fi

    mkdir -p "$INSTALL_DIR" 2>/dev/null || true
    if [ -w "$INSTALL_DIR" ]; then
        mv "${TMP_DIR}/x-${prefix}/${bin}" "${INSTALL_DIR}/${bin}"
        chmod +x "${INSTALL_DIR}/${bin}"
    else
        info "Installing to ${INSTALL_DIR} (requires sudo)..."
        sudo mv "${TMP_DIR}/x-${prefix}/${bin}" "${INSTALL_DIR}/${bin}"
        sudo chmod +x "${INSTALL_DIR}/${bin}"
    fi
    success "${bin} installed to ${INSTALL_DIR}/${bin}"
}

main() {
    OS=$(detect_os)
    ARCH=$(detect_arch)
    VERSION=$(get_latest_version)

    if [ -z "$VERSION" ]; then
        error "Could not determine latest version. Check https://github.com/${REPO}/releases"
    fi

    TAG=$(echo "$VERSION" | sed 's/^v//')
    EXT="tar.gz"
    if [ "$OS" = "windows" ]; then
        EXT="zip"
        BINARY_NAME="trishul.exe"
    fi

    echo ""
    info "trishul installer"
    info "Version:  ${VERSION}"
    info "Platform: ${OS}/${ARCH}"
    echo ""

    TMP_DIR=$(mktemp -d)
    trap 'rm -rf "$TMP_DIR"' EXIT

    CHECKSUM_URL="https://github.com/${REPO}/releases/download/${VERSION}/checksums.txt"
    fetch "$CHECKSUM_URL" "${TMP_DIR}/checksums.txt" 2>/dev/null || true

    # trishul: the CLI, agent hooks and MCP server. trishul-ci: the serverless
    # PR-gate scanner (scan a local repo / a PR diff).
    install_one trishul "$BINARY_NAME"
    CI_BIN="trishul-ci"; [ "$OS" = "windows" ] && CI_BIN="trishul-ci.exe"
    install_one trishul-ci "$CI_BIN" || info "trishul-ci not in this release; skipped"

    echo ""
    success "trishul ${VERSION} installed to ${INSTALL_DIR}/${BINARY_NAME}"
    echo ""
    echo "  Get started:"
    echo "    ${CYAN}trishul init claude${NC} / ${CYAN}codex${NC} / ${CYAN}opencode${NC}   guard your coding agent"
    echo "    ${CYAN}trishul-ci .${NC}         scan the current repo"
    echo "    ${CYAN}trishul doctor${NC}       check tool availability"
    echo "    ${CYAN}trishul --help${NC}       see all commands"
    echo ""

    # Verify it works
    if command -v trishul > /dev/null 2>&1; then
        success "Installation verified — trishul is in your PATH"
    else
        echo "  ${RED}Note:${NC} ${INSTALL_DIR} may not be in your PATH."
        echo "  Add it: export PATH=\"${INSTALL_DIR}:\$PATH\""
    fi
}

main
