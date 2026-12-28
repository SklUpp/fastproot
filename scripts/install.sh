#!/usr/bin/env bash
# install.sh — download, verify, and install fastproot from GitHub Releases.
# Supports Debian/Ubuntu aarch64 and Termux aarch64; the rootfs is not included.
set -euo pipefail

REPO=${FP_REPO:-SklUpp/fastproot}
TAG=${FP_TAG:-}
DOWNLOAD_ONLY=0

usage() {
    cat <<'EOF'
Usage: install.sh [options]

Download fastproot from GitHub Releases, verify SHA256SUMS.txt, and install the
.deb package. Supports Debian/Ubuntu aarch64 (apt/dpkg with root/sudo) and
Termux aarch64 (dpkg without root). The Linux rootfs is not included.

Options:
  --tag TAG          Install a specific release tag (for example v0.1.0)
  --download-only    Verify and keep the .deb in the current directory
  -h, --help         Show this help

Environment:
  FP_REPO            GitHub owner/repo (default: SklUpp/fastproot)
  FP_TAG             Default tag when --tag is not passed
  FP_RELEASE_BASE    Override the release download base URL
EOF
}

die() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

while [ $# -gt 0 ]; do
    case $1 in
        --tag)
            [ $# -ge 2 ] || die "--tag requires a value"
            TAG=$2
            shift 2
            ;;
        --tag=*)
            TAG=${1#*=}
            [ -n "$TAG" ] || die "--tag requires a value"
            shift
            ;;
        --download-only)
            DOWNLOAD_ONLY=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "unknown option: $1"
            ;;
    esac
done

[ "$(uname -s)" = Linux ] || die "Linux/Android is required"
arch=$(uname -m)
case $arch in
    aarch64 | arm64) ;;
    *) die "unsupported architecture: $arch (fastproot requires aarch64)" ;;
esac

is_termux=0
if [ -n "${TERMUX_VERSION:-}" ] || [ "${PREFIX:-}" = /data/data/com.termux/files/usr ]; then
    is_termux=1
fi
if [ "$is_termux" = 1 ]; then
    asset=fastproot_aarch64.deb
else
    asset=fastproot_arm64.deb
fi

if [ -n "${FP_RELEASE_BASE:-}" ]; then
    base=${FP_RELEASE_BASE%/}
elif [ -n "$TAG" ]; then
    base="https://github.com/$REPO/releases/download/$TAG"
else
    base="https://github.com/$REPO/releases/latest/download"
fi

command -v curl >/dev/null 2>&1 || die "curl is required"
tmpbase=${TMPDIR:-}
if [ -z "$tmpbase" ] || [ ! -d "$tmpbase" ]; then
    if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/tmp" ]; then
        tmpbase=$PREFIX/tmp
    else
        tmpbase=/tmp
    fi
fi
tmp=$(mktemp -d "$tmpbase/fastproot-install.XXXXXX") ||
    die "cannot create a temporary directory in $tmpbase"
# mktemp -d is 0700; the apt sandbox user (_apt) must traverse this
# directory to install the downloaded asset.
chmod 0755 -- "$tmp" || die "cannot chmod temporary directory: $tmp"
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

printf 'install.sh: downloading %s\n' "$asset" >&2
curl -fsSL --retry 3 -o "$tmp/$asset" "$base/$asset" ||
    die "download failed: $base/$asset"
curl -fsSL --retry 3 -o "$tmp/SHA256SUMS.txt" "$base/SHA256SUMS.txt" ||
    die "download failed: $base/SHA256SUMS.txt"

sumline=$(awk -v f="$asset" '$2 == f { print; exit }' "$tmp/SHA256SUMS.txt")
[ -n "$sumline" ] || die "checksum for $asset is missing in SHA256SUMS.txt"
printf '%s\n' "$sumline" | (cd "$tmp" && sha256sum -c -) ||
    die "checksum verification failed for $asset"

if [ "$DOWNLOAD_ONLY" = 1 ]; then
    cp -f -- "$tmp/$asset" "./$asset"
    printf 'install.sh: verified %s kept at %s\n' "$asset" "${PWD:-.}/$asset" >&2
    exit 0
fi

if [ "$is_termux" = 1 ]; then
    command -v dpkg >/dev/null 2>&1 || die "dpkg not found; run: pkg install dpkg"
    printf 'install.sh: installing %s with dpkg\n' "$asset" >&2
    dpkg -i "$tmp/$asset"
else
    command -v apt >/dev/null 2>&1 || command -v dpkg >/dev/null 2>&1 ||
        die "apt or dpkg is required"
    as_root() {
        if [ "$(id -u)" = 0 ]; then
            "$@"
        else
            command -v sudo >/dev/null 2>&1 ||
                die "sudo is required (or run as root)"
            sudo "$@"
        fi
    }
    if command -v apt >/dev/null 2>&1; then
        printf 'install.sh: installing %s with apt\n' "$asset" >&2
        (cd "$tmp" && as_root apt install -y "./$asset")
    else
        printf 'install.sh: installing %s with dpkg\n' "$asset" >&2
        as_root dpkg -i "$tmp/$asset"
    fi
fi
printf 'install.sh: installed fastproot; install a rootfs separately if needed\n' >&2
