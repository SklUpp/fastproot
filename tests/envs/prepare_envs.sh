#!/usr/bin/env bash
# Idempotent provisioning of tests/envs/roots managed roots.
# Usage: tests/envs/prepare_envs.sh [--check] [--install] [--force] [--only NAME] [--list]
#   default: extract missing roots (reusing proot-distro's dlcache), then report
#   --check: report root/cache/tool status only; no download, no extraction
#   --install: install the tool set inside every ready root
#   --force: replace an existing (possibly incomplete) root, keeping a .old backup
#   --only NAME: restrict every action to the named root (repeatable)
#   --list: print managed root names, one per line
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
set -u
PREFIX="${PREFIX:-}"
cd "$(dirname "$0")/.." && . ./lib.sh

CACHE="${FP_ENVS_CACHE:-$FPROOT_REPO/tests/envs/cache}"
PD_VER="v4.37.0"
ALPINE_VER="3.21.3"
ALPINE_FILE="alpine-minirootfs-${ALPINE_VER}-aarch64.tar.gz"
ALPINE_URL="https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/$ALPINE_FILE"
NAMES=(debian-trixie ubuntu-questing alpine archlinux fedora opensuse void)

DO_CHECK=0 DO_INSTALL=0 FORCE=0 LIST=0
ONLY=()
while [ $# -gt 0 ]; do
    case $1 in
        --check) DO_CHECK=1 ;;
        --install) DO_INSTALL=1 ;;
        --force) FORCE=1 ;;
        --list) LIST=1 ;;
        --only)
            shift
            [ $# -gt 0 ] || { echo "--only requires a root name" >&2; exit 2; }
            ONLY+=("$1") ;;
        --only=*)
            [ -n "${1#--only=}" ] || { echo "--only requires a root name" >&2; exit 2; }
            ONLY+=("${1#--only=}") ;;
        -h|--help)
            sed -n '2,9p' "$SELF" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

if [ "$LIST" = 1 ]; then
    printf '%s\n' "${NAMES[@]}"
    exit 0
fi

if [ "${#ONLY[@]}" -gt 0 ]; then
    for n in "${ONLY[@]}"; do
        case " ${NAMES[*]} " in
            *" $n "*) ;;
            *) echo "unknown environment: $n (known: ${NAMES[*]})" >&2; exit 2 ;;
        esac
    done
    NAMES=("${ONLY[@]}")
fi

DEB_PKGS="build-essential curl wget openssl rsync openssh-client vim file strace procps util-linux sqlite3 perl git python3 xz-utils zstd gawk tzdata"
DEB_OPT="clang lld cmake ninja-build gdb nodejs npm golang-go rustc cargo default-jdk-headless ruby php-cli pkg-config autoconf automake libtool bison flex meson tmux patchelf rpm"
ALP_PKGS="build-base curl wget openssl rsync openssh-client vim file strace procps util-linux sqlite lua5.4 perl git python3 xz zstd gawk tzdata"
ALP_OPT="clang19 lld cmake ninja-build gdb nodejs npm go rust cargo openjdk17-jdk ruby php83 pkgconf autoconf automake libtool bison flex meson tmux patchelf"
ARCH_PKGS="base-devel curl wget openssl rsync openssh vim file strace procps-ng util-linux sqlite lua perl git python xz zstd gawk tzdata"
ARCH_OPT="clang lld cmake ninja gdb nodejs npm go rust jdk-openjdk ruby php pkgconf autoconf automake libtool bison flex meson tmux patchelf"
FED_PKGS="gcc gcc-c++ make curl wget openssl rsync openssh-clients vim-enhanced file strace procps-ng util-linux sqlite perl git python3 xz zstd gawk tzdata coreutils diffutils tar gzip glibc-static"
FED_OPT="clang lld cmake ninja-build gdb nodejs npm golang rust cargo java-17-openjdk-headless ruby php-cli pkgconf autoconf automake libtool bison flex meson tmux patchelf rpm"
SUSE_PKGS="gcc gcc-c++ make curl wget openssl rsync openssh-clients vim file strace procps util-linux sqlite3 perl git python3 xz zstd gawk timezone"
SUSE_OPT="clang lld cmake ninja gdb nodejs npm go rust cargo java-17-openjdk-headless ruby php8-cli pkg-config autoconf automake libtool bison flex meson tmux patchelf"
VOID_PKGS="base-devel curl wget openssl rsync openssh vim file strace procps-ng util-linux sqlite lua perl git python3 xz zstd gawk tzdata"
VOID_OPT="clang lld cmake ninja gdb nodejs npm go rust cargo openjdk ruby php pkg-config autoconf automake libtool bison flex meson tmux patchelf"
PROBE_BINS="gcc make curl wget openssl rsync ssh vim file strace ps mount sqlite3 git python3 xz zstd gawk node go cargo rustc java ruby php cmake ninja gdb"

base_name() { # <name> -> archive basename
    case $1 in
        alpine) echo "$ALPINE_FILE" ;;
        *) echo "$1-aarch64-pd-${PD_VER}.tar.xz" ;;
    esac
}

url_for() { # <name>: primary (dlcache-compatible) URL
    case $1 in
        alpine) echo "$ALPINE_URL" ;;
        *) echo "https://github.com/termux/proot-distro/releases/download/${PD_VER}/$(base_name "$1")" ;;
    esac
}

alt_url_for() { # <name>: fallback URL when the pinned release tag is gone
    case $1 in
        debian-trixie) echo "https://github.com/termux/proot-distro/releases/download/v4.29.0/debian-trixie-aarch64-pd-v4.29.0.tar.xz" ;;
        ubuntu-questing) echo "https://github.com/termux/proot-distro/releases/download/v4.30.1/ubuntu-questing-aarch64-pd-v4.30.1.tar.xz" ;;
        archlinux|fedora|opensuse|void) echo "https://github.com/termux/proot-distro/releases/download/v4.29.0/$1-aarch64-pd-v4.29.0.tar.xz" ;;
        *) ;;
    esac
}

strip_for() { # <name> -> tar --strip-components
    case $1 in
        alpine) echo 0 ;;
        *) echo 1 ;;
    esac
}

root_ready() { # <name>
    local r="$ENVROOT/$1"
    [ -f "$r/etc/os-release" ] || [ -f "$r/etc/alpine-release" ]
}

archive_path() { # <name>: proot-distro dlcache first, then local cache
    local base pd
    base=$(base_name "$1")
    pd="$PREFIX/var/lib/proot-distro/dlcache/$base"
    if [ -f "$pd" ]; then echo "$pd"
    elif [ -f "$CACHE/$base" ]; then echo "$CACHE/$base"
    else echo "$CACHE/$base"
    fi
}

fetch_archive() { # <name> -> path (downloading into CACHE when absent)
    local name=$1 src base url tmp
    src=$(archive_path "$name")
    [ -f "$src" ] && { echo "$src"; return 0; }

    mkdir -p "$CACHE" || return 1
    base=$(base_name "$name")
    tmp="$CACHE/.$base.part.$$"
    local ok=0 url
    for url in $(url_for "$name") $(alt_url_for "$name"); do
        printf 'download %s\n  <- %s\n' "$base" "$url" >&2
        if command -v curl >/dev/null 2>&1; then
            curl -fL --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 900 \
                -o "$tmp" "$url" && { ok=1; break; }
        elif command -v wget >/dev/null 2>&1; then
            wget -q --timeout=60 --tries=3 -O "$tmp" "$url" && { ok=1; break; }
        else
            echo "curl/wget required to download $base" >&2
            return 1
        fi
        rm -f "$tmp"
    done
    [ "$ok" = 1 ] || { rm -f "$tmp"; return 1; }
    mv "$tmp" "$CACHE/$base" || return 1
    echo "$CACHE/$base"
}

extract_root() { # <name> <archive>
    local name=$1 src=$2 dest="$ENVROOT/$1" strip tmp
    strip=$(strip_for "$name")
    tmp="$ENVROOT/.$name.extract.$$"
    rm -rf "$tmp"; mkdir -p "$tmp" || return 1
    printf 'extract %s (strip=%s)\n' "$src" "$strip" >&2
    local tar_cmd=(tar) fell_back=0
    if [ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
        tar_cmd=(sudo tar)
    fi
    case $src in
        *.tar.xz) "${tar_cmd[@]}" -xJf "$src" --strip-components="$strip" -C "$tmp" ;;
        *.tar.gz|*.tgz) "${tar_cmd[@]}" -xzf "$src" --strip-components="$strip" -C "$tmp" ;;
        *) echo "unknown archive type: $src" >&2; rm -rf "$tmp"; return 1 ;;
    esac
    if [ $? -ne 0 ]; then
        # Non-root hosts cannot mknod dev/*; the guest binds /dev anyway.
        rm -rf "$tmp"; mkdir -p "$tmp" || return 1
        case $src in
            *.tar.xz) tar -xJf "$src" --strip-components="$strip" -C "$tmp" --exclude='dev/*' ;;
            *.tar.gz|*.tgz) tar -xzf "$src" --strip-components="$strip" -C "$tmp" --exclude='dev/*' ;;
        esac || { rm -rf "$tmp"; return 1; }
        mkdir -p "$tmp/dev" || { rm -rf "$tmp"; return 1; }
        fell_back=1
    fi
    if [ "$fell_back" = 0 ] && [ "${tar_cmd[0]}" = sudo ]; then
        sudo chown -R "$(id -u):$(id -g)" "$tmp" || true
    fi
    # Some proot-distro archives carry 0500 root-owned directories.  The
    # runtime fakes uid 0 but host DAC still applies, so package managers
    # could not create files under /usr.  Give the extracting owner write
    # access while preserving executable bits.
    chmod -R u+rwX "$tmp" 2>/dev/null || true

    if [ -e "$dest" ] || [ -L "$dest" ]; then
        if [ "$FORCE" = 1 ]; then
            fp_move_aside "$dest" "$dest.old" >/dev/null || { rm -rf "$tmp"; return 1; }
        else
            echo "$dest exists but is not a valid root; rerun with --force" >&2
            rm -rf "$tmp"
            return 1
        fi
    fi
    mv "$tmp" "$dest" || { rm -rf "$tmp"; return 1; }
}

probe_tools() { # <name> -> space-separated missing binaries (+ tzdata marker)
    local r="$ENVROOT/$1"
    fp_sh "$r" "
        for b in $PROBE_BINS; do
            command -v \"\$b\" >/dev/null 2>&1 || printf '%s ' \"\$b\"
        done
        [ -e /usr/share/zoneinfo/UTC ] || printf 'tzdata '
    " 2>/dev/null
}

report_root() { # <name>
    local n=$1 r="$ENVROOT/$1" src missing size
    src=$(archive_path "$n")
    if root_ready "$n"; then
        size=$(du -sh "$r" 2>/dev/null | cut -f1)
        printf 'ROOT  %-16s ready  %-6s %s/%s pkg=%s\n' "$n" "${size:-?}" \
            "$(fp_distro "$r")" "$(fp_libc "$r")" "$(fp_pkg "$r")"
        missing=$(probe_tools "$n")
        if [ -n "$missing" ]; then
            printf 'TOOLS %-16s missing: %s\n' "$n" "$missing"
        else
            printf 'TOOLS %-16s complete\n' "$n"
        fi
    elif [ -e "$r" ]; then
        printf 'ROOT  %-16s INCOMPLETE (use --force)\n' "$n"
    else
        printf 'ROOT  %-16s missing\n' "$n"
    fi
    if [ -f "$src" ]; then
        printf 'CACHE %-16s %s\n' "$n" "$src"
    else
        printf 'CACHE %-16s absent (would download)\n' "$n"
    fi
}

install_tools() { # <name>
    local n=$1 r="$ENVROOT/$1" pm core opt p rc=0
    pm=$(fp_pkg "$r")
    case $pm in
        apt-get) core=$DEB_PKGS; opt=$DEB_OPT ;;
        apk)     core=$ALP_PKGS; opt=$ALP_OPT ;;
        pacman)  core=$ARCH_PKGS; opt=$ARCH_OPT ;;
        dnf)     core=$FED_PKGS; opt=$FED_OPT ;;
        zypper)  core=$SUSE_PKGS; opt=$SUSE_OPT ;;
        xbps-install) core=$VOID_PKGS; opt=$VOID_OPT ;;
        *) echo "no supported package manager in $n" >&2; return 1 ;;
    esac

    case $pm in
        apt-get)
            fp_sh "$r" "export DEBIAN_FRONTEND=noninteractive; apt-get update &&
                apt-get install -y --no-install-recommends -o Acquire::Retries=3 $core" || rc=1
            for p in $opt; do
                fp_sh "$r" "export DEBIAN_FRONTEND=noninteractive; \
                    timeout 600 apt-get install -y --no-install-recommends $p" >/dev/null 2>&1 || true
            done ;;
        apk)
            fp_sh "$r" "apk update && apk add --no-cache $core" || rc=1
            for p in $opt; do
                fp_sh "$r" "timeout 600 apk add --no-cache $p" >/dev/null 2>&1 || true
            done ;;
        pacman)
            fp_sh "$r" "pacman -Syu --noconfirm && pacman -S --noconfirm --needed $core" || rc=1
            for p in $opt; do
                fp_sh "$r" "timeout 600 pacman -S --noconfirm --needed $p" >/dev/null 2>&1 || true
            done ;;
        dnf)
            # systemd-sysusers cannot copy /etc/group permissions reliably in
            # a translated rootfs.  Fedora ships a compatibility shell helper;
            # it keeps all other scriptlets active and is best-effort by design.
            if [ -x "$r/usr/lib/rpm/sysusers.sh" ]; then
                mkdir -p "$r/etc/rpm" &&
                    printf '%%__systemd_sysusers /usr/lib/rpm/sysusers.sh\n' \
                        > "$r/etc/rpm/macros.fastproot"
            fi
            fp_sh "$r" "dnf -y --setopt=install_weak_deps=False install $core" || rc=1
            for p in $opt; do
                fp_sh "$r" "timeout 600 dnf -y --setopt=install_weak_deps=False install $p" >/dev/null 2>&1 || true
            done ;;
        zypper)
            fp_sh "$r" "zypper --non-interactive --no-recommends install $core" || rc=1
            for p in $opt; do
                fp_sh "$r" "timeout 600 zypper --non-interactive --no-recommends install $p" >/dev/null 2>&1 || true
            done ;;
        xbps-install)
            fp_sh "$r" "xbps-install -S && xbps-install -y $core" || rc=1
            for p in $opt; do
                fp_sh "$r" "timeout 600 xbps-install -y $p" >/dev/null 2>&1 || true
            done ;;
    esac
    return $rc
}

status=0
missing_roots=0
for n in "${NAMES[@]}"; do
    if root_ready "$n"; then
        printf '== %s: already prepared\n' "$n"
        continue
    fi
    if [ "$DO_CHECK" = 1 ]; then
        # Core roots gate run_all; extra distros are reported but optional
        # unless explicitly requested with --only.
        required=0
        case "$n" in debian-trixie|ubuntu-questing|alpine) required=1 ;; esac
        case " ${ONLY[*]:-} " in *" $n "*) required=1 ;; esac
        [ "$required" = 1 ] && missing_roots=$((missing_roots + 1))
        continue
    fi
    src=$(fetch_archive "$n") || { echo "failed to obtain archive for $n" >&2; status=1; continue; }
    extract_root "$n" "$src" || { echo "failed to extract $n" >&2; status=1; continue; }
    root_ready "$n" || { echo "extracted $n but root marker missing" >&2; status=1; }
done

for n in "${NAMES[@]}"; do
    report_root "$n"
done

if [ "$DO_INSTALL" = 1 ]; then
    for n in "${NAMES[@]}"; do
        root_ready "$n" || { echo "cannot install into $n: root not ready" >&2; status=1; continue; }
        chmod -R u+rwX "$ENVROOT/$n" 2>/dev/null || true
        printf '== %s: installing tools\n' "$n"
        install_tools "$n" || { echo "package install failed for $n" >&2; status=1; }
    done
fi

if [ "$DO_CHECK" = 1 ] && [ "$missing_roots" -ne 0 ]; then
    echo "prepare_envs: $missing_roots root(s) missing (run without --check to fetch)" >&2
    status=1
fi

exit "$status"
