#!/usr/bin/env bash
# Real-application scenarios inside a DISPOSABLE Debian rootfs:
# apt/dpkg lifecycle, NSS/DNS, PTY, locale, sparse I/O + syscalls, a live
# nginx daemon, fake-root security boundaries, and concurrent package locks.
# Usage: tests/apps_matrix.sh [--quick] [--root DIR] [--only NAME[,NAME]] [--list]
#   --quick   skip apt full-upgrade and the nginx daemon
#   --root    disposable root (default $ENVROOT/debian-upgrade, auto-created)
#   --only    run a comma-separated subset of scenarios
# Every scenario runs under a host-side timeout; on failure its output tail and
# the failing command are printed. debian-trixie is never used or modified.
#
# The root is DISPOSABLE and gitignored: tests/envs/.gitignore ignores roots/,
# so tests/envs/roots/debian-upgrade never shows up in git status.
# It is auto-created from the proot-distro dlcache tar when missing. Reset it
# (e.g. after a failed apt run left dpkg half-configured) with:
#   rm -rf tests/envs/roots/debian-upgrade
# and the next run extracts a pristine copy; or pass --root DIR to use another
# disposable tree. Never point --root at tests/envs/roots/debian-trixie.
set -u
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
cd "$(dirname "$0")" && . ./lib.sh

QUICK=0 ONLY="" ONE="" ROOT_OPT="" ROOT_SET=0
if [ -n "${PREFIX:-}" ]; then TMPBASE="${TMPDIR:-$PREFIX/tmp}"; else TMPBASE="${TMPDIR:-/tmp}"; fi
mkdir -p "$TMPBASE" 2>/dev/null || { echo "cannot create TMPBASE: $TMPBASE" >&2; exit 2; }
PD_TAR="${PREFIX:-/nonexistent}/var/lib/proot-distro/dlcache/debian-trixie-aarch64-pd-v4.37.0.tar.xz"

# apt_reinstall is last: it exercises the full apt/dpkg configure path
# (including shebang scripts, whose $0 spelling the loader preserves via
# script_spelling in resolve_inner), and a failed configure must not
# poison the other apt-based scenarios.
SCENARIOS=(apt_upgrade nss_dns pty locale_i18n io_sparse_syscalls \
           nginx_daemon locks_concurrent security_root dpkg_configure apt_reinstall)
declare -A TMO=(
    [apt_upgrade]=600 [apt_reinstall]=300 [dpkg_configure]=120 [nss_dns]=300
    [pty]=120 [locale_i18n]=120 [io_sparse_syscalls]=420 [nginx_daemon]=420
    [security_root]=120 [locks_concurrent]=240
)
QUICK_SKIP=" apt_upgrade nginx_daemon "

while [ $# -gt 0 ]; do
    case $1 in
        --quick) QUICK=1 ;;
        --root)
            [ $# -ge 2 ] || { echo "--root needs DIR" >&2; exit 2; }
            ROOT_OPT=$2; ROOT_SET=1; shift ;;
        --only)
            [ $# -ge 2 ] || { echo "--only needs NAME[,NAME]" >&2; exit 2; }
            ONLY=$2; shift ;;
        --one)
            [ $# -ge 2 ] || { echo "--one needs NAME" >&2; exit 2; }
            ONE=$2; shift ;;
        --list) printf '%s\n' "${SCENARIOS[@]}"; exit 0 ;;
        -h|--help) sed -n '2,18p' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
# Independent root: reject empty/relative/"/" and the read-only reference root
# before anything can write through a user-supplied path.
if [ "$ROOT_SET" = 1 ]; then ROOT=$ROOT_OPT
elif [ -n "${APPS_ROOT:-}" ]; then ROOT=$APPS_ROOT
else ROOT="$ENVROOT/debian-upgrade"; fi
[ -n "$ROOT" ] || { echo "--root needs a non-empty DIR" >&2; exit 2; }
case "$ROOT" in /*) ;; *) echo "--root must be an absolute path: $ROOT" >&2; exit 2 ;; esac
command -v realpath >/dev/null 2>&1 || { echo "realpath(1) is required" >&2; exit 2; }
ROOT=$(realpath -m -- "$ROOT") || { echo "cannot normalize --root: $ROOT" >&2; exit 2; }
case "$ROOT" in
    /) echo "refusing to use / as root" >&2; exit 2 ;;
    */debian-trixie|*/debian-trixie/*)
        echo "refusing to use debian-trixie (read-only reference root): $ROOT" >&2; exit 2 ;;
esac

if [ -n "$ONLY" ]; then
    IFS=',' read -r -a _only_names <<<"$ONLY"
    for _n in "${_only_names[@]}"; do
        [ -n "$_n" ] || { echo "empty scenario name in --only: '$ONLY'" >&2; exit 2; }
        _known=0
        for _s in "${SCENARIOS[@]}"; do [ "$_n" = "$_s" ] && { _known=1; break; }; done
        [ "$_known" = 1 ] || {
            echo "unknown scenario in --only: $_n" >&2
            echo "known: ${SCENARIOS[*]}" >&2
            exit 2
        }
    done
fi

# One EXIT trap for every cleanup, so scenarios can add theirs without
# clobbering the nice-wrapper removal.
CLEANUP_CMDS=()
_cleanup_run() { local c; for c in "${CLEANUP_CMDS[@]:-}"; do eval "$c"; done; }
cleanup_add() { CLEANUP_CMDS+=("$1"); }
trap _cleanup_run EXIT

# Parent constraint: run heavy guest work at low priority, sequentially.
if command -v nice >/dev/null 2>&1; then
    _nice_fp="$TMPBASE/apps_matrix_nice.$$"
    printf '#!/bin/sh\nexec nice -n 10 "%s" "$@"\n' "$FP" > "$_nice_fp"
    chmod 755 "$_nice_fp"; FP="$_nice_fp"
    cleanup_add "rm -f '$_nice_fp'"
fi

fail() { printf 'FAIL %s\n' "$*"; exit 1; }
note() { printf 'NOTE %s\n' "$*"; }
g()    { fp_sh "$ROOT" "$@"; }

g_ok() { # g_ok <label> <guest script>: echo output, fail on nonzero rc
    local label=$1 script=$2 out rc
    out=$(fp_sh "$ROOT" "$script" 2>&1); rc=$?
    printf '%s\n' "$out"
    [ "$rc" -eq 0 ] || fail "$label rc=$rc"
}

ensure_root() {
    if [ -f "$ROOT/etc/debian_version" ] && [ -x "$ROOT/bin/sh" ]; then
        return 0
    fi
    if [ -e "$ROOT" ]; then
        echo "refusing to replace existing dir; remove it yourself: $ROOT" >&2
        echo "it is not a Debian root (needs etc/debian_version and bin/sh)" >&2
        exit 2
    fi
    [ -f "$PD_TAR" ] || {
        echo "missing rootfs archive: $PD_TAR" >&2
        echo "the suite needs a DISPOSABLE Debian root at $ROOT; provision it with:" >&2
        echo "  mkdir -p \"$(dirname "$ROOT")\"" >&2
        echo "  tar -xJf \"$PD_TAR\" --strip-components=1 -C \"$ROOT\"" >&2
        echo "or fetch debian-trixie-aarch64-pd-v4.37.0.tar.xz into \$PREFIX/var/lib/proot-distro/dlcache/" >&2
        exit 2
    }
    command -v tar >/dev/null 2>&1 || { echo "tar is required to create $ROOT" >&2; exit 2; }
    echo "=== create disposable root $ROOT from $PD_TAR"
    local tmp="$ROOT.extract.$$"
    rm -rf "$tmp"
    mkdir -p "$(dirname "$ROOT")" "$tmp" || { rm -rf "$tmp"; echo "cannot create $tmp" >&2; exit 2; }
    tar -xJf "$PD_TAR" --strip-components=1 -C "$tmp" ||
        { rm -rf "$tmp"; echo "extraction failed: $PD_TAR" >&2; exit 2; }
    [ -f "$tmp/etc/debian_version" ] && [ -x "$tmp/bin/sh" ] ||
        { rm -rf "$tmp"; echo "extracted archive is not a Debian root: $PD_TAR" >&2; exit 2; }
    mv "$tmp" "$ROOT" || { rm -rf "$tmp"; echo "cannot move $tmp to $ROOT" >&2; exit 2; }
}

apt_ready() { fp_sh "$ROOT" 'ls /var/lib/apt/lists/*Packages >/dev/null 2>&1'; }

apt_install() { # apt_install <pkgs...>
    apt_ready || g_ok "apt-get update" \
        'timeout 300 env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=1 update -q'
    g_ok "apt-get install $*" \
        "timeout 300 env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=1 install -y -q --no-install-recommends $*"
}

need_pkg() { # need_pkg <bin> <pkgs...>
    local bin=$1; shift
    fp_sh "$ROOT" "command -v $bin >/dev/null 2>&1" && return 0
    apt_install "$@"
    fp_sh "$ROOT" "command -v $bin >/dev/null 2>&1" || fail "$bin still missing after install $*"
}

prepare_work() {
    mkdir -p "$ROOT/work/apps/www" "$ROOT/tmp" ||
        { echo "prepare_work: cannot create work dirs under $ROOT" >&2; exit 2; }
    # proot-distro login normally seeds /etc/hosts; the bare tar has none.
    if [ ! -f "$ROOT/etc/hosts" ]; then
        printf '127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n' > "$ROOT/etc/hosts" ||
            { echo "prepare_work: cannot write $ROOT/etc/hosts" >&2; exit 2; }
    fi
    printf 'fastproot-nginx-ok\n' > "$ROOT/work/apps/www/index.html" ||
        { echo "prepare_work: cannot write $ROOT/work/apps/www/index.html" >&2; exit 2; }

    cat > "$ROOT/work/apps/dns.py" <<'PY'
import socket, sys
NAMES = {socket.AF_INET: "AF_INET", socket.AF_INET6: "AF_INET6"}
def probe(name, port, both=False):
    infos = socket.getaddrinfo(name, port)
    fams = sorted({i[0] for i in infos})
    assert socket.AF_INET in fams or socket.AF_INET6 in fams, (name, fams)
    if both:
        assert socket.AF_INET in fams and socket.AF_INET6 in fams, (name, fams)
    print("%s ok %s" % (name, [NAMES.get(f, str(f)) for f in fams]))
probe("localhost", 22, both=True)
if len(sys.argv) > 1:
    probe(sys.argv[1], 80)
print("dns-ok")
PY

    cat > "$ROOT/work/apps/pty_fork.py" <<'PY'
import os, pty
pid, fd = pty.fork()
if pid == 0:
    os.execv("/bin/sh", ["sh", "-c", "stty rows 33 cols 77; tty; stty size"])
data = b""
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    data += chunk
_, st = os.waitpid(pid, 0)
text = data.decode("utf-8", "replace")
print(text, end="")
assert "/dev/pts/" in text, text
assert "33 77" in text, text
assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, st
print("pty-ok")
PY

    cat > "$ROOT/work/apps/syscalls.c" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int fill(const char *p, size_t n) {
    int fd = open(p, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) return -1;
    char buf[65536];
    for (size_t i = 0; i < sizeof buf; i++) buf[i] = (char)(i * 31 + 7);
    while (n) {
        size_t k = n < sizeof buf ? n : sizeof buf;
        if (write(fd, buf, k) != (ssize_t)k) { close(fd); return -1; }
        n -= k;
    }
    close(fd);
    return 0;
}

static int same(const char *a, const char *b, size_t n) {
    int fa = open(a, O_RDONLY), fb = open(b, O_RDONLY);
    if (fa < 0 || fb < 0) return -1;
    char x[65536], y[65536];
    while (n) {
        size_t k = n < sizeof x ? n : sizeof x;
        if (read(fa, x, k) != (ssize_t)k) return -2;
        if (read(fb, y, k) != (ssize_t)k) return -2;
        if (memcmp(x, y, k)) return -3;
        n -= k;
    }
    close(fa); close(fb);
    return 0;
}

int main(void) {
    const size_t N = 1u << 20;
    int fails = 0;
    if (fill("/tmp/sc.src", N)) { perror("fill"); return 1; }

    {   /* sendfile: file -> file */
        int in = open("/tmp/sc.src", O_RDONLY);
        int out = open("/tmp/sc.sendfile", O_CREAT | O_TRUNC | O_WRONLY, 0644);
        off_t off = 0;
        ssize_t r = sendfile(out, in, &off, N);
        if (r == (ssize_t)N && same("/tmp/sc.src", "/tmp/sc.sendfile", N) == 0)
            printf("sendfile: ok bytes=%zd\n", r);
        else { printf("sendfile: fail r=%zd errno=%d\n", r, errno); fails++; }
        close(in); close(out);
    }

    {   /* splice: file -> pipe -> file, chunked to pipe capacity */
        int in = open("/tmp/sc.src", O_RDONLY);
        int out = open("/tmp/sc.splice", O_CREAT | O_TRUNC | O_WRONLY, 0644);
        int p[2];
        size_t left = N; ssize_t total = 0; ssize_t bad = 0;
        if (pipe(p) != 0) { bad = -1; }
        while (!bad && left) {
            ssize_t a = splice(in, NULL, p[1], NULL, left, SPLICE_F_MOVE);
            if (a <= 0) { bad = a; break; }
            ssize_t b = splice(p[0], NULL, out, NULL, a, SPLICE_F_MOVE);
            if (b != a) { bad = b; break; }
            total += b; left -= b;
        }
        if (!bad && total == (ssize_t)N && same("/tmp/sc.src", "/tmp/sc.splice", N) == 0)
            printf("splice: ok bytes=%zd\n", total);
        else { printf("splice: fail total=%zd errno=%d\n", total, errno); fails++; }
        close(in); close(out); close(p[0]); close(p[1]);
    }

    {   /* copy_file_range: file -> file */
        int in = open("/tmp/sc.src", O_RDONLY);
        int out = open("/tmp/sc.cfr", O_CREAT | O_TRUNC | O_WRONLY, 0644);
        ssize_t r = copy_file_range(in, NULL, out, NULL, N, 0);
        if (r == (ssize_t)N && same("/tmp/sc.src", "/tmp/sc.cfr", N) == 0)
            printf("copy_file_range: ok bytes=%zd\n", r);
        else if (r < 0 && (errno == EOPNOTSUPP || errno == EINVAL ||
                           errno == EXDEV || errno == ENOSYS))
            printf("copy_file_range: unsupported errno=%d\n", errno);
        else { printf("copy_file_range: fail r=%zd errno=%d\n", r, errno); fails++; }
        close(in); close(out);
    }

    {   /* mmap MAP_SHARED + msync + visibility through the fd in a child */
        int fd = open("/tmp/sc.mmap", O_CREAT | O_TRUNC | O_RDWR, 0644);
        if (fd < 0 || ftruncate(fd, 4096) != 0) { perror("mmap-setup"); return 1; }
        char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) { printf("msync: fail mmap errno=%d\n", errno); fails++; }
        else {
            int ms; pid_t c; int st = 0;
            memcpy(p, "shared-data", 11);
            ms = msync(p, 4096, MS_SYNC);
            c = fork();
            if (c == 0) {
                char b[12] = {0};
                ssize_t r = pread(fd, b, 11, 0);
                _exit(r == 11 && memcmp(b, "shared-data", 11) == 0 ? 0 : 1);
            }
            waitpid(c, &st, 0);
            if (ms == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0)
                printf("msync: ok\n");
            else { printf("msync: fail ms=%d st=%d\n", ms, st); fails++; }
            munmap(p, 4096);
        }
        close(fd);
    }
    printf("syscalls-done fails=%d\n", fails);
    return fails ? 1 : 0;
}
C

    cat > "$ROOT/work/apps/nginx_test.sh" <<'SH'
#!/bin/sh
# Start nginx-light on 127.0.0.1:80 (fall back to 8080 if the host denies
# privileged binds), fetch the index, stop the master, prove no leftovers.
ok=0
PORT=
for try in 80 8080; do
    cat > /tmp/ngx.conf <<EOF
pid /tmp/ngx.pid;
error_log /tmp/ngx.err notice;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path /tmp/ngx-body;
    proxy_temp_path /tmp/ngx-proxy;
    fastcgi_temp_path /tmp/ngx-fastcgi;
    uwsgi_temp_path /tmp/ngx-uwsgi;
    scgi_temp_path /tmp/ngx-scgi;
    server {
        listen 127.0.0.1:$try;
        root /work/apps/www;
        location / { }
    }
}
EOF
    nginx -c /tmp/ngx.conf -g 'daemon off;' &
    pid=$!
    i=0
    while [ "$i" -lt 60 ]; do
        if curl -fsS --max-time 2 "http://127.0.0.1:$try/" -o /tmp/ngx.index 2>/dev/null; then
            ok=1; break
        fi
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.2
    done
    if [ "$ok" = 1 ]; then PORT=$try; break; fi
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
done
if [ "$ok" != 1 ]; then
    echo "nginx did not serve on 80 or 8080"
    cat /tmp/ngx.err 2>/dev/null | tail -n 15
    exit 1
fi
echo "serving port=$PORT"
grep -q fastproot-nginx-ok /tmp/ngx.index || { echo "bad index:"; cat /tmp/ngx.index; exit 1; }
# Capture the workers before signaling: once the master exits they are
# reparented, so a post-hoc ppid scan could never detect a leftover.
kids=
for d in /proc/[0-9]*; do
    pp=$(awk '{print $4}' "$d/stat" 2>/dev/null) || continue
    [ "$pp" = "$pid" ] && kids="$kids ${d#/proc/}"
done
kill "$pid"
wait "$pid" 2>/dev/null
sleep 0.3
[ -d "/proc/$pid" ] && { echo "nginx master still alive"; exit 1; }
i=0
while [ "$i" -lt 20 ]; do
    alive=
    for c in $kids; do [ -d "/proc/$c" ] && alive="$alive $c"; done
    [ -z "$alive" ] && break
    i=$((i + 1)); sleep 0.1
done
[ -n "$alive" ] && { echo "leftover children:$alive"; exit 1; }
wk=0
for c in $kids; do wk=$((wk + 1)); done
echo "daemon-ok port=$PORT workers=$wk"
SH

    cat > "$ROOT/work/apps/flock_inc.sh" <<'SH'
#!/bin/sh
# 20 serialized read-modify-write cycles through flock(1).
i=0
while [ "$i" -lt 20 ]; do
    flock /tmp/lockfile -c 'v=$(cat /tmp/lockctr); echo $((v + 1)) > /tmp/lockctr'
    i=$((i + 1))
done
SH
    chmod 755 "$ROOT/work/apps/nginx_test.sh" "$ROOT/work/apps/flock_inc.sh" ||
        { echo "prepare_work: chmod failed under $ROOT/work/apps" >&2; exit 2; }
    local f
    for f in dns.py pty_fork.py syscalls.c nginx_test.sh flock_inc.sh; do
        [ -s "$ROOT/work/apps/$f" ] ||
            { echo "prepare_work: fixture $f missing under $ROOT/work/apps" >&2; exit 2; }
    done
}

# ---------------------------------------------------------------- scenarios

sc_apt_upgrade() {
    g_ok "apt-get update" \
        'timeout 300 env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=1 update -q'
    local out rc
    out=$(fp_sh "$ROOT" 'timeout 570 env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=1 full-upgrade -y -q' 2>&1); rc=$?
    printf '%s\n' "$out" | tail -n 40
    [ "$rc" -eq 0 ] || fail "apt-get full-upgrade rc=$rc"
    printf '%s\n' "$out" | grep -q 'Errors were encountered' && fail "full-upgrade: 'Errors were encountered'"
    local audit
    audit=$(fp_sh "$ROOT" 'dpkg --audit' 2>&1)
    [ -z "$audit" ] || fail "dpkg --audit after upgrade: $audit"
    note "upgrade ok; debian $(fp_sh "$ROOT" 'cat /etc/debian_version')"
}

sc_apt_reinstall() {
    g_ok "apt-get update" \
        'timeout 300 env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=1 update -q'
    local out rc
    out=$(fp_sh "$ROOT" 'timeout 300 env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=1 --reinstall install -y -q coreutils openssh-client tzdata' 2>&1); rc=$?
    printf '%s\n' "$out" | tail -n 40
    [ "$rc" -eq 0 ] || fail "apt-get --reinstall rc=$rc"
    printf '%s\n' "$out" | grep -q 'Errors were encountered' && fail "reinstall: 'Errors were encountered'"
    printf '%s\n' "$out" | grep -Eq 'subprocess .*(post|pre)-installation script returned error|dpkg: error' \
        && fail "reinstall: postinst/dpkg error in output"
    local setups
    setups=$(printf '%s\n' "$out" | grep -Ec '^Setting up (coreutils|openssh-client|tzdata)[ :]')
    [ "$setups" -ge 3 ] || fail "expected 3 'Setting up' lines, got $setups"
    local audit
    audit=$(fp_sh "$ROOT" 'dpkg --audit' 2>&1)
    [ -z "$audit" ] || fail "dpkg --audit after reinstall: $audit"
    [ -f "$ROOT/usr/share/zoneinfo/Europe/Moscow" ] || fail "tzdata trigger did not install zoneinfo"
    local st
    st=$(fp_sh "$ROOT" "dpkg-query -W -f='\${Status}' tzdata" 2>&1)
    [ "$st" = "install ok installed" ] || fail "tzdata status='$st'"
    note "reinstall ok; postinst/triggers complete"
}

sc_dpkg_configure() {
    g_ok "dpkg --configure -a (1st)" 'dpkg --configure -a'
    g_ok "dpkg --configure -a (2nd)" 'dpkg --configure -a'
    local audit
    audit=$(fp_sh "$ROOT" 'dpkg --audit' 2>&1)
    [ -z "$audit" ] || fail "dpkg --audit: $audit"
    note "dpkg --configure -a idempotent"
}

sc_nss_dns() {
    need_pkg python3 python3-minimal
    local out
    out=$(fp_sh "$ROOT" 'getent hosts localhost' 2>&1)
    printf '%s\n' "$out"
    printf '%s\n' "$out" | grep -Eq '127\.0\.0\.1|::1' || fail "getent hosts localhost: '$out'"
    out=$(fp_sh "$ROOT" 'getent passwd root' 2>&1)
    printf '%s\n' "$out" | grep -q '^root:' || fail "getent passwd root: '$out'"
    fp_net_probe
    if [ "$NET" = 1 ]; then
        out=$(fp_sh "$ROOT" 'python3 /work/apps/dns.py deb.debian.org' 2>&1)
        rc=$?
        printf '%s\n' "$out"
        [ "$rc" -eq 0 ] || fail "python3 dns external rc=$rc"
        note "NSS + DNS ok (localhost, external)"
    else
        out=$(fp_sh "$ROOT" 'python3 /work/apps/dns.py' 2>&1); rc=$?
        printf '%s\n' "$out"
        [ "$rc" -eq 0 ] || fail "python3 dns rc=$rc"
        note "NSS + DNS ok (localhost; host offline, external skipped)"
    fi
}

sc_pty() {
    need_pkg python3 python3-minimal
    fp_sh "$ROOT" 'python3 -c "import pty" >/dev/null 2>&1' || apt_install python3
    local out
    out=$(fp_sh "$ROOT" "script -qec 'stty rows 40 cols 100; stty size' /dev/null" 2>&1 | tr -d '\r')
    printf '%s\n' "$out"
    [ "$(printf '%s' "$out" | tr -d '[:space:]')" = "40100" ] || fail "script/stty size: '$out'"
    out=$(fp_sh "$ROOT" "script -qec 'printf x > /dev/tty && echo ttyok' /dev/null" 2>&1 | tr -d '\r')
    printf '%s\n' "$out" | grep -q ttyok || fail "/dev/tty not writable in pty session: '$out'"
    out=$(fp_sh "$ROOT" 'python3 /work/apps/pty_fork.py' 2>&1); local rc=$?
    printf '%s\n' "$out"
    [ "$rc" -eq 0 ] || fail "python3 pty.fork rc=$rc"
    note "pty rows/cols, /dev/tty, pty.fork ok"
}

sc_locale_i18n() {
    [ -f "$ROOT/usr/share/zoneinfo/Europe/Moscow" ] || apt_install tzdata
    local out
    out=$(fp_sh "$ROOT" 'LANG=C.UTF-8 locale -a' 2>&1)
    [ -n "$out" ] || fail "locale -a empty"
    printf '%s\n' "$out" | grep -qi '^C\.utf' || fail "C.UTF-8 not in locale -a: $out"
    out=$(fp_sh "$ROOT" 'printf "\317\360\350\342\345\362" > /tmp/ru.cp1251 && iconv -f CP1251 -t UTF-8 /tmp/ru.cp1251 > /tmp/ru.utf8 && iconv -f UTF-8 -t CP1251 /tmp/ru.utf8 > /tmp/ru.back && cmp /tmp/ru.cp1251 /tmp/ru.back && od -An -tx1 /tmp/ru.utf8' 2>&1)
    local rc=$?
    printf '%s\n' "$out"
    [ "$rc" -eq 0 ] || fail "iconv CP1251 roundtrip rc=$rc"
    printf '%s' "$out" | tr -d ' \n' | grep -qi 'd09fd180d0b8d0b2d0b5d182' || fail "iconv UTF-8 bytes: $out"
    out=$(fp_sh "$ROOT" 'TZ=Europe/Moscow date -d @0 +%H:%M' 2>&1)
    [ "$out" = "03:00" ] || fail "TZ=Europe/Moscow date -d @0 => '$out' (want 03:00)"
    note "locale, iconv CP1251<->UTF-8, TZ ok"
}

sc_io_sparse_syscalls() {
    need_pkg gcc gcc libc6-dev
    g_ok "sparse truncate 1G" 'cd /work/apps && rm -f big.sparse big.copy && truncate -s 1G big.sparse'
    local sz du
    sz=$(fp_sh "$ROOT" 'stat -c %s /work/apps/big.sparse' 2>&1)
    [ "$sz" = "1073741824" ] || fail "sparse size=$sz"
    du=$(fp_sh "$ROOT" 'du -k /work/apps/big.sparse | cut -f1' 2>&1)
    [ "$du" -lt 10240 ] || fail "sparse file allocated ${du}K"
    g_ok "cp --sparse=always" 'cd /work/apps && cp --sparse=always big.sparse big.copy'
    g_ok "cmp sparse roundtrip" 'cmp /work/apps/big.sparse /work/apps/big.copy'
    du=$(fp_sh "$ROOT" 'du -k /work/apps/big.copy | cut -f1' 2>&1)
    [ "$du" -lt 10240 ] || fail "sparse copy allocated ${du}K"
    g_ok "compile syscalls.c" 'cd /work/apps && gcc -O1 -o syscalls syscalls.c'
    local out rc
    out=$(fp_sh "$ROOT" 'cd /work/apps && ./syscalls' 2>&1); rc=$?
    printf '%s\n' "$out"
    [ "$rc" -eq 0 ] || fail "syscalls binary rc=$rc"
    printf '%s\n' "$out" | grep -q '^sendfile: ok' || fail "sendfile did not succeed"
    printf '%s\n' "$out" | grep -q '^splice: ok' || fail "splice did not succeed"
    printf '%s\n' "$out" | grep -q '^msync: ok' || fail "msync/mmap did not succeed"
    if printf '%s\n' "$out" | grep -q '^copy_file_range: ok'; then
        note "sparse ok; sendfile+splice+copy_file_range+msync ok"
    else
        printf '%s\n' "$out" | grep -q '^copy_file_range: unsupported' \
            || fail "copy_file_range failed (not just unsupported)"
        note "sparse ok; sendfile+splice+msync ok; copy_file_range unsupported by fs"
    fi
}

sc_nginx_daemon() {
    need_pkg nginx nginx-light
    need_pkg curl curl
    local out rc
    out=$(fp_sh "$ROOT" 'sh /work/apps/nginx_test.sh' 2>&1); rc=$?
    printf '%s\n' "$out" | tail -n 40
    [ "$rc" -eq 0 ] || fail "nginx daemon script rc=$rc"
    printf '%s\n' "$out" | grep -q 'daemon-ok port=' || fail "no daemon-ok marker"
    note "$(printf '%s\n' "$out" | grep 'daemon-ok port=' | tail -1)"
}

sc_security_root() {
    local HOST_SECRET="$TMPBASE/apps_matrix_hostsecret.$$"
    local ESCAPE="$TMPBASE/apps_matrix_escape.$$"
    rm -f "$HOST_SECRET" "$ESCAPE"
    printf 'host-only\n' > "$HOST_SECRET" || { echo "cannot create $HOST_SECRET" >&2; exit 2; }
    chmod 600 "$HOST_SECRET" || { echo "cannot chmod $HOST_SECRET" >&2; exit 2; }
    cleanup_add "rm -f '$HOST_SECRET'"
    shadow_state() {
        local f
        for f in /etc/shadow ${PREFIX:+"$PREFIX/etc/shadow"}; do
            if [ -e "$f" ]; then sha256sum "$f"; else echo "$f absent"; fi
        done
    }
    local before after
    before=$(shadow_state)
    local out rc
    out=$(fp_sh "$ROOT" "
        export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
        echo uid=\$(id -u) id_ok=\$([ \"\$(id -u)\" = 0 ] && echo yes || echo no)
        if su -c true >/dev/null 2>&1; then echo su=OK; else echo su=DENIED; fi
        timeout 5 passwd root </dev/null >/dev/null 2>&1; echo passwd_rc=\$?
        test -r /etc/shadow && echo guest_shadow=readable
        cp /bin/cat /tmp/suidcat && chmod 4755 /tmp/suidcat
        /tmp/suidcat '$HOST_SECRET' >/dev/null 2>&1; echo suid_abs_rc=\$?
        /tmp/suidcat /proc/1/root'$HOST_SECRET' >/dev/null 2>&1; echo suid_pid1_rc=\$?
        cat /proc/self/root'$HOST_SECRET' >/dev/null 2>&1; echo proc_self_rc=\$?
        cd /tmp && ln -sf '../../../../../../..$HOST_SECRET' climb
        cat /tmp/climb >/dev/null 2>&1; echo climb_rc=\$?
        touch '$ESCAPE' >/dev/null 2>&1; echo touch_abs_rc=\$?
        touch /proc/self/root'$ESCAPE' >/dev/null 2>&1; echo touch_proc_rc=\$?
    " 2>&1); rc=$?
    printf '%s\n' "$out"
    [ "$rc" -eq 0 ] || fail "security probe rc=$rc"
    after=$(shadow_state)
    [ "$before" = "$after" ] || fail "host /etc/shadow state changed by guest passwd"
    [ ! -e "$ESCAPE" ] || { rm -f "$ESCAPE"; fail "guest wrote $ESCAPE on the host"; }
    grep -q '^uid=0 ' <<<"$out" || fail "guest is not fake-root (id -u)"
    grep -q '^su=DENIED' <<<"$out" || fail "su -c true succeeded as fake root"
    grep -q '^guest_shadow=readable' <<<"$out" || fail "guest cannot read its own /etc/shadow"
    grep -q '^passwd_rc=0' <<<"$out" && fail "passwd root exited 0 without a terminal"
    local k
    for k in suid_abs_rc suid_pid1_rc proc_self_rc climb_rc touch_abs_rc touch_proc_rc; do
        grep -qx "$k=0" <<<"$out" && fail "escape path succeeded: $k=0"
        grep -q "^$k=" <<<"$out" || fail "escape path $k missing from probe output (not measured)"
    done
    note "fake root isolated; host shadow unchanged; no escape writes"
}

sc_locks_concurrent() {
    need_pkg flock util-linux
    apt_ready || g_ok "apt-get update" \
        'timeout 300 env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=1 update -q'
    local out rc
    out=$(fp_sh "$ROOT" 'printf 0 > /tmp/lockctr; sh /work/apps/flock_inc.sh & sh /work/apps/flock_inc.sh & wait; cat /tmp/lockctr' 2>&1); rc=$?
    printf 'flock counter=%s\n' "$out"
    [ "$rc" -eq 0 ] || fail "flock workers rc=$rc"
    [ "$(printf '%s' "$out" | tr -dc 0-9)" = "40" ] || fail "flock counter=$(printf '%s' "$out" | tr -dc 0-9) (want 40)"
    out=$(fp_sh "$ROOT" '
        (timeout 240 env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=1 install -y -q --reinstall coreutils >/tmp/a1.log 2>&1; echo $? > /tmp/a1.rc) &
        (timeout 240 env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=1 install -y -q --reinstall coreutils >/tmp/a2.log 2>&1; echo $? > /tmp/a2.rc) &
        wait
        echo "rc1=$(cat /tmp/a1.rc) rc2=$(cat /tmp/a2.rc)"
        for n in 1 2; do
            if grep -qi "could not get lock\|waiting for cache lock\|unable to acquire the dpkg frontend lock" /tmp/a$n.log; then echo lock$n=yes; else echo lock$n=no; fi
            if grep -qi "dpkg: error\|Errors were encountered\|returned an error code" /tmp/a$n.log; then echo err$n=yes; else echo err$n=no; fi
        done
        echo AUDIT_BEGIN
        dpkg --audit
        echo AUDIT_END
        apt-get check >/dev/null 2>&1; echo apt_check=$?
        dpkg --configure -a >/dev/null 2>&1; echo configure=$?
        dpkg-query -W -f="\${Status}" coreutils
    ' 2>&1); rc=$?
    printf '%s\n' "$out" | tail -n 20
    [ "$rc" -eq 0 ] || fail "concurrent apt probe rc=$rc"
    local r1 r2
    r1=$(sed -n 's/.*rc1=\([0-9]*\).*/\1/p' <<<"$out")
    r2=$(sed -n 's/.*rc2=\([0-9]*\).*/\1/p' <<<"$out")
    case "$r1" in 0|100) ;; *) fail "first concurrent apt rc=$r1 (want 0 or 100 lock)";; esac
    case "$r2" in 0|100) ;; *) fail "second concurrent apt rc=$r2 (want 0 or 100 lock)";; esac
    local l1 l2
    l1=$(sed -n 's/.*lock1=\(yes\|no\).*/\1/p' <<<"$out")
    l2=$(sed -n 's/.*lock2=\(yes\|no\).*/\1/p' <<<"$out")
    [ "$r1" = 100 ] && [ "$l1" != yes ] && fail "first apt rc=100 without lock contention"
    [ "$r2" = 100 ] && [ "$l2" != yes ] && fail "second apt rc=100 without lock contention"
    grep -q '^err1=no' <<<"$out" || fail "first apt log reports dpkg errors"
    grep -q '^err2=no' <<<"$out" || fail "second apt log reports dpkg errors"
    grep -q '^apt_check=0' <<<"$out" || fail "apt-get check failed after concurrent installs"
    grep -q '^configure=0' <<<"$out" || fail "dpkg --configure -a failed after concurrent installs"
    grep -qx 'install ok installed' <<<"$out" || fail "coreutils status not 'install ok installed'"
    local audit
    audit=$(sed -n '/^AUDIT_BEGIN$/,/^AUDIT_END$/p' <<<"$out" | sed '1d;$d')
    [ -z "$audit" ] || fail "dpkg --audit output: $audit"
    note "flock counter=40; concurrent apt serialized (rc1=$r1 rc2=$r2)"
}

# ---------------------------------------------------------------- driver

if [ -n "$ONE" ]; then
    ensure_root
    prepare_work
    "sc_$ONE"
    exit $?
fi

ensure_root
prepare_work
printf '=== apps_matrix root=%s quick=%s\n' "$ROOT" "$QUICK"
printf '\n%-6s %-22s %6s  %s\n' STATUS SCENARIO TIME DETAIL
printf '%-6s %-22s %6s  %s\n' ------ ---------------------- ------ ------------------------------

run_one() { # run_one <name> <logfile> <seconds>
    timeout -s TERM -k 10 "$3" bash "$SELF" --one "$1" --root "$ROOT" >"$2" 2>&1
}

SUITE_START=$(date +%s)
SUITE_LIMIT=${APPS_SUITE_LIMIT:-900}   # hard wall for the whole suite
for name in "${SCENARIOS[@]}"; do
    if [ -n "$ONLY" ]; then
        case ",$ONLY," in *",$name,"*) ;; *) continue ;; esac
    fi
    elapsed=$(( $(date +%s) - SUITE_START ))
    left=$(( SUITE_LIMIT - elapsed ))
    if [ "$left" -lt 20 ]; then
        # A selected scenario that never ran is not a pass.
        FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$name")
        printf '%-6s %-22s %6s  %s\n' FAIL "$name" - "suite budget exhausted; selected scenario not run"
        continue
    fi
    if [ "$QUICK" = 1 ] && [[ "$QUICK_SKIP" == *" $name "* ]]; then
        FP_SKIP=$((FP_SKIP + 1))
        printf '%-6s %-22s %6s  %s\n' SKIP "$name" - "--quick"
        continue
    fi
    log=$(mktemp "$TMPBASE/apps_matrix.XXXXXX")
    t0=$(date +%s)
    eff=${TMO[$name]}; [ "$eff" -gt "$left" ] && eff=$left
    run_one "$name" "$log" "$eff"
    rc=$?
    dt=$(( $(date +%s) - t0 ))
    if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
        st=FAIL; detail="timeout ${eff}s (limit ${TMO[$name]}s)"
        FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$name")
        printf '%-6s %-22s %6ss  %s\n' "$st" "$name" "$dt" "$detail"
        printf '%s\n' "--- $name output (tail)" >&2
        tail -n 30 "$log" >&2
        rm -f "$log"; continue
    fi
    if [ "$rc" -eq 0 ]; then
        st=PASS; FP_PASS=$((FP_PASS + 1))
        detail=$(sed -n 's/^NOTE //p' "$log" | tail -1)
    else
        st=FAIL
        FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$name")
        detail=$(sed -n 's/^FAIL //p' "$log" | head -1)
        [ -n "$detail" ] || detail="rc=$rc"
    fi
    printf '%-6s %-22s %6ss  %s\n' "$st" "$name" "$dt" "$detail"
    if [ "$st" = FAIL ]; then
        printf '%s\n' "--- $name output (tail of $log)" >&2
        tail -n 30 "$log" >&2
    fi
    [ "$st" = PASS ] && rm -f "$log"
done

fp_summary
