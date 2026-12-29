echo "=== [4/6] Alpine (musl) & Debian (glibc + dpkg + apt-get) ==="
if [ ! -e "$ALPINE_ROOTFS" ]; then
  echo "  SKIP: Alpine rootfs not present at $ALPINE_ROOTFS (run tests/envs/prepare_envs.sh)"
elif ! alpine_ready; then
  echo "FAIL: Alpine rootfs at $ALPINE_ROOTFS is incomplete (need etc/alpine-release and bin/sh); rerun tests/envs/prepare_envs.sh --force" >&2
  exit 1
else
  # busybox readlink keeps this assertion valid on roots that also ship coreutils.
  out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    "$FP" -0 -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -w / \
    /bin/sh -c 'echo "$(uname -r):$(id -u):$(busybox readlink /proc/self/exe)"')
  [ "$out" = "6.6.0-fp:0:/bin/busybox" ] || fail "alpine got: $out"
  pass "Alpine musl/busybox"

  # Tier A preload injection must be exact-token based: a loadable path that
  # merely contains FP_PRELOAD_GUEST_PATH as a substring must not suppress the
  # real entry, and --no-preload must remove only the exact token.
  APATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  mkdir -p "$TD/alptmp/fp-preload/.fp"
  ln -sf /lib/libz.so.1 "$TD/alptmp/fp-preload/.fp/libfp_preload.so.bak"
  out=$(env -i PATH="$APATH" \
    "$FP" -0 -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -b "$TD/alptmp:/tmp" -w / \
    /bin/sh -c 'LD_PRELOAD=/lib/libz.so.1 exec /bin/sh -c "printf %s \"\$LD_PRELOAD\""')
  [ "$out" = "/.fp/libfp_preload.so:/lib/libz.so.1" ] ||
    fail "alpine preload injection got: $out"
  out=$(env -i PATH="$APATH" \
    "$FP" -0 -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -b "$TD/alptmp:/tmp" -w / \
    /bin/sh -c 'LD_PRELOAD=/tmp/fp-preload/.fp/libfp_preload.so.bak exec /bin/sh -c "printf %s \"\$LD_PRELOAD\""')
  [ "$out" = "/.fp/libfp_preload.so:/tmp/fp-preload/.fp/libfp_preload.so.bak" ] ||
    fail "alpine preload substring match got: $out"
  out=$(env -i PATH="$APATH" \
    "$FP" -0 --no-preload -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -b "$TD/alptmp:/tmp" -w / \
    /bin/sh -c 'LD_PRELOAD=/.fp/libfp_preload.so exec /bin/sh -c "printf %s \"\${LD_PRELOAD-unset}\""')
  [ "$out" = "unset" ] || fail "alpine preload strip got: $out"
  out=$(env -i PATH="$APATH" \
    "$FP" -0 --no-preload -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -b "$TD/alptmp:/tmp" -w / \
    /bin/sh -c 'LD_PRELOAD=/.fp/libfp_preload.so:/lib/libz.so.1 exec /bin/sh -c "printf %s \"\${LD_PRELOAD-unset}\""')
  [ "$out" = "/lib/libz.so.1" ] || fail "alpine preload mixed strip got: $out"
  pass "Alpine LD_PRELOAD injection/strip + exact-token match"
fi

if [ ! -e "$DEB_ROOTFS" ]; then
  echo "  SKIP: Debian rootfs not present at $DEB_ROOTFS (run tests/envs/prepare_envs.sh)"
elif ! debian_ready; then
  echo "FAIL: Debian rootfs at $DEB_ROOTFS is incomplete (need etc/debian_version and bin/sh); rerun tests/envs/prepare_envs.sh --force" >&2
  exit 1
else
  # Per-run host scratch bound at a private guest path: the shared root's /tmp
  # is never touched, and the EXIT trap removes only $TD.
  GSCRATCH="$TD/gscratch"
  mkdir -p "$GSCRATCH" "$TD/fptmp"
  chmod 755 "$GSCRATCH"
  GBIND=(-b "$GSCRATCH:/tmp/fp-golden")

  mkdir -p "$TD/vbind"
  echo "VDIR_FILE" > "$TD/vbind/v.txt"
  out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    FP_TMP_DIR="$TD/fptmp" \
    "$FP" --umask=022 -0 -L -k 6.6.0-fp -r "$DEB_ROOTFS" -b /dev -b /proc "${GBIND[@]}" -b "$TD/vbind:/vparent/sub" -w /tmp /bin/bash -c '
    set -e
    ! env | grep -qE "^(__FP_|FP_CFG_)"
    test "$(umask)" = "0022"
    stat /vparent >/dev/null
    ls / | grep -q "^vparent$"
    ls -la /vparent | grep -q "sub$"
    test "$(cat /vparent/sub/v.txt)" = "VDIR_FILE"
    test -r /linkerconfig/ld.config.txt
    test -d /dev/shm
    touch /dev/shm/shm_ok && test -f /dev/shm/shm_ok && rm /dev/shm/shm_ok
    test -r /etc/resolv.conf
    echo DEB_ENV_OK
  ')
  [ "$out" = "DEB_ENV_OK" ] || fail "debian env checks got: $out"
  pass "Debian trixie glibc + env/umask/vdir/shm/resolv/linkerconfig"

  # Package install/remove mutates the dpkg database: run it on a disposable
  # copy of the prepared root, never on the shared root.
  DEB_COPY="$TD/deb"
  fp_copy_root "$DEB_ROOTFS" "$DEB_COPY" || fail "cannot copy $DEB_ROOTFS to $DEB_COPY"
  mkdir -p "$DEB_COPY/tmp" "$DEB_COPY/dev" "$DEB_COPY/proc"
  out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    FP_TMP_DIR="$TD/fptmp" \
    "$FP" -0 -L -k 6.6.0-fp -r "$DEB_COPY" -b /dev -b /proc "${GBIND[@]}" -w /tmp /bin/bash -c '
    set -e
    umask 022
    mkdir -p /tmp/fp-golden/pkg/DEBIAN /tmp/fp-golden/pkg/usr/local/bin /tmp/fp-golden/repo \
             /tmp/fp-golden/lists/partial /tmp/fp-golden/cache/archives/partial
    cat > /tmp/fp-golden/pkg/DEBIAN/control << "EOF"
Package: fp-golden-pkg
Version: 1.0.0
Architecture: arm64
Maintainer: fp <fp@example.com>
Description: fastproot golden apt test
EOF
    printf "#!/bin/sh\necho APT_GOLDEN_OK\n" > /tmp/fp-golden/pkg/usr/local/bin/fp-golden-bin
    chmod 755 /tmp/fp-golden/pkg/usr/local/bin/fp-golden-bin
    dpkg-deb -b /tmp/fp-golden/pkg /tmp/fp-golden/repo/fp-golden-pkg_1.0.0_arm64.deb >/dev/null
    cd /tmp/fp-golden/repo
    SIZE=$(stat -c%s fp-golden-pkg_1.0.0_arm64.deb)
    MD5=$(md5sum fp-golden-pkg_1.0.0_arm64.deb | awk "{print \$1}")
    SHA256=$(sha256sum fp-golden-pkg_1.0.0_arm64.deb | awk "{print \$1}")
    {
      dpkg-deb -f fp-golden-pkg_1.0.0_arm64.deb
      echo "Filename: ./fp-golden-pkg_1.0.0_arm64.deb"
      echo "Size: $SIZE"
      echo "MD5sum: $MD5"
      echo "SHA256: $SHA256"
      echo ""
    } > Packages
    gzip -9c Packages > Packages.gz
    APT_OPTS="-o Dir::State::lists=/tmp/fp-golden/lists -o Dir::Cache=/tmp/fp-golden/cache"
    echo "deb [trusted=yes] file:/tmp/fp-golden/repo ./" > /etc/apt/sources.list
    apt-get $APT_OPTS update -qq >/dev/null 2>&1
    apt-get $APT_OPTS install -y -qq --no-install-recommends fp-golden-pkg >/dev/null 2>&1
    /usr/local/bin/fp-golden-bin
    apt-get $APT_OPTS remove -y -qq fp-golden-pkg >/dev/null 2>&1
  ')
  [ "$out" = "APT_GOLDEN_OK" ] || fail "apt got: $out"
  pass "Debian trixie dpkg/apt install+remove (disposable copy)"

  # Shared root: apt update/lists only. Arm restoration only after a readable
  # backup exists; a failed/short backup leaves the original untouched.
  DEB_SOURCES_BAK=""
  DEB_APT_TOUCHED=0
  if [ -f "$DEB_ROOTFS/etc/apt/sources.list" ]; then
    DEB_SOURCES_BAK="$TD/sources.list.bak"
    if ! cp -p "$DEB_ROOTFS/etc/apt/sources.list" "$DEB_SOURCES_BAK" ||
       [ ! -f "$DEB_SOURCES_BAK" ]; then
      DEB_SOURCES_BAK=""
      fail "cannot back up $DEB_ROOTFS/etc/apt/sources.list"
    fi
  fi
  DEB_APT_TOUCHED=1
  out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    FP_TMP_DIR="$TD/fptmp" \
    "$FP" -0 -L -k 6.6.0-fp -r "$DEB_ROOTFS" -b /dev -b /proc "${GBIND[@]}" -w /tmp /bin/bash -c '
    set -e
    echo "deb [trusted=yes] file:/tmp/fp-golden/repo ./" > /tmp/fp-golden/sources.list
    apt-get -o Dir::State::lists=/tmp/fp-golden/lists -o Dir::Cache=/tmp/fp-golden/cache \
      -o Dir::Etc::sourcelist=/tmp/fp-golden/sources.list -o Dir::Etc::sourceparts=- \
      update -qq >/dev/null 2>&1
    echo APT_UPDATE_OK
  ')
  [ "$out" = "APT_UPDATE_OK" ] || fail "in-place apt update got: $out"
  pass "Debian trixie in-place apt update (lists in per-run scratch)"

  if [ -e /system/bin/linker64 ]; then
    make -C "$ROOT_DIR" android-jnilibs >/dev/null
    APK_FP="$ROOT_DIR/bin/jnilibs/arm64-v8a/libfastproot.so"
    probe_json=$("$APK_FP" --probe)
    echo "$probe_json" | grep -q '"ok":true' || fail "android probe failed: $probe_json"
    echo "$probe_json" | grep -q 'libfastproot_loader.so' || fail "android loader missing: $probe_json"
    mkdir -p "$TD/apktmp"
    apk_out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      FP_TMP_DIR="$TD/apktmp" FP_DNS="9.9.9.9 1.1.1.1" \
      "$APK_FP" -r "$DEB_ROOTFS" -0 -L -w /tmp /bin/sh -c '
      set -e
      echo ok > /dev/null
      test -c /dev/urandom
      head -c 8 /dev/urandom | wc -c | grep -qx 8
      test -d /proc/self/fd
      test -r "/proc/$$/stat"
      test -r "/proc/$$/status"
      grep -qE "processor|Features|CPU" /proc/cpuinfo
      grep -q "^nameserver 9.9.9.9$" /etc/resolv.conf
      echo APK_ZERO_BIND_OK
    ')
    [ "$apk_out" = "APK_ZERO_BIND_OK" ] || fail "android zero-bind failed: $apk_out"
    env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      FP_TMP_DIR="$TD/apktmp" "$APK_FP" -r "$DEB_ROOTFS" -0 -L -w /tmp /bin/sleep 30 &
    spid=$!
    sleep 0.15
    kill -TERM "$spid"
    wait "$spid" || true
    leaked=$(ls -A "$TD/apktmp" | grep -v '^\.fp-svc-' || true)
    [ -z "$leaked" ] || fail "SIGTERM leaked temp files: $leaked"
    pass "Android APK jniLibs (--probe, zero-bind /dev+/proc, FP_DNS, SIGTERM cleanup)"
  else
    echo "  SKIP: Android APK jniLibs test (host has no /system/bin/linker64)"
  fi
fi

echo "=== [4b/6] Host-info bridge (synthesized /proc) ==="
if debian_ready; then
  HB=(env -u LD_PRELOAD "$FP" -r "$DEB_ROOTFS" -b /dev -b /proc)
  up=$("${HB[@]}" /bin/cat /proc/uptime)
  [ "$(echo "$up" | awk '{print $2}')" = "0.00" ] ||
    fail "host-info: /proc/uptime not synthesized: $up"
  la=$("${HB[@]}" /bin/cat /proc/loadavg)
  echo "$la" | grep -Eq '^0\.00 0\.00 0\.00 1/[0-9]+ [0-9]+$' ||
    fail "host-info: /proc/loadavg shape: $la"
  st=$("${HB[@]}" /bin/cat /proc/stat)
  echo "$st" | head -n1 | grep -q '^cpu  ' || fail "host-info: /proc/stat cpu line"
  echo "$st" | grep -q '^btime [0-9][0-9]*$' || fail "host-info: /proc/stat btime"
  pass "host-info bridge: synthesized uptime/loadavg/stat (glibc)"

  # Off must fall back to the native kernel behavior: readable on a Linux host,
  # EACCES on Android (SELinux) where this bridge exists.
  if cat /proc/stat >/dev/null 2>&1; then
    off=$("${HB[@]}" --fake-proc-stat=off /bin/cat /proc/uptime)
    # Native idle time is cumulative across CPUs and never exactly 0.00 on a
    # running host; synthesized output always has the 0.00 idle field.
    awk -v a="$off" 'BEGIN {
        n = split(a, x, " ");
        exit !(n >= 2 && x[2] + 0 > 0);
    }' || fail "host-info: off did not use native /proc/uptime: '$off'"
    pass "host-info bridge: --fake-proc-stat=off uses the kernel"
  else
    "${HB[@]}" --fake-proc-stat=off /bin/cat /proc/stat >/dev/null 2>&1 &&
      fail "host-info: off unexpectedly succeeded under Android"
    pass "host-info bridge: --fake-proc-stat=off preserves native EACCES"
  fi
else
  echo "  SKIP: host-info bridge (no Debian rootfs)"
fi

echo "=== [4c/6] Read-only binds, audit errno, termios2 ==="
PYHOST=$(command -v python3 || true)
[ -n "$PYHOST" ] || fail "python3 is required for the audit/termios2 probes"
RO="$TD/ro"
mkdir -p "$RO"
echo keep > "$RO/f"
if debian_ready; then
  out=$(LC_ALL=C "${HB[@]}" -b "$RO:/ro:ro" /bin/sh -c '/bin/cat /ro/f')
  [ "$out" = "keep" ] || fail "ro bind: read failed: $out"
  for spec in 'echo x > /ro/g' '/bin/rm -f /ro/f' '/bin/mkdir /ro/d'; do
    err=$(LC_ALL=C "${HB[@]}" -b "$RO:/ro:ro" /bin/sh -c "$spec" 2>&1 >/dev/null) || true
    case "$err" in
      *"Read-only file system"*) ;;
      *) fail "ro bind: '$spec' did not answer EROFS: $err" ;;
    esac
  done
  pass "ro bind: reads pass, write/unlink/mkdir answer EROFS"
else
  echo "  SKIP: ro bind path mutations (no Debian rootfs)"
fi
# fd-scoped metadata must also see EROFS, through a host binary under rootfs /.
fdout=$(LC_ALL=C "${FP}" --clean-env -b "$RO:/ro:ro" "$PYHOST" -c '
import os
fd = os.open("/ro/f", os.O_RDONLY)
out = []
for name, fn in (("fchmod", lambda: os.fchmod(fd, 0o600)),
                 ("utime", lambda: os.utime(fd))):
    try:
        fn(); out.append(name + "=0")
    except OSError as e:
        out.append(name + "=" + str(e.errno))
print(" ".join(out))')
[ "$fdout" = "fchmod=30 utime=30" ] ||
  fail "ro bind: fd metadata not EROFS: $fdout"
pass "ro bind: fchmod/utimensat(fd) answer EROFS"

audit=$(LC_ALL=C "${FP}" --clean-env "$PYHOST" -c 'import socket
try: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
except OSError as e: print(e.errno)')
[ "$audit" = "93" ] || fail "audit socket errno: $audit (want EPROTONOSUPPORT)"
term=$(LC_ALL=C "${FP}" --clean-env "$PYHOST" -c 'import fcntl,os
m,s=os.openpty(); b=bytearray(44)
fcntl.ioctl(m,0x802C542A,b,True); print("OK")')
[ "$term" = "OK" ] || fail "termios2 ioctl failed: $term"
if "$PYHOST" -c 'import fcntl,os
m,s=os.openpty(); b=bytearray(44)
fcntl.ioctl(m,0x802C542A,b,True)' >/dev/null 2>&1; then
  pass "audit socket -> EPROTONOSUPPORT; termios2 native path also succeeds"
else
  pass "audit socket -> EPROTONOSUPPORT; termios2 fallback exercised (native EACCES)"
fi

echo "=== [4d] Guest /proc identity ==="
if debian_ready; then
  # Direct /bin/cat, not /bin/sh -c: sh scrubs LD_PRELOAD from its own
  # environment before exec, which would hide the loader-injected entry
  # from its own /proc/self/environ synthesis.  cmdline must show the
  # cat invocation itself (guest argv), not the launcher's.
  cmd=$(LC_ALL=C "${HB[@]}" /bin/cat /proc/self/cmdline | tr '\0' ' ' |
        sed 's/ *$//')
  [ "$cmd" = "/bin/cat /proc/self/cmdline" ] ||
    fail "proc cmdline shows the launcher: $cmd"
  env=$(LC_ALL=C "${HB[@]}" /bin/cat /proc/self/environ | tr '\0' '\n')
  echo "$env" | grep -q '^LD_PRELOAD=/.fp/' ||
    fail "proc environ is the loader environment, not the guest: $env"
  mnt=$(LC_ALL=C "${HB[@]}" /bin/cat /proc/self/mounts)
  echo "$mnt" | grep -qF "$DEB_ROOTFS / " || fail "proc mounts missing rootfs: $mnt"
  pass "proc identity: cmdline/environ/mounts describe the guest"
  # W6-A1: a chained exec must keep exactly one preload entry with no
  # dangling ':' separator, including after libtermux-exec is stripped.
  out=$(LC_ALL=C "${HB[@]}" /bin/sh -c \
    'exec /bin/sh -c "echo \$LD_PRELOAD"')
  [ "$out" = "/.fp/libfp_preload.so" ] ||
    fail "double exec LD_PRELOAD got: '$out'"
  out=$(LC_ALL=C "${HB[@]}" /bin/sh -c \
    'LD_PRELOAD=/data/data/com.termux/files/usr/lib/libtermux-exec.so exec /bin/sh -c "echo \$LD_PRELOAD"')
  [ "$out" = "/.fp/libfp_preload.so" ] ||
    fail "double exec after libtermux-exec LD_PRELOAD got: '$out'"
  pass "chained exec keeps a single libfp_preload entry (no dangling ':')"
  # W6-A4: SysV SHM preload semantics (mt stress, X11 RMID-while-attached,
  # PostgreSQL cross-process nattch).
  if [ -x "$DEB_ROOTFS/usr/bin/gcc" ]; then
    SHMD="$TD/shmprobe"
    mkdir -p "$SHMD/shm"
    cp "$ROOT_DIR/tests/w6_shm_probe.c" "$SHMD/w6_shm_probe.c"
    # The probe carries its own _start (musl scaffold), so link -nostdlib
    # against libc only; -lc must follow the source file. -lgcc resolves
    # the __aarch64_cas* outline-atomics helpers the mt CAS expands to.
    "${HB[@]}" -b "$SHMD:/opt/shmprobe" /usr/bin/gcc -O1 -Wall -nostdlib \
      -o /opt/shmprobe/w6_shm_probe /opt/shmprobe/w6_shm_probe.c -lc -lgcc ||
      fail "w6_shm_probe guest build failed"
    # mt (8-thread stress) is gated again after the SHM lock/table race
    # fixes; it was 20x stable locally.  An explicit /dev/shm bind keeps
    # the SysV backing files in the probe dir regardless of the host /dev
    # layout.
    for sc in mt x11 pg; do
      out=$("${HB[@]}" -b "$SHMD:/opt/shmprobe" \
            -b "$SHMD/shm:/dev/shm" \
            /opt/shmprobe/w6_shm_probe "$sc" 2>&1) ||
        fail "w6_shm_probe $sc failed: $out"
    done
    pass "SysV SHM preload scenarios (mt/x11/pg)"
    # Wave 3 races: shmdt vs IPC_RMID (rmid), maker/observer st_size
    # window (get), dangling symlink on the backing path (symlink),
    # positive shmget errnos (errno), child post-fork lock inheritance
    # (fork), removed-segment key reuse (deleted), IPC_SET invalid id (set),
    # cross-process deleted recreate (xdeleted), cross-exec IPC_SET (setx),
    # same-address shmdt contention (mt).
    cp "$ROOT_DIR/tests/w6_shm_recheck2.c" "$SHMD/w6_shm_recheck2.c"
    "${HB[@]}" -b "$SHMD:/opt/shmprobe" /usr/bin/gcc -O1 -Wall -nostdlib \
      -o /opt/shmprobe/w6_shm_recheck2 /opt/shmprobe/w6_shm_recheck2.c -lc -lgcc ||
      fail "w6_shm_recheck2 guest build failed"
    for sc in mt rmid get symlink errno fork deleted set xdeleted setx; do
      out=$("${HB[@]}" -b "$SHMD:/opt/shmprobe" \
            -b "$SHMD/shm:/dev/shm" \
            /opt/shmprobe/w6_shm_recheck2 "$sc" 2>&1) ||
        fail "w6_shm_recheck2 $sc failed: $out"
    done
    pass "SysV SHM race scenarios (mt/rmid/get/symlink/errno/fork/deleted/set/xdeleted/setx)"
    # Wave 3: virtual uid/egid under -0 (meta-based, no host credential
    # change): created uid 0 is visible in IPC_STAT; after setresuid(1000)
    # a 0600 segment owned by 0 denies shmat (EACCES) and IPC_RMID (EPERM),
    # while a 0666 segment owned by 0 attaches and round-trips data.
    out=$(env -u LD_PRELOAD "$FP" -0 -r "$DEB_ROOTFS" -b /dev -b /proc \
          -b "$SHMD:/opt/shmprobe" -b "$SHMD/shm:/dev/shm" \
          /opt/shmprobe/w6_shm_recheck2 uid 2>&1) ||
      fail "w6_shm_recheck2 uid (-0) failed: $out"
    pass "SysV SHM virtual-uid scenario under -0 (uid)"
    # Wave 3: sysv_publish_file without link2symlink conversion: IPC_SET
    # (rename/renameat2 publish) and deleted-segment shmget recreation must
    # succeed with --no-link2symlink.
    for sc in set deleted; do
      out=$("${HB[@]}" --no-link2symlink -b "$SHMD:/opt/shmprobe" \
            -b "$SHMD/shm:/dev/shm" \
            /opt/shmprobe/w6_shm_recheck2 "$sc" 2>&1) ||
        fail "w6_shm_recheck2 --no-link2symlink $sc failed: $out"
    done
    pass "SysV SHM --no-link2symlink (set/deleted)"
  else
    echo "  SKIP: SysV SHM scenarios (no Debian gcc)"
  fi
  DG="$TD/diag.log"
  FASTPROOT_DIAG_FILE="$DG" "${HB[@]}" /bin/true >/dev/null 2>&1 ||
    fail "diag run failed"
  "$PYHOST" - "$DG" <<'PY' || fail "diag file is not valid JSON trap lines"
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert lines, "empty diag file"
assert all(x.get("fastproot") == "trap" and isinstance(x.get("nr"), int)
           and isinstance(x.get("ret"), int) for x in lines), lines[:1]
PY
  pass "trap diagnostics append JSON lines to FASTPROOT_DIAG_FILE"
else
  echo "  SKIP: guest /proc identity (no Debian rootfs)"
fi

if debian_ready && [ -x "$DEB_ROOTFS/usr/bin/gcc" ]; then
  OR="$TD/origin"
  mkdir -p "$OR/bin" "$OR/lib" "$OR/tmp"
  printf 'int hello(void){return 42;}\n' > "$OR/lib/hello.c"
  cat > "$OR/prog.c" <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
    void *h = dlopen("libhello.so", RTLD_NOW);
    if (!h) { puts(dlerror()); return 1; }
    int (*f)(void) = dlsym(h, "hello");
    int v = f ? f() : -1;
    printf("HELLO_%d\n", v);
    return v == 42 ? 0 : 1;
}
EOF
  OB=(env -u LD_PRELOAD "$FP" --clean-env -r "$DEB_ROOTFS" -b /dev -b /proc
      -b "$OR:/opt/app" -b "$OR/tmp:/tmp" -w /opt/app)
  "${OB[@]}" /usr/bin/gcc -shared -fPIC -o /opt/app/lib/libhello.so /opt/app/lib/hello.c ||
    fail "origin: guest gcc could not build libhello"
  "${OB[@]}" /usr/bin/gcc -o /opt/app/bin/prog /opt/app/prog.c -ldl \
    '-Wl,-rpath,$ORIGIN/../lib' || fail "origin: guest gcc could not build prog"
  readelf -d "$OR/bin/prog" | grep -q 'RUNPATH.*\$ORIGIN/../lib' ||
    fail "origin: RUNPATH was not recorded"
  got=$(env -u LD_PRELOAD "$FP" --clean-env -r "$DEB_ROOTFS" -b /dev -b /proc \
        -b "$OR:/opt/app" /opt/app/bin/prog) ||
    fail "origin: dlopen via \$ORIGIN failed: $got"
  [ "$got" = "HELLO_42" ] || fail "origin: unexpected output: $got"
  pass "\$ORIGIN/RUNPATH dlopen through the guest linker"
else
  echo "  SKIP: \$ORIGIN test (no Debian gcc)"
fi

