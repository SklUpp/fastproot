echo "=== [5/6] Node/npm & Cargo multi-crate workspace (with build.rs) ==="
mkdir -p "$TD/root/work/dep/bin" "$TD/root/work/app"
printf '{"name":"fp-dep","version":"1.0.0","bin":{"fp-cli":"bin/cli.js"}}\n' > "$TD/root/work/dep/package.json"
printf '#!/usr/bin/env node\nconsole.log("NPM_GOLDEN_OK:" + process.cwd());\n' > "$TD/root/work/dep/bin/cli.js"
chmod 755 "$TD/root/work/dep/bin/cli.js"
printf '{"name":"fp-app","version":"1.0.0","scripts":{"check":"fp-cli"}}\n' > "$TD/root/work/app/package.json"

if [ -x "$PREFIX/bin/npm" ]; then
  "$FP" -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/app \
    "$PREFIX/bin/npm" --offline --no-audit --no-fund install ../dep >/dev/null 2>&1
  out=$("$FP" -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/app \
    "$PREFIX/bin/npm" run -s check)
  [ "$out" = "NPM_GOLDEN_OK:/work/app" ] || fail "npm got: $out"
  pass "npm install + npm run (.bin #!/usr/bin/env node)"
else
  echo "  SKIP: npm not present at $PREFIX/bin/npm"
fi

if [ -x "$PREFIX/bin/cargo" ]; then
  mkdir -p "$TD/root/work/ws/liba/src" "$TD/root/work/ws/app/src"
  cat > "$TD/root/work/ws/Cargo.toml" << 'EOF'
[workspace]
members = ["liba", "app"]
resolver = "2"
EOF
  cat > "$TD/root/work/ws/liba/Cargo.toml" << 'EOF'
[package]
name = "liba"
version = "0.1.0"
edition = "2021"
EOF
  cat > "$TD/root/work/ws/liba/build.rs" << 'EOF'
fn main() { println!("cargo:rustc-env=FP_BUILD_TAG=GOLDEN_RS"); }
EOF
  cat > "$TD/root/work/ws/liba/src/lib.rs" << 'EOF'
pub fn tag() -> &'static str { env!("FP_BUILD_TAG") }
#[test] fn it_works() { assert_eq!(tag(), "GOLDEN_RS"); }
EOF
  cat > "$TD/root/work/ws/app/Cargo.toml" << 'EOF'
[package]
name = "app"
version = "0.1.0"
edition = "2021"
[dependencies]
liba = { path = "../liba" }
EOF
  cat > "$TD/root/work/ws/app/src/main.rs" << 'EOF'
fn main() { println!("{}", liba::tag()); }
#[test] fn app_works() { assert_eq!(liba::tag(), "GOLDEN_RS"); }
EOF

  "$FP" -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/ws \
    "$PREFIX/bin/cargo" test --quiet
  pass "cargo multi-crate workspace test (with build.rs)"
else
  echo "  SKIP: cargo not present at $PREFIX/bin/cargo"
fi

if [ "$RUN_BENCH" = "1" ] && command -v proot >/dev/null 2>&1; then
  echo "=== [6/6] Deterministic Benchmarks: fastproot vs stock proot ==="
  cat > "$TD/bench.c" << 'EOF'
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static double ms_since(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000.0 + (b.tv_nsec - a.tv_nsec) / 1e6;
}

int main(int argc, char **argv) {
    int mode = (argc > 1) ? atoi(argv[1]) : 0;
    struct timespec t0, t1;
    struct stat st;
    if (mode == 0) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < 20000; i++) stat("/work/bench_target", &st);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        printf("stat_20k_ms=%.2f\n", ms_since(t0, t1));
    } else if (mode == 1) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < 20000; i++) stat("/work/no_such_file_xyz", &st);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        printf("enoent_20k_ms=%.2f\n", ms_since(t0, t1));
    } else {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < 20000; i++) {
            int fd = open("/work/bench_target", O_RDONLY | O_CLOEXEC);
            if (fd >= 0) close(fd);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        printf("open_close_20k_ms=%.2f\n", ms_since(t0, t1));
    }
    return 0;
}
EOF
  clang -O2 "$TD/bench.c" -o "$TD/root/work/bench"
  echo "x" > "$TD/root/work/bench_target"

  for m in 0 1 2; do
    p_out=$(proot -r "$TD/root" "${BINDS[@]}" -w /work /work/bench "$m" 2>/dev/null || echo "proot-failed")
    f_out=$("$FP" -r "$TD/root" "${BINDS[@]}" -w /work /work/bench "$m")
    n_out=$("$FP" --no-svc-patch -r "$TD/root" "${BINDS[@]}" -w /work /work/bench "$m")
    printf "  proot: %-26s | fastproot: %-26s | no-svc: %s\n" "$p_out" "$f_out" "$n_out"
  done

  if [ -d "$DEB_ROOTFS/usr" ]; then
    PROOT_BIN="$(command -v proot)"
    t0=$(date +%s%N)
    p_ms=unavailable
    env -i PROOT_TMP_DIR="$PREFIX/tmp" PATH=/usr/bin:/bin "$PROOT_BIN" -0 -L -w / -r "$DEB_ROOTFS" -b /dev -b /proc /usr/bin/find /usr >/dev/null 2>&1 && p_ok=1 || p_ok=0
    t1=$(date +%s%N)
    [ "$p_ok" = 1 ] && p_ms="$(((t1 - t0) / 1000000))ms"
    t2=$(date +%s%N)
    env -i PATH=/usr/bin:/bin "$FP" -0 -L -w / -r "$DEB_ROOTFS" -b /dev -b /proc /usr/bin/find /usr >/dev/null 2>&1
    t3=$(date +%s%N)
    t4=$(date +%s%N)
    env -i PATH=/usr/bin:/bin "$FP" --no-preload -0 -L -w / -r "$DEB_ROOTFS" -b /dev -b /proc /usr/bin/find /usr >/dev/null 2>&1
    t5=$(date +%s%N)
    printf "  find /usr (Debian): proot=%s | fastproot=%dms | no-preload=%dms\n" \
      "$p_ms" "$(((t3 - t2) / 1000000))" "$(((t5 - t4) / 1000000))"
  fi

  if [ -x "$PREFIX/bin/cargo" ]; then
    for kind in cold noop; do
      if [ "$kind" = "cold" ]; then rm -rf "$TD/root/work/ws/target"; fi
      t0=$(date +%s%N)
      proot -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/ws \
        "$PREFIX/bin/cargo" test --quiet >/dev/null 2>&1
      t1=$(date +%s%N)
      if [ "$kind" = "cold" ]; then rm -rf "$TD/root/work/ws/target"; fi
      t2=$(date +%s%N)
      "$FP" -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/ws \
        "$PREFIX/bin/cargo" test --quiet >/dev/null 2>&1
      t3=$(date +%s%N)
      printf "  cargo test (%s): proot=%dms | fastproot=%dms\n" \
        "$kind" "$(((t1 - t0) / 1000000))" "$(((t3 - t2) / 1000000))"
    done
  fi
fi

