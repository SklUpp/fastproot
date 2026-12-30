# Manual probes

These probes are **manual-only**: they are not wired into CI, `tests/run_all.sh`,
or any Makefile target. Each file's header comment documents its build and run
recipe; commands below assume the repository root as the working directory.

- `android_physical_run.sh` — device-side, manual-only runner for
  `docs/how-to/android-physical-checklist.md` P1–P6 on a physical
  Android/Termux host (metadata, raw `kernel_probe.sh`, fastproot
  `--probe`/`--doctor`, `/proc/uptime` states, exec-mapping and
  `--wx-so-fallback` smoke, BTI auxval/guest ELF, `readelf` `p_align`). It is
  never invoked by CI; failures are recorded in the report and do not abort
  the run. Requires a guest rootfs and a built `bin/fastproot`.
  `bash tests/manual/android_physical_run.sh --root "$PREFIX/var/lib/proot-distro/installed-rootfs/debian"`
  (optional `--out FILE`, default stdout; `FP=/path/to/fastproot` overrides).
- `w2_fast_probe.sh` — launcher probes for `--probe`, `--help`, `--version`,
  `--wx-so-fallback`, and (when `FP_ROOT` is set) guest `/proc` and `.fp-ux-*`
  pruning checks. Requires a built `bin/fastproot` (or set `FP`). Optional
  environment: `FP_ROOT` (guest rootfs; enables rootfs probes), `FP_SH`
  (guest shell, default `/bin/sh`).
  `bash tests/manual/w2_fast_probe.sh`
- `w3_overlay_probe.c` — host-side probe of `src/ro_bind.c` (partial-tail sync,
  mirror dedup, hash-index paths).
  `cc -std=gnu11 -O1 -g -Wall -Wextra -Iinclude tests/manual/w3_overlay_probe.c -o /tmp/w3_overlay_probe && /tmp/w3_overlay_probe`
- `w3_svc_probe.c` — host-side probe of `src/svc_patch.c` stats bucketing
  (`<pid&31>` bucket, no per-pid file, temp cleanup).
  `cc -std=gnu11 -O1 -g -Wall -Wextra -Iinclude -Itests/unit tests/unit/stubs.c tests/manual/w3_svc_probe.c -o /tmp/w3_svc_probe && /tmp/w3_svc_probe`
- `w3_loader_probe.c` — freestanding musl-guest probe of the preload library's
  file-backed SysV SHM wrappers. Build against an alpine/musl aarch64 rootfs as
  documented in the file header, then run under `bin/fastproot`.
- `w6_overlay_probe.c` — host-side probe of `src/overlay.c` copy-up provenance
  markers, `.fp-cu` visibility, temp-fd duplication, mode-12 copy rewind, and
  link materialization.
  `cc -std=gnu11 -O1 -g -Wall -Wextra -Iinclude tests/manual/w6_overlay_probe.c -o /tmp/w6_overlay_probe && /tmp/w6_overlay_probe`
- `w6_recheck_probe.c` — musl-guest probes for detached-temp `fchmod` and
  cross-process SysV `IPC_RMID` cleanup (`f1` / `f2` modes). Build/run recipe
  in the file header under `bin/fastproot`.
- `w6_trap_probe.c` — freestanding raw-svc trap regression probe (`l2s-nlink0`,
  `l2s-rename`, `recv-rem`, `dac-0555` modes). Build command in the file header;
  run the binary inside the guest.
