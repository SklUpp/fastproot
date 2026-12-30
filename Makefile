CC ?= clang
PREFIX ?= /usr/local
BINDIR = $(DESTDIR)$(PREFIX)/bin
LIBEXECDIR = $(DESTDIR)$(PREFIX)/libexec/fastproot
CFLAGS ?= -O2 -Wall -Wextra -Iinclude
FP_GIT_HASH := $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
# Reproducible builds (Phase 8.3): when SOURCE_DATE_EPOCH is set, remap the
# build directory prefix so __FILE__/debug/macro paths do not depend on the
# checkout location.  Unset SDE leaves every flag untouched.
SDE_CFLAGS :=
ifneq ($(SOURCE_DATE_EPOCH),)
SDE_CFLAGS = -ffile-prefix-map=$(CURDIR)=.
endif
LAUNCHER_CFLAGS = -DFP_GIT_HASH='"$(FP_GIT_HASH)"' -mbranch-protection=none $(SDE_CFLAGS)
LAUNCHER_LDFLAGS = -Wl,-z,max-page-size=16384
LOADER_CFLAGS = -O2 -Wall -Wextra -Wframe-larger-than=2048 -Iinclude -nostdlib -ffreestanding -fno-stack-protector -fno-builtin -fPIE -mno-outline-atomics -mgeneral-regs-only -ffixed-x28 -mbranch-protection=none $(SDE_CFLAGS)
LOADER_LDFLAGS = -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker -Wl,-z,noexecstack -Wl,-z,max-page-size=16384

ALL_BINS = bin/fastproot bin/fastproot-loader bin/libfp_preload.so
LAUNCHER_SRCS = src/fastproot.c src/launcher_bpf.c src/launcher_probe.c src/launcher_snap.c

PRELOAD_SRCS = src/preload.c src/preload_shm.c
PRELOAD_CFLAGS = -O2 -Wall -Wextra -Werror -fPIC -shared -nostdlib -fno-stack-protector -fno-builtin -mno-outline-atomics -mgeneral-regs-only -ffreestanding -fno-asynchronous-unwind-tables -fno-unwind-tables -mbranch-protection=none -Iinclude $(SDE_CFLAGS)
PRELOAD_LDFLAGS = -Wl,-soname,libfp_preload.so -Wl,--allow-shlib-undefined -Wl,-z,noexecstack -Wl,-z,max-page-size=16384
# Android/Termux cross build: bionic has no link-time libc on non-Android hosts.
# ANDROID_SYSROOT = Termux ndk-sysroot (headers + crt*.o), ANDROID_STUBDIR =
# empty libc.so carrying only its SONAME, ANDROID_BUILTINS = compiler-rt.
ANDROID_TARGET ?= aarch64-linux-android24
ANDROID_STUBDIR ?=
ANDROID_BUILTINS ?=
ifneq ($(ANDROID_SYSROOT),)
ANDROID_CFLAGS = --target=$(ANDROID_TARGET) -nostdinc -isystem $(ANDROID_SYSROOT)/include -isystem $(ANDROID_SYSROOT)/include/aarch64-linux-android -isystem $(shell $(CC) -print-resource-dir)/include -fuse-ld=lld $(SDE_CFLAGS)
ANDROID_LDFLAGS = -Wl,-z,max-page-size=16384
# The CI stub libc.so carries a SONAME only, so symbol resolution is
# deferred to bionic at load time; ignore undefined symbols from object
# files (not from shared libraries) to keep the link scoped.
LAUNCHER_LINK = $(CC) $(ANDROID_CFLAGS) -DFP_GIT_HASH='"$(FP_GIT_HASH)"' -O2 -Wall -Wextra -Iinclude -nostdlib -fPIE -pie -mbranch-protection=none -Wl,-dynamic-linker,/system/bin/linker64 -Wl,-z,noexecstack -Wl,--unresolved-symbols=ignore-in-object-files -Wl,--pack-dyn-relocs=none $(ANDROID_LDFLAGS) $(ANDROID_SYSROOT)/lib/crtbegin_dynamic.o $(LAUNCHER_SRCS) $(ANDROID_SYSROOT)/lib/crtend_android.o -L$(ANDROID_STUBDIR) -lc $(ANDROID_BUILTINS)
endif
ifneq ($(ANDROID_SYSROOT),)
LOADER_CFLAGS += $(ANDROID_CFLAGS)
LOADER_LDFLAGS += $(ANDROID_LDFLAGS)
PRELOAD_CFLAGS += $(ANDROID_CFLAGS)
PRELOAD_LDFLAGS += $(ANDROID_LDFLAGS)
endif

all: $(ALL_BINS)

bin:
	mkdir -p bin

bin/fastproot: $(LAUNCHER_SRCS) include/fp_config.h include/fp_sys.h include/fp_nr_table.h include/fp_limits.h include/fp_overlay_enc.h include/fp_launcher_internal.h | bin
	$(if $(ANDROID_SYSROOT),$(LAUNCHER_LINK),$(CC) $(LAUNCHER_CFLAGS) $(CFLAGS) $(LAUNCHER_LDFLAGS) $(LAUNCHER_SRCS)) -o $@
	@command -v patchelf >/dev/null 2>&1 && patchelf --remove-rpath $@ || true

bin/fastproot-loader: src/loader_entry.S src/loader.c src/path.c src/overlay.c src/trap.c src/clone.c src/dents.c src/scratch.c src/sigframe.c src/vdir.c src/sock_unix.c src/fake_proc.c src/ro_bind.c src/cred.c src/guest_mem.c src/l2s.c src/dac.c src/nr_policy.c src/svc_patch.c src/features.c include/fp_config.h include/fp_sys.h include/fp_runtime.h include/fp_nr_table.h include/fp_limits.h include/fp_icache.h include/fp_diag.h include/fp_trap_internal.h include/fp_overlay_enc.h | bin
	$(CC) $(LOADER_CFLAGS) $(LOADER_LDFLAGS) \
		src/loader_entry.S src/loader.c src/path.c src/overlay.c src/trap.c src/clone.c src/dents.c src/scratch.c src/sigframe.c src/vdir.c src/sock_unix.c src/fake_proc.c src/ro_bind.c src/cred.c src/guest_mem.c src/l2s.c src/dac.c src/nr_policy.c src/svc_patch.c src/features.c -o $@

bin/libfp_preload.so: $(PRELOAD_SRCS) include/fp_config.h include/fp_sys.h include/fp_nr_table.h include/fp_limits.h include/fp_icache.h include/fp_diag.h include/fp_preload_internal.h | bin
	$(CC) $(PRELOAD_CFLAGS) $(PRELOAD_LDFLAGS) $(PRELOAD_SRCS) -o $@
	@command -v patchelf >/dev/null 2>&1 && patchelf --remove-rpath $@ || true

android-jnilibs: all
	mkdir -p bin/jnilibs/arm64-v8a
	cp -f bin/fastproot bin/jnilibs/arm64-v8a/libfastproot.so
	cp -f bin/fastproot-loader bin/jnilibs/arm64-v8a/libfastproot_loader.so
	cp -f bin/libfp_preload.so bin/jnilibs/arm64-v8a/libfp_preload.so
MANDIR = $(DESTDIR)$(PREFIX)/share/man/man1
BASHCOMPDIR = $(DESTDIR)$(PREFIX)/share/bash-completion/completions

install: all
	install -d "$(BINDIR)" "$(LIBEXECDIR)"
	install -m 755 bin/fastproot "$(BINDIR)/fastproot"
	install -m 755 bin/fastproot-loader "$(LIBEXECDIR)/fastproot-loader"
	install -m 755 bin/libfp_preload.so "$(LIBEXECDIR)/libfp_preload.so"
	install -d "$(MANDIR)" "$(BASHCOMPDIR)"
	install -m 644 contrib/fastproot.1 "$(MANDIR)/fastproot.1"
	install -m 644 contrib/fastproot.bash "$(BASHCOMPDIR)/fastproot"

uninstall:
	rm -f "$(BINDIR)/fastproot" "$(LIBEXECDIR)/fastproot-loader" "$(LIBEXECDIR)/libfp_preload.so"
	rm -f "$(MANDIR)/fastproot.1" "$(BASHCOMPDIR)/fastproot"
	-rmdir "$(LIBEXECDIR)" 2>/dev/null || true

unit: bin/fastproot-loader bin/libfp_preload.so
	UNIT_CFLAGS="$(UNIT_CFLAGS) $(SDE_CFLAGS)" bash tests/unit/run.sh

# libFuzzer harnesses (Phase 8.1): 3 isolated targets covering path
# translation, ELF/SVC-site parsing and /proc synthesis.  FUZZ_MODE=local
# swaps the libFuzzer/ASan/UBSan runtime for the harnesses' thin file-reading
# driver so the same TUs and corpora run on hosts whose clang ships no
# compiler-rt sanitizer libraries; CI uses the default libfuzzer mode.
FUZZ_MODE ?= libfuzzer
FUZZ_CC ?= clang
FUZZ_CFLAGS = -std=gnu11 -O1 -g -Wall -Wextra -Wno-unused-parameter -Iinclude -Itests/unit $(SDE_CFLAGS)
FUZZ_SMOKE_SECS ?= 60
FUZZ_CORPUS_DIR = tests/fuzz/corpus
FUZZ_DEPS = tests/unit/stubs.c tests/unit/stubs.h $(wildcard include/*.h) \
	src/path.c src/svc_patch.c src/fake_proc.c
ifeq ($(FUZZ_MODE),libfuzzer)
FUZZ_BIN_DIR = bin/fuzz
FUZZ_MODE_FLAGS = -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer
else ifeq ($(FUZZ_MODE),local)
FUZZ_BIN_DIR = bin/fuzz-local
FUZZ_MODE_FLAGS = -DFP_FUZZ_LOCAL_MAIN
else
$(error FUZZ_MODE must be libfuzzer or local (got '$(FUZZ_MODE)'))
endif
FUZZ_HARNESSES = path elf fake_proc
FUZZ_BINS = $(addprefix $(FUZZ_BIN_DIR)/fuzz_,$(FUZZ_HARNESSES))

$(FUZZ_BIN_DIR):
	mkdir -p $@

$(FUZZ_BIN_DIR)/fuzz_%: tests/fuzz/fuzz_%.c $(FUZZ_DEPS) | $(FUZZ_BIN_DIR)
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(FUZZ_MODE_FLAGS) -o $@ $< tests/unit/stubs.c

fuzz-build: $(FUZZ_BINS)

fuzz-regress: fuzz-build
	@set -e; \
	tmpbase=$${TMPDIR:-}; \
	if [ -z "$$tmpbase" ]; then \
		if [ -n "$${PREFIX:-}" ] && [ -d "$${PREFIX}/tmp" ]; then tmpbase="$${PREFIX}/tmp"; else tmpbase=/tmp; fi; \
	fi; \
	for h in $(FUZZ_HARNESSES); do \
		tmp=$$(mktemp -d "$$tmpbase/fp-fuzz-reg.XXXXXX"); \
		cp -R "$(FUZZ_CORPUS_DIR)/$$h/." "$$tmp/"; \
		echo "fuzz-regress: $$h"; \
		if [ "$(FUZZ_MODE)" = local ]; then \
			for f in "$(FUZZ_CORPUS_DIR)/$$h"/*; do \
				$(FUZZ_BIN_DIR)/fuzz_$$h "$$f"; \
			done; \
		else \
			$(FUZZ_BIN_DIR)/fuzz_$$h -runs=1 -seed=1 -artifact_prefix="$$tmp/" "$$tmp"; \
		fi; \
		rm -rf "$$tmp"; \
	done

fuzz-smoke: fuzz-build
	@set -e; \
	tmpbase=$${TMPDIR:-}; \
	if [ -z "$$tmpbase" ]; then \
		if [ -n "$${PREFIX:-}" ] && [ -d "$${PREFIX}/tmp" ]; then tmpbase="$${PREFIX}/tmp"; else tmpbase=/tmp; fi; \
	fi; \
	for h in $(FUZZ_HARNESSES); do \
		tmp=$$(mktemp -d "$$tmpbase/fp-fuzz-smoke.XXXXXX"); \
		cp -R "$(FUZZ_CORPUS_DIR)/$$h/." "$$tmp/"; \
		echo "fuzz-smoke: $$h ($(FUZZ_SMOKE_SECS)s)"; \
		if [ "$(FUZZ_MODE)" = local ]; then \
			start=$$(date +%s); \
			while :; do \
				for f in "$(FUZZ_CORPUS_DIR)/$$h"/*; do \
					$(FUZZ_BIN_DIR)/fuzz_$$h "$$f"; \
				done; \
				now=$$(date +%s); \
				[ $$((now - start)) -ge $(FUZZ_SMOKE_SECS) ] && break; \
			done; \
		else \
			$(FUZZ_BIN_DIR)/fuzz_$$h -max_total_time=$(FUZZ_SMOKE_SECS) -seed=1 -artifact_prefix="$$tmp/" "$$tmp"; \
		fi; \
		rm -rf "$$tmp"; \
	done

docs-check: bin/fastproot
	bash scripts/docs-check.sh

# Static tooling gates.  Shell scripts gate on findings when shellcheck is
# installed; the analyzer uses each translation unit's real build flags.
#
# ANALYZE_BASELINE pins the exact pre-existing analyzer findings owned by other
# workstreams, keyed by reported file, checker and message.  Line/column are
# deliberately excluded so ordinary sibling edits do not churn the baseline.
# Only these exact findings are tolerated; anything else fails, and entries
# should be deleted once the owning workstream fixes them.
# Triage (2026-12, external-audit wave 4):
# - fp_sys.h + loader.c FixedAddressDereference: INTENTIONAL.  Both are the
#   gate-page setup writing the trampoline/dispatch pointers at the fixed
#   FP_GATE_ADDR (ADR 0007 ABI); the address is the contract, not a bug.
# - loader.c NullDereference ('argv') and path.c NullDereference ('out'):
#   audited false positives under the CI clang analyzer (not reproduced by
#   newer clang).  The dereferenced arrays are kernel-provided argv/envp
#   (never NULL at loader entry; fp_exec_in_process NULL-checks argv) and
#   caller-owned fixed scratch out-buffers (non-NULL by construction).
#   Entries stay pinned: removing them risks lint failures on analyzer
#   versions that still emit the findings, keeping them costs nothing.
ANALYZE_BASELINE = \
	"include/fp_sys.h:core.FixedAddressDereference:Array access (from variable 'd') results in a dereference of a fixed address" \
	"src/loader.c:core.NullDereference:Array access (from variable 'argv') results in a null pointer dereference" \
	"src/loader.c:core.FixedAddressDereference:Dereference of a fixed address" \
	"src/path.c:core.NullDereference:Array access (from variable 'out') results in a null pointer dereference"
SHELL_LINT_SRCS = tests/*.sh tests/manual/*.sh tests/envs/*.sh tests/fuzz/*.sh tests/unit/*.sh scripts/*.sh scripts/fp-rootfs

lint:
	@set -e; \
	if command -v shellcheck >/dev/null 2>&1; then \
		echo "lint: shellcheck"; \
		shellcheck -x -S warning $(SHELL_LINT_SRCS); \
	else \
		echo "lint: shellcheck not found; skipping shell scripts"; \
	fi
	@set -e; \
	if ! command -v clang >/dev/null 2>&1; then \
		echo "lint: clang not found; skipping static analyzer"; \
		exit 0; \
	fi; \
	out=$$(mktemp -d "$${TMPDIR:-$${PREFIX:-/tmp}/tmp}/fp-lint.XXXXXX" 2>/dev/null \
	     || mktemp -d "$${TMPDIR:-/tmp}/fp-lint.XXXXXX" 2>/dev/null \
	     || mktemp -d "$${PREFIX:-/tmp}/tmp/fp-lint.XXXXXX") || exit 1; \
	trap 'rm -rf "$$out"' EXIT INT TERM; \
	printf '%s\n' $(ANALYZE_BASELINE) > "$$out/baseline"; \
	status=0; new=0; debt=0; \
	for f in src/*.c; do \
		case $$f in \
		src/fastproot.c|src/launcher_*.c) flags="$(CFLAGS)";; \
		src/preload*.c) flags="$(filter-out -shared,$(PRELOAD_CFLAGS))";; \
		*) flags="$(LOADER_CFLAGS)";; \
		esac; \
		log=$$out/$$(basename "$$f").log; \
		if ! clang --analyze $$flags -o "$$out/$$(basename "$$f").plist" "$$f" 2>"$$log"; then \
			echo "lint: analyzer failed on $$f"; cat "$$log"; status=1; continue; \
		fi; \
		grep -E 'warning: .* \[[A-Za-z0-9._]+\]$$' "$$log" > "$$out/findings" || true; \
		while IFS= read -r line; do \
			fp=$$(printf '%s' "$$line" | sed -E 's/^([^:]+):[0-9]+:[0-9]+: warning: (.*) \[([A-Za-z0-9._]+)\]$$/\1:\3:\2/'); \
			if grep -Fqx "$$fp" "$$out/baseline"; then \
				debt=$$((debt + 1)); \
			else \
				echo "lint: new analyzer finding in $$f:"; \
				printf '  %s\n' "$$line"; \
				new=$$((new + 1)); status=1; \
			fi; \
		done < "$$out/findings"; \
	done; \
	echo "lint: analyzer new findings=$$new, baselined=$$debt"; \
	exit $$status

# Phase 8.3: standalone clang analyzer gate for the hosted launcher sources
# (src/fastproot.c + src/launcher_*.c), mirroring the real launcher compile
# flags.  Artifacts stay in a temp dir; any warning fails the target.
# clang-only (CC is clang; -fanalyzer is a GCC flag and not used here).
analyze-launcher:
	@set -e; \
	if ! command -v clang >/dev/null 2>&1; then \
		echo "analyze-launcher: clang not found"; \
		exit 1; \
	fi; \
	out=$$(mktemp -d "$${TMPDIR:-$${PREFIX:-/tmp}/tmp}/fp-analyze-launcher.XXXXXX" 2>/dev/null \
	     || mktemp -d "$${TMPDIR:-/tmp}/fp-analyze-launcher.XXXXXX" 2>/dev/null \
	     || mktemp -d "$${PREFIX:-/tmp}/tmp/fp-analyze-launcher.XXXXXX") || exit 1; \
	trap 'rm -rf "$$out"' EXIT INT TERM; \
	findings=0; status=0; \
	for f in $(LAUNCHER_SRCS); do \
		base=$$(basename "$$f" .c); \
		log="$$out/$$base.log"; \
		if ! clang --analyze $(LAUNCHER_CFLAGS) $(CFLAGS) -o "$$out/$$base.plist" "$$f" 2>"$$log"; then \
			echo "analyze-launcher: analyzer failed on $$f"; \
			cat "$$log"; \
			status=1; \
			continue; \
		fi; \
		grep -E 'warning: .* \[[A-Za-z0-9._-]+\]$$' "$$log" > "$$out/$$base.findings" || true; \
		n=$$(wc -l < "$$out/$$base.findings" | tr -d ' '); \
		if [ "$$n" -gt 0 ]; then \
			echo "analyze-launcher: $$f: $$n finding(s)"; \
			cat "$$out/$$base.findings"; \
			findings=$$((findings + n)); \
		fi; \
	done; \
	echo "analyze-launcher: findings=$$findings"; \
	[ "$$findings" -eq 0 ] || status=1; \
	exit $$status

perf-gate: all
	bash tests/perf_gate.sh

test: all unit docs-check
	bash tests/run_tests.sh

golden: all
	bash tests/golden_suite.sh

format-check:
	@command -v clang-format >/dev/null 2>&1 || { echo "format-check: clang-format not found, skipping"; exit 0; }
	@echo "format-check: .clang-format present; enforced on changed lines by reviewers (full-tree reformat not gated)"

clean:
	rm -rf bin

# Review hand-off bundles (Phase 0, fastproot9): code/tests/scripts/docs,
# no env rootfs payloads; output XML must stay untracked (see .gitignore).
# NOTE: without a local repomix binary the target falls back to unpinned
# `npx -y repomix` (fetches latest from npm; needs network on first run).
repomix:
	@RM=$$(command -v repomix 2>/dev/null || echo "npx -y repomix"); \
	if [ -n "$$(git ls-files -- 'repomix-*.xml' 2>/dev/null)" ]; then \
		echo "repomix: ERROR repomix-*.xml tracked by git (git rm --cached them)"; exit 1; \
	fi; \
	rm -f repomix-main.*.xml; \
	n=0; \
	run_pack() { n=$$((n + 1)); out="repomix-main.$$n.xml"; \
		echo "repomix: $$out $$*"; \
		$$RM --style xml --no-security-check --output "$$out" "$$@" \
			|| { echo "repomix: failed building $$out"; exit 1; }; }; \
	run_pack include src; \
	run_pack --include 'tests/unit/**' .; \
	run_pack --include 'tests/*.sh,tests/*.c,tests/*.h,tests/*.inc,tests/*.py,tests/*.md' .; \
	run_pack --ignore '**/roots/**,**/cache/**' tests/neg_fragments tests/golden_fragments tests/manual tests/fuzz tests/envs; \
	run_pack scripts contrib docs; \
	run_pack --include 'Makefile,LICENSE,.clang-format,.gitignore,.shellcheckrc,.github/workflows/**,.github/release-body.md,README.md,ARCHITECTURE.md,KERNELS.md,LIMITATIONS.md,THIRD_PARTY_NOTICES.md' .; \
	echo "repomix: $$n packs built, untracked OK"

check-fast:
	$(MAKE) all
	$(MAKE) unit
	$(MAKE) lint
	$(MAKE) docs-check
	git diff --check
	git diff --cached --check

.PHONY: all install uninstall unit docs-check test golden clean android-jnilibs lint analyze-launcher perf-gate format-check repomix check-fast fuzz-build fuzz-regress fuzz-smoke
