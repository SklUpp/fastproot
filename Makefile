CC ?= clang
PREFIX ?= /usr/local
BINDIR = $(DESTDIR)$(PREFIX)/bin
LIBEXECDIR = $(DESTDIR)$(PREFIX)/libexec/fastproot
CFLAGS ?= -O2 -Wall -Wextra -Iinclude
LOADER_CFLAGS = -O2 -Wall -Wextra -Iinclude -nostdlib -ffreestanding -fno-stack-protector -fno-builtin -fPIE -mno-outline-atomics -mgeneral-regs-only -ffixed-x28
LOADER_LDFLAGS = -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker -Wl,-z,noexecstack

ALL_BINS = bin/fastproot bin/fastproot-loader bin/libfp_preload.so
PRELOAD_CFLAGS = -O2 -Wall -Wextra -Werror -fPIC -shared -nostdlib -fno-stack-protector -mno-outline-atomics -mgeneral-regs-only -ffreestanding -fno-asynchronous-unwind-tables -fno-unwind-tables -Iinclude
PRELOAD_LDFLAGS = -Wl,-soname,libfp_preload.so -Wl,--allow-shlib-undefined -Wl,-z,noexecstack

all: $(ALL_BINS)

bin:
	mkdir -p bin

bin/fastproot: src/fastproot.c include/fp_config.h include/fp_sys.h | bin
	$(CC) $(CFLAGS) src/fastproot.c -o $@
	@command -v patchelf >/dev/null 2>&1 && patchelf --remove-rpath $@ || true

bin/fastproot-loader: src/loader_entry.S src/loader.c src/path.c src/trap.c src/nr_policy.c src/svc_patch.c src/features.c include/fp_config.h include/fp_sys.h include/fp_runtime.h | bin
	$(CC) $(LOADER_CFLAGS) $(LOADER_LDFLAGS) \
		src/loader_entry.S src/loader.c src/path.c src/trap.c src/nr_policy.c src/svc_patch.c src/features.c -o $@

bin/libfp_preload.so: src/preload.c include/fp_config.h include/fp_sys.h | bin
	$(CC) $(PRELOAD_CFLAGS) $(PRELOAD_LDFLAGS) src/preload.c -o $@
	@command -v patchelf >/dev/null 2>&1 && patchelf --remove-rpath $@ || true

android-jnilibs: all
	mkdir -p bin/jnilibs/arm64-v8a
	cp -f bin/fastproot bin/jnilibs/arm64-v8a/libfastproot.so
	cp -f bin/fastproot-loader bin/jnilibs/arm64-v8a/libfastproot_loader.so
	cp -f bin/libfp_preload.so bin/jnilibs/arm64-v8a/libfp_preload.so
install: all
	install -d "$(BINDIR)" "$(LIBEXECDIR)"
	install -m 755 bin/fastproot "$(BINDIR)/fastproot"
	install -m 755 bin/fastproot-loader "$(LIBEXECDIR)/fastproot-loader"
	install -m 755 bin/libfp_preload.so "$(LIBEXECDIR)/libfp_preload.so"

uninstall:
	rm -f "$(BINDIR)/fastproot" "$(LIBEXECDIR)/fastproot-loader" "$(LIBEXECDIR)/libfp_preload.so"
	-rmdir "$(LIBEXECDIR)" 2>/dev/null || true

unit:
	bash tests/unit/run.sh

# Static tooling gates.  Shell scripts gate on findings when shellcheck is
# installed; the analyzer uses each translation unit's real build flags.
# ANALYZE_DEBT lists files with known pre-existing findings owned by other
# workstreams: the gate still fails on findings anywhere else.
ANALYZE_DEBT ?= src/loader.c src/path.c
SHELL_LINT_SRCS = tests/*.sh tests/envs/*.sh tests/fuzz/*.sh

lint:
	@set -e; \
	if command -v shellcheck >/dev/null 2>&1; then \
		echo "lint: shellcheck"; \
		shellcheck -x $(SHELL_LINT_SRCS); \
	else \
		echo "lint: shellcheck not found; skipping shell scripts"; \
	fi
	@set -e; \
	if ! command -v clang >/dev/null 2>&1; then \
		echo "lint: clang not found; skipping static analyzer"; \
		exit 0; \
	fi; \
	out=$$(mktemp -d "$${TMPDIR:-$${PREFIX:-/tmp}/tmp}/fp-lint.XXXXXX") || exit 1; \
	trap 'rm -rf "$$out"' EXIT INT TERM; \
	status=0; findings=0; \
	for f in src/*.c; do \
		case $$f in \
		src/fastproot.c) flags="$(CFLAGS)";; \
		src/preload.c) flags="$(filter-out -shared,$(PRELOAD_CFLAGS))";; \
		*) flags="$(LOADER_CFLAGS)";; \
		esac; \
		log=$$out/$$(basename "$$f").log; \
		if ! clang --analyze $$flags -o "$$out/$$(basename "$$f").plist" "$$f" 2>"$$log"; then \
			echo "lint: analyzer failed on $$f"; cat "$$log"; status=1; continue; \
		fi; \
		n=$$(grep -cE 'warning: .* \[[A-Za-z0-9._]+\]$$' "$$log" || true); \
		if [ "$$n" -gt 0 ]; then \
			findings=$$((findings + n)); \
			case " $(ANALYZE_DEBT) " in \
			*" $$f "*) echo "lint: $$n known analyzer finding(s) in $$f (debt)";; \
			*) echo "lint: $$n analyzer finding(s) in $$f"; cat "$$log"; status=1;; \
			esac; \
		fi; \
	done; \
	echo "lint: analyzer findings=$$findings"; \
	exit $$status

perf-gate: all
	bash tests/perf_gate.sh

test: all unit
	bash tests/run_tests.sh

golden: all
	bash tests/golden_suite.sh

clean:
	rm -rf bin

.PHONY: all install uninstall unit test golden clean android-jnilibs lint perf-gate
