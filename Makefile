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

bin/fastproot-loader: src/loader_entry.S src/loader.c src/path.c src/trap.c src/svc_patch.c src/features.c include/fp_config.h include/fp_sys.h include/fp_runtime.h | bin
	$(CC) $(LOADER_CFLAGS) $(LOADER_LDFLAGS) \
		src/loader_entry.S src/loader.c src/path.c src/trap.c src/svc_patch.c src/features.c -o $@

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

test: all unit
	bash tests/run_tests.sh

golden: all
	bash tests/golden_suite.sh

clean:
	rm -rf bin

.PHONY: all install uninstall unit test golden clean android-jnilibs
