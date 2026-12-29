# ---------------------------------------------------------------- ELF negatives
for name in bad32 badphnum badphent; do
    case "$name" in
        bad32)  head -c 32 "$TD/neg_tc" > "$ROOT/$name" ;;
        badphnum)  cp "$TD/neg_tc" "$ROOT/$name"
                printf '\x00\x10' | dd of="$ROOT/$name" bs=1 seek=56 conv=notrunc 2>/dev/null ;;
        badphent)  cp "$TD/neg_tc" "$ROOT/$name"
                printf '\x00\x00' | dd of="$ROOT/$name" bs=1 seek=54 conv=notrunc 2>/dev/null ;;
    esac
    set +e
    "$FP" --clean-env -r "$ROOT" "/$name" >"$TD/out.txt" 2>"$TD/err.txt"
    rc=$?
    set +e
    [ "$rc" -ne 0 ] && [ "$rc" -lt 128 ] ||
        fail "ELF $name: rc=$rc want clean reject (nonzero <128)"
    grep -q "fastproot:" "$TD/err.txt" ||
        fail "ELF $name: stderr lacks fastproot: prefix: $(cat "$TD/err.txt")"
    ok "ELF $name rejected cleanly"
done

# Craft ELF fixtures with an exact binary layout:
#  * hole_elf: two PT_LOADs at 0x200000/0x400000 with the program-header
#    table physically inside the second LOAD at file offset 0x2000, so the
#    loader's legacy ehdr address (phdr_vaddr - e_phoff) is 0x3fe000, a
#    PROT_NONE hole between the segments.  The loader must patch/execute it
#    from its own safe ehdr/phdr copies instead of dereferencing that hole.
#  * badinterp_main: ET_EXEC with PT_INTERP=/badinterp.
#  * badinterp: otherwise valid aarch64 ELF whose e_type is ET_REL; the
#    loader must reject it with ENOEXEC when loading the interpreter.
cat > "$TD/mkelf.c" <<'MKEOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void w16(unsigned char *p, uint16_t v){
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
}
static void w32(unsigned char *p, uint32_t v){
    for (int i = 0; i < 4; i++) p[i] = (unsigned char)(v >> (8 * i));
}
static void w64(unsigned char *p, uint64_t v){
    for (int i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (8 * i));
}
struct ph { uint32_t type, flags; uint64_t off, va, fsz, msz; };
static void put_ph(unsigned char *p, struct ph h){
    w32(p + 0, h.type); w32(p + 4, h.flags);
    w64(p + 8, h.off); w64(p + 16, h.va); w64(p + 24, h.va);
    w64(p + 32, h.fsz); w64(p + 40, h.msz); w64(p + 48, 0x1000);
}
static void put_ehdr(unsigned char *p, uint16_t type, uint16_t phnum,
                     uint64_t phoff, uint64_t entry){
    memset(p, 0, 64);
    p[0] = 0x7f; p[1] = 'E'; p[2] = 'L'; p[3] = 'F';
    p[4] = 2; p[5] = 1; p[6] = 1;
    w16(p + 16, type); w16(p + 18, 183); w32(p + 20, 1);
    w64(p + 24, entry); w64(p + 32, phoff);
    w16(p + 52, 64); w16(p + 54, 56); w16(p + 56, phnum);
}
static void put_exit(unsigned char *p, uint32_t code){
    w32(p + 0, 0xd2800000U | (code << 5));      /* movz x0,#code */
    w32(p + 4, 0xd2800000U | (94U << 5) | 8U);  /* movz x8,#94 */
    w32(p + 8, 0xd4000001U);                    /* svc #0 */
    w32(p + 12, 0x14000000U);                   /* b . */
}
static unsigned char *zbuf(size_t n){
    unsigned char *b = calloc(1, n);
    if (!b) { perror("calloc"); exit(1); }
    return b;
}
static void emit(const char *dir, const char *name, unsigned char *b, size_t n){
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); exit(1); }
    if (fwrite(b, 1, n, f) != n || fclose(f) != 0) { perror(path); exit(1); }
}
int main(int argc, char **argv){
    if (argc != 2) return 2;
    unsigned char *b = zbuf(0x3000);
    put_exit(b + 0x1000, 0);
    put_ehdr(b, 2, 2, 0x2000, 0x200000);
    struct ph h0 = {1, 5, 0x1000, 0x200000, 0x100, 0x100};
    struct ph h1 = {1, 4, 0x2000, 0x400000, 0x200, 0x200};
    put_ph(b + 0x2000, h0);
    put_ph(b + 0x2000 + 56, h1);
    emit(argv[1], "hole_elf", b, 0x3000);

    unsigned char *m = zbuf(0x2000);
    put_exit(m + 0x1000, 7);
    memcpy(m + 0x800, "/badinterp", 11);
    put_ehdr(m, 2, 2, 64, 0x300000);
    struct ph mi = {3, 4, 0x800, 0, 11, 11};
    struct ph ml = {1, 5, 0x1000, 0x300000, 0x100, 0x100};
    put_ph(m + 64, mi);
    put_ph(m + 64 + 56, ml);
    emit(argv[1], "badinterp_main", m, 0x2000);

    unsigned char *bp = zbuf(0x2000);
    put_exit(bp + 0x1000, 33);
    put_ehdr(bp, 1, 1, 64, 0x400000);
    struct ph bl = {1, 5, 0x1000, 0x400000, 0x100, 0x100};
    put_ph(bp + 64, bl);
    emit(argv[1], "badinterp", bp, 0x2000);
    return 0;
}
MKEOF
"$CC" -O2 -std=gnu11 -o "$TD/mkelf" "$TD/mkelf.c" ||
    fail "cannot build ELF fixture generator"
"$TD/mkelf" "$ROOT" || fail "cannot generate ELF fixtures"
chmod 755 "$ROOT/hole_elf" "$ROOT/badinterp_main" "$ROOT/badinterp"

expect_rc "ELF PROT_NONE hole between PT_LOADs runs" 0 \
    "$FP" --clean-env -r "$ROOT" /hole_elf

set +e
"$FP" --clean-env -r "$ROOT" /badinterp_main >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
[ "$rc" -ne 0 ] && [ "$rc" -lt 128 ] ||
    fail "ELF bad interp e_type: rc=$rc want clean reject (nonzero <128)"
grep -q "fastproot:" "$TD/err.txt" ||
    fail "ELF bad interp e_type: stderr lacks fastproot: prefix: $(cat "$TD/err.txt")"
grep -q "Exec format error" "$TD/err.txt" ||
    fail "ELF bad interp e_type: stderr lacks ENOEXEC: $(cat "$TD/err.txt")"
ok "ELF bad interp e_type rejected as ENOEXEC"

