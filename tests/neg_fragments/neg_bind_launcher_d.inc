# ---------------------------------------------------------------- neg_clr
# A binary whose PT_LOADs share a page (needs_copy path) with a PROT_NONE
# hole between segments: the loader must flush I/D-cache per segment, not
# over the whole span (DC CVAC into the hole faults — guaranteed SIGSEGV
# on needs_copy images e.g. 16K-page kernels with packed layouts).
cat > "$TD/neg_clr.c" <<EOF
$PRELUDE
static volatile int counter;
__attribute__((section(".farro"), used)) static const char farc='F';
__attribute__((section(".farro"), used)) static const char farc2='z';
void _start(void){
 long fd=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0);
 if(fd<0) ex(10);
 counter++;
 if(farc!='F'||farc2!='z') ex(11);
 if(counter!=1) ex(12);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
cat > "$TD/neg_clr.ld" <<'LDEOF'
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); far PT_LOAD FLAGS(4); }
SECTIONS {
 . = 0x200000;
 .text : { *(.text*) *(.rodata*) } :text
 .data : { *(.data*) *(.sdata*) } :data
 .bss : { *(.bss*) *(COMMON) } :data
 . = 0x300000;
 .farro : { *(.farro) } :far
 /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) *(.ARM.exidx*) }
}
LDEOF
"$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -mgeneral-regs-only \
    -Wl,-e,_start -Wl,-T,"$TD/neg_clr.ld" "$TD/neg_clr.c" -o "$TD/neg_clr" ||
    fail "cannot build probe neg_clr"
cp "$TD/neg_clr" "$ROOT/neg_clr"
expect_rc "ELF shared-page segment + hole flush" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_clr

