# ---------------------------------------------------------- overlay vfork child
# A vfork child shares the parent's mm: after the real clone it must resume
# the guest straight from the saved sigframe instead of unwinding through the
# parent's frozen handler/dispatch stack (a helper spilling there corrupted
# the parent's saved return address and killed the parent after exec).
cat > "$TD/neg_r11_vfork.c" <<EOF
$PRELUDE
static char p[]="/neg_r11_child";
static char *av[]={p,0};
static char *ev[]={0};
void _start(void){
 long pid=sc6(220,0x4111,0,0,0,0,0);
 if(pid==0){
  sc6(221,(long)p,(long)av,(long)ev,0,0,0);
  ex(90);
 }
 if(pid<0) ex(91);
 long st=0;
 long w=sc6(260,pid,(long)&st,0,0,0,0);
 if(w!=pid) ex(92);
 if((st&0x7f)!=0) ex(93);
 if(((st>>8)&0xff)!=42) ex(94);
 if(sc6(172,0,0,0,0,0,0)<=0) ex(95);
 ex(0);
}
EOF
cat > "$TD/neg_r11_child.c" <<EOF
$PRELUDE
void _start(void){ ex(42); }
EOF
build_probe neg_r11_vfork "$TD/neg_r11_vfork.c"
build_probe neg_r11_child "$TD/neg_r11_child.c"
cp "$TD/neg_r11_vfork" "$TD/neg_r11_child" "$LOWER/"
set +e
"$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r11_vfork \
    >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
if [ "$rc" -ne 0 ]; then
    sed 's/^/  stderr: /' "$TD/err.txt" >&2
    fail "overlay vfork child exec: rc=$rc"
fi
ok "overlay vfork child exec"

