# ---------------------------------------------------------------- neg_ro
cat > "$TD/neg_ro.c" <<EOF
$PRELUDE
__attribute__((naked)) void _start(void){
 __asm__ volatile("ldr x0,[sp]\n\tadd x1,sp,#8\n\tadd x2,x1,x0,lsl #3\n\tadd x2,x2,#8\n\tb start_c\n");
}
void start_c(long argc, char **argv, char **envp){
 (void)envp;
 int fake = argc>1 && argv[1][0]=='f';
 long fd=sc6(56,-100,(long)"/ro/f0000",0,0,0,0);
 if(fd<0) ex(70);
 if(sc6(52,fd,0600,0,0,0,0)!=-30) ex(71);        /* fchmod RO */
 if(sc6(55,fd,0,0,0,0,0)!=-30) ex(72);           /* fchown RO, even plain */
 if(sc6(46,fd,0,0,0,0,0)!=-30) ex(73);           /* ftruncate RO */
 sc6(57,fd,0,0,0,0,0);
 char p[32]; p[0]='/'; p[1]='r'; p[2]='o'; p[3]='/'; p[4]='f';
 for(long i=0;i<1100;i++){
  char *q=p+5; long v=i;
  char rev[16]; long rn=0; long digits=0;
  if(v==0){ rev[rn++]='0'; digits=1; }
  while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; digits++; }
  while(digits<4){ *q++='0'; digits++; }
  while(rn) *q++=rev[--rn];
  *q=0;
  long f=sc6(56,-100,(long)p,0,0,0,0);
  if(f<0) ex(74);
  char c=0;
  if(sc6(63,f,(long)&c,1,0,0,0)!=1||c!='x') ex(75);
  sc6(57,f,0,0,0,0,0);
 }
 /* writable control must stay writable past the registry limit */
 long w=sc6(56,-100,(long)"/work/w.txt",1,0,0,0);
 if(w<0) ex(76);
 if(sc6(52,w,0600,0,0,0,0)!=0) ex(77);
 if(sc6(46,w,3,0,0,0,0)!=0) ex(78);
 if(sc6(64,w,(long)"abc",3,0,0,0)!=3) ex(79);
 if(fake){
  if(sc6(55,w,0,0,0,0,0)!=0) ex(80);
  unsigned long st[32];
  if(sc6(80,w,(long)st,0,0,0,0)!=0) ex(81);
  unsigned int uid=*(unsigned int*)((char*)st+24);
  if(uid!=0) ex(82);
  long rof=sc6(56,-100,(long)"/ro/f0001",0,0,0,0);
  if(rof<0) ex(83);
  if(sc6(55,rof,0,0,0,0,0)!=-30) ex(84);
  sc6(57,rof,0,0,0,0,0);
 }
 sc6(57,w,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_ro "$TD/neg_ro.c"
cp "$TD/neg_ro" "$ROOT/neg_ro"
expect_rc "RO bind plain (EROFS + overflow)" 0 \
    "$FP" --clean-env -r "$ROOT" -b "$TD/rohost:/ro:ro" /neg_ro plain
expect_rc "RO bind fake-id0" 0 \
    "$FP" --clean-env -0 -r "$ROOT" -b "$TD/rohost:/ro:ro" /neg_ro fake
[ "$(hash_of "$TD/rohost/f0000")" = "$RO_HASH_BEFORE" ] ||
    fail "RO bind content mutated"
ok "RO bind host content untouched"

# HOST:ro / HOST:rw shorthand: guest path equals the host path.  (A
# literal guest "/ro" is spelled HOST:/ro.)
printf 'hx\n' > "$TD/rofile"
printf 'rw\n' > "$TD/rwfile"
cat > "$TD/neg_bsh.c" <<EOF
$PRELUDE
void _start(void){
 if(rd1("$TD/rofile")!='h') ex(10);
 long fd=sc6(56,-100,(long)"$TD/rofile",1,0,0,0);
 if(fd!=-30) ex(11);
 fd=sc6(56,-100,(long)"$TD/rwfile",0,0,0,0);
 if(fd<0) ex(12);
 sc6(57,fd,0,0,0,0,0);
 fd=sc6(56,-100,(long)"$TD/rwfile",1,0,0,0);
 if(fd<0) ex(13);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_bsh "$TD/neg_bsh.c"
cp "$TD/neg_bsh" "$ROOT/neg_bsh"
expect_rc "bind HOST:ro/HOST:rw shorthand" 0 \
    "$FP" --clean-env -r "$ROOT" -b "$TD/rofile:ro" -b "$TD/rwfile:rw" /neg_bsh

# ---------------------------------------------------------------- neg_dev
cat > "$TD/neg_dev.c" <<EOF
$PRELUDE
void _start(void){
 unsigned long st[32];
 for(int i=0;i<32;i++) st[i]=0;
 if(sc6(79,-100,(long)"/dev/null",(long)st,0,0,0)!=0) ex(80);
 unsigned long rdev=*(unsigned long*)((char*)st+32);
 long fd=sc6(56,-100,(long)"/dev/null",0,0,0,0);
 if(fd<0) ex(81);
 char c=0; long n=sc6(63,fd,(long)&c,1,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 long zfd=sc6(56,-100,(long)"/dev/zero",0,0,0,0);
 if(zfd<0) ex(82);
 char z[4]; z[0]=z[1]=z[2]=z[3]=1;
 long zn=sc6(63,zfd,(long)z,4,0,0,0);
 long zn2=sc6(63,zfd,(long)z,4,0,0,0);
 sc6(57,zfd,0,0,0,0,0);
 if(n==1 && c=='g'){ /* covering-bind run: guest file visible */
   if(rdev==259) ex(83);
   ex(0);
 }
 /* Strict on purpose: a failure here is a red suite, never a silent skip.
  * Default android_compat whitelist must expose the host /dev/null. */
 if(rdev!=259) ex(83);
 if(n!=0) ex(84);
 if(zn!=4||zn2!=4||z[0]||z[1]||z[2]||z[3]) ex(85);
 ex(0);
}
EOF
build_probe neg_dev "$TD/neg_dev.c"
cp "$TD/neg_dev" "$ROOT/neg_dev"
expect_rc "/dev whitelist fast-path (no pin)" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_dev
expect_rc "/dev covering bind wins" 0 \
    "$FP" --clean-env -r "$ROOT" -b "$ROOT/dev:/dev" /neg_dev

# ---------------------------------------------------------------- neg_tc
cat > "$TD/neg_tc.c" <<EOF
$PRELUDE
__attribute__((naked)) void _start(void){
 __asm__ volatile("ldr x0,[sp]\n\tadd x1,sp,#8\n\tadd x2,x1,x0,lsl #3\n\tadd x2,x2,#8\n\tb start_c\n");
}
void start_c(long argc, char **argv, char **envp){
 (void)envp;
 int track = argc>1 && argv[1][0]=='1';
 if(sc6(57,-1,0,0,0,0,0)!=-9) ex(90);
 long dfd=sc6(56,-100,(long)"/etc",0x4000,0,0,0);
 if(dfd<0) ex(91);
 if(track){
  char buf[1024];
  if(sc6(61,dfd,(long)buf,sizeof buf,0,0,0)<=0) ex(92);
  if(sc6(57,dfd,0,0,0,0,0)!=0) ex(93);
  long f=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0);
  if(f<0) ex(94);
  if(f!=dfd) ex(95);              /* vacuous without fd reuse */
  if(sc6(61,f,(long)buf,sizeof buf,0,0,0)!=-20) ex(96);
  sc6(57,f,0,0,0,0,0);
 } else {
  if(sc6(57,dfd,0,0,0,0,0)!=0) ex(93);
 }
 if(sc6(57,dfd,0,0,0,0,0)!=-9) ex(97);   /* double close */
 ex(0);
}
EOF
build_probe neg_tc "$TD/neg_tc.c"
cp "$TD/neg_tc" "$ROOT/neg_tc"
cp "$TD/neg_tc" "$LOWER/neg_tc"
expect_rc "track-close fd reuse" 0 \
    "$FP" --clean-env --track-close -r "$LOWER" /neg_tc 1
expect_rc "close sanity (no track-close)" 0 \
    "$FP" --clean-env -r "$LOWER" /neg_tc 0

