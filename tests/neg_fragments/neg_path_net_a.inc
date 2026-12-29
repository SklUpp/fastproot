# ---------------------------------------------------------------- neg_dir
cat > "$TD/neg_dir.c" <<EOF
$PRELUDE
struct de { unsigned long ino; long off; unsigned short reclen; u8 type; char name[]; };
static void wr_dec(long fd,long v){ char b[24]; int i=0; if(v<0){ sc6(64,fd,(long)"-",1,0,0,0); v=-v; } char r2[24]; int n=0; if(!v) r2[n++]='0'; while(v){ r2[n++]=(char)('0'+v%10); v/=10; } while(n) b[i++]=r2[--n]; b[i++]='\n'; sc6(64,fd,(long)b,i,0,0,0); }
static long first_name(long bufptr, long n, char *out){
 if(n<19) return -1;
 struct de *d=(struct de *)bufptr;
 long i=0; while(d->name[i] && i<64){ out[i]=d->name[i]; i++; }
 out[i]=0; return i;
}
static int name_eq(const char*a,const char*b){ long i=0; while(a[i]&&a[i]==b[i]) i++; return a[i]==b[i]; }
void _start(void){
 char buf[48], n1[65], n2[65];
 long fd=sc6(56,-100,(long)"/etc",0x4000,0,0,0);
 if(fd<0) ex(50);
 long r=sc6(61,fd,(long)buf,sizeof buf,0,0,0);
 if(r<=0) ex(51);
 if(first_name((long)buf,r,n1)<0) ex(52);
 if(sc6(62,fd,0,1,0,0,0)<=0) ex(53);            /* SEEK_CUR position */
 r=sc6(61,fd,(long)buf,sizeof buf,0,0,0);
 if(r<=0) ex(54);
 if(first_name((long)buf,r,n2)<0) ex(55);
 if(name_eq(n1,n2)) ex(56);                     /* continuation, not restart */
 if(sc6(62,fd,0,0,0,0,0)!=0) ex(57);            /* SEEK_SET rewind */
 r=sc6(61,fd,(long)buf,sizeof buf,0,0,0);
 if(r<=0) ex(58);
 if(first_name((long)buf,r,n2)<0 || !name_eq(n1,n2)) ex(59);
 /* tiny buffer -> EINVAL, never a silent 0/EOF */
 { char tiny[8]; if(sc6(62,fd,0,0,0,0,0)!=0) ex(60);
   if(sc6(61,fd,(long)tiny,sizeof tiny,0,0,0)!=-22) ex(61); }
 /* fresh fd: drain to EOF, SEEK_SET rewind, listing must restart */
 { long fd2=sc6(56,-100,(long)"/etc",0x4000,0,0,0);
   if(fd2<0) ex(46);
   char big[1024]; long guard=0;
   for(;;){ long rr=sc6(61,fd2,(long)big,sizeof big,0,0,0);
     if(rr<0) ex(47); if(rr==0) break;
     if(++guard>10000) ex(48); }
   if(sc6(62,fd2,0,0,0,0,0)!=0) ex(49);
   long rr=sc6(61,fd2,(long)big,sizeof big,0,0,0);
   if(rr<=0) ex(49);
   if(first_name((long)big,rr,n2)<0 || !name_eq(n1,n2)) ex(49);
   sc6(57,fd2,0,0,0,0,0); }
 sc6(57,fd,0,0,0,0,0);
 /* openat2 scope from dirfd /etc */
 struct { unsigned long long flags, mode; unsigned resolve, pad; } h;
 long dfd=sc6(56,-100,(long)"/etc",0x4000,0,0,0);
 if(dfd<0) ex(62);
 h.flags=0; h.mode=0; h.pad=0;
 h.resolve=8; /* RESOLVE_BENEATH */
 long f=sc6(437,dfd,(long)"sub/../alpine-release",(long)&h,sizeof h,0,0);
 if(f<0) ex(63);
 { char c=0; if(sc6(63,f,(long)&c,1,0,0,0)!=1||c!='b') ex(64); sc6(57,f,0,0,0,0,0); }
 f=sc6(437,dfd,(long)"../alpine-release",(long)&h,sizeof h,0,0);
 if(f!=-18){ wr_dec(2,f); ex(65); }
 f=sc6(437,dfd,(long)"sub/../../alpine-release",(long)&h,sizeof h,0,0);
 if(f!=-18){ wr_dec(2,f); ex(66); }
 h.resolve=16; /* RESOLVE_IN_ROOT clamps */
 f=sc6(437,dfd,(long)"../alpine-release",(long)&h,sizeof h,0,0);
 if(f<0) ex(67);
 { char c=0; if(sc6(63,f,(long)&c,1,0,0,0)!=1||c!='b') ex(68); sc6(57,f,0,0,0,0,0); }
 h.resolve=0;
 f=sc6(437,dfd,(long)"alpine-release",(long)&h,sizeof h,0,0);
 if(f<0) ex(69);
 sc6(57,f,0,0,0,0,0); sc6(57,dfd,0,0,0,0,0);
 /* regular-file SEEK_CUR control */
 f=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0);
 if(f<0) ex(70);
 { char c[2]; if(sc6(63,f,(long)c,2,0,0,0)!=2) ex(71);
   if(sc6(62,f,0,1,0,0,0)!=2) ex(72); }
 sc6(57,f,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_dir "$TD/neg_dir.c"
cp "$TD/neg_dir" "$LOWER/neg_dir"
expect_rc "getdents SEEK_CUR + openat2 scope" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_dir

# ---------------------------------------------------------------- neg_scope
# RESOLVE_BENEATH must resolve ".." against the symlink-resolved stack:
# base/link -> /outside, so link/../secret leaves the base (EXDEV), while
# the lexical reading base/secret stays inside.  RESOLVE_IN_ROOT clamps
# ".." at the dirfd base instead.
mkdir -p "$ROOT/base/sub" "$ROOT/outside"
printf 'esc\n' > "$ROOT/outside/secret"
printf 'inb\n' > "$ROOT/base/secret"
printf 'inr\n' > "$ROOT/base/inroot"
printf 'R\n' > "$ROOT/base/sub/inroot"
ln -s /outside "$ROOT/base/link"
cat > "$TD/neg_scope.c" <<EOF
$PRELUDE
struct ohow { unsigned long long flags, mode; unsigned resolve, pad; };
static long openat2(long dfd, const char *p, unsigned resolve){
 struct ohow h; h.flags=0; h.mode=0; h.resolve=resolve; h.pad=0;
 return sc6(437,dfd,(long)p,(long)&h,sizeof h,0,0);
}
void _start(void){
 long base=sc6(56,-100,(long)"/base",0x4000,0,0,0);
 if(base<0) ex(10);
 /* link -> /outside; link/../secret resolves to /secret: outside base */
 long r=openat2(base,"link/../secret",8);   /* RESOLVE_BENEATH */
 if(r!=-18) ex(11);
 /* positive control: plain file inside base still opens */
 long fd=openat2(base,"secret",8);
 if(fd<0) ex(12);
 char c=0;
 if(sc6(63,fd,(long)&c,1,0,0,0)!=1||c!='i') ex(13);
 sc6(57,fd,0,0,0,0,0);
 /* sub/../secret: real directory, stays inside */
 fd=openat2(base,"sub/../secret",8);
 if(fd<0) ex(14);
 if(sc6(63,fd,(long)&c,1,0,0,0)!=1||c!='i') ex(15);
 sc6(57,fd,0,0,0,0,0);
 /* IN_ROOT: dirfd is the root, ".." clamps there (not at its parent):
  * ../inroot from /base/sub resolves to /base/sub/inroot ('R'), never
  * /base/inroot ('B'). */
 long sub=sc6(56,-100,(long)"/base/sub",0x4000,0,0,0);
 if(sub<0) ex(16);
 fd=openat2(sub,"../inroot",16);   /* RESOLVE_IN_ROOT */
 if(fd<0) ex(17);
 c=0;
 if(sc6(63,fd,(long)&c,1,0,0,0)!=1||c!='R') ex(18);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_scope "$TD/neg_scope.c"
cp "$TD/neg_scope" "$ROOT/neg_scope"
expect_rc "openat2 symlink dotdot scope" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_scope

# ---------------------------------------------------------------- neg_detrans
cat > "$TD/neg_detrans.c" <<EOF
$PRELUDE
__attribute__((naked)) void _start(void){
 __asm__ volatile("ldr x0,[sp]\n\tadd x1,sp,#8\n\tadd x2,x1,x0,lsl #3\n\tadd x2,x2,#8\n\tb start_c\n");
}
static int contains(const char*hay, long hn, const char*needle){
 long nl=slen(needle);
 for(long i=0;i+nl<=hn;i++){ long j=0; while(j<nl&&hay[i+j]==needle[j]) j++; if(j==nl) return 1; }
 return 0;
}
static void wr_dec(long fd,long v){ char b[24]; int i=0; if(v<0){ sc6(64,fd,(long)"-",1,0,0,0); v=-v; } char r2[24]; int n=0; if(!v) r2[n++]='0'; while(v){ r2[n++]=(char)('0'+v%10); v/=10; } while(n) b[i++]=r2[--n]; b[i++]='\n'; sc6(64,fd,(long)b,i,0,0,0); }
void start_c(long argc, char **argv, char **envp){
 (void)envp;
 const char *hostlower = argc>1 ? argv[1] : "";
 long dfd=sc6(56,-100,(long)"/loweronly/sub",0x4000,0,0,0);
 if(dfd<0) ex(60);
 if(sc6(50,dfd,0,0,0,0,0)!=0) ex(61);            /* fchdir into lower */
 char cwd[256]; cwd[0]=0;
 if(sc6(17,(long)cwd,sizeof cwd,0,0,0,0)<0) ex(62);
 if(!seq(cwd,"/loweronly/sub")) ex(63);
 long fd=sc6(56,-100,(long)"file.txt",0,0,0,0);  /* relative open */
 if(fd<0) ex(64);
 char buf[32]; buf[0]=0;
 long n=sc6(63,fd,(long)buf,sizeof buf-1,0,0,0);
 if(n<=0||buf[0]!='d') ex(65);
 char linkp[64]; linkp[0]='/';
 const char *pre="proc/self/fd/"; long i=0;
 while(pre[i]){ linkp[1+i]=pre[i]; i++; }
 linkp[1+i]=0;
 char num[16]; long v=fd, ni=0;
 if(v==0) num[ni++]='0';
 char rev[16]; long rn=0; while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; }
 while(rn) num[ni++]=rev[--rn];
 num[ni]=0; long k=1+i; for(long j=0;num[j];j++) linkp[k++]=num[j]; linkp[k]=0;
 char tgt[256]; tgt[0]=0;
 long tn=sc6(78,-100,(long)linkp,(long)tgt,sizeof tgt-1,0,0);
 if(tn>0 && tn<255) tgt[tn]=0;
 if(tn<0) ex(66);
 if(!seq(tgt,"/loweronly/sub/file.txt")) ex(67);
 sc6(57,fd,0,0,0,0,0); sc6(57,dfd,0,0,0,0,0);
 /* /proc/self/maps must not leak the host lower path */
 static char maps[16384];
 long mfd=sc6(56,-100,(long)"/proc/self/maps",0,0,0,0);
 if(mfd<0) ex(68);
 long total=0;
 for(;;){ long r=sc6(63,mfd,(long)(maps+total),sizeof maps-total,0,0,0);
   if(r<0) ex(69); if(r==0) break; total+=r;
   if(total>=(long)sizeof maps-1) break; }
 sc6(57,mfd,0,0,0,0,0);
 if(hostlower[0] && contains(maps,total,hostlower)) ex(70);
 /* positive control: merged /etc cwd + fd link */
 long efd=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0);
 if(efd<0) ex(71);
 long k2=1+i; linkp[k2]=0;
 v=efd; ni=0; rn=0; while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; }
 while(rn) num[ni++]=rev[--rn]; num[ni]=0;
 for(long j=0;num[j];j++) linkp[k2++]=num[j]; linkp[k2]=0;
 tgt[0]=0;
 tn=sc6(78,-100,(long)linkp,(long)tgt,sizeof tgt-1,0,0);
 if(tn>0 && tn<255) tgt[tn]=0;
 if(tn<0||!seq(tgt,"/etc/alpine-release")){ wr_dec(2,tn); if(tn>0) sc6(64,2,(long)tgt,tn,0,0,0); sc6(64,2,(long)"\n",1,0,0,0); ex(72); }
 ex(0);
}
EOF
build_probe neg_detrans "$TD/neg_detrans.c"
cp "$TD/neg_detrans" "$LOWER/neg_detrans"
expect_rc "lower detranslate cwd/fd/maps" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_detrans "$LOWER"

