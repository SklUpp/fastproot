# ---------------------------------------------------------------- neg_env
cat > "$TD/neg_env.c" <<EOF
$PRELUDE
static int contains(const char*hay,long hn,const char*needle){
 long nl=slen(needle);
 for(long i=0;i+nl<=hn;i++){ long j=0; while(j<nl&&hay[i+j]==needle[j]) j++; if(j==nl) return 1; }
 return 0;
}
void _start(void){
 if(rd1("/etc/alpine-release")!='b') ex(120);   /* bogus __FP_ROOT must not redirect */
 static char env[16384];
 long fd=sc6(56,-100,(long)"/proc/self/environ",0,0,0,0);
 if(fd<0) ex(121);
 long total=0;
 for(;;){ long r=sc6(63,fd,(long)(env+total),sizeof env-total,0,0,0);
   if(r<0) ex(122); if(r==0) break; total+=r;
   if(total>=(long)sizeof env-1) break; }
 sc6(57,fd,0,0,0,0,0);
 if(contains(env,total,"__FP_ROOT=")) ex(123);
 if(contains(env,total,"__FP_SECCOMP=")) ex(124);
 ex(0);
}
EOF
build_probe neg_env "$TD/neg_env.c"
cp "$TD/neg_env" "$ROOT/neg_env"

