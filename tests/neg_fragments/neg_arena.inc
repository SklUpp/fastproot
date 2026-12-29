# Deterministic loader arena overflow coverage (Wave 3 item 3.1).
#
# fp_loader_main bump-allocates argv_blk, 2*sizeof(LoadedElf) (~15.6 KiB)
# and env_blk from stack_pad (128 KiB = 131072 B), falling back to mmap:
#   argv_blk_sz = (raw_argc + 4) * 8   (raw_argc = guest argc)
#   env_blk_sz  = (envc + 4) * 8       (envc <= 11 under --clean-env)
# Cases:
#   1) 15000 user args -> guest argc 15001:
#        argv_blk = (15001+4)*8 = 120040 B  (fits; 131072-120040 = 11032 left)
#        LoadedElf pair = 2*sizeof(LoadedElf) ~= 15600 B (spills -> elf_heap)
#        env_blk <= 15*8 = 120 B (fits at 120048..120168)
#   2) 17000 user args -> guest argc 17001:
#        argv_blk = (17001+4)*8 = 136040 B > 131072 (spills -> argv_heap)
#   3) guest execve of/into itself with 17000 args (argc 17001):
#        exec_build_and_run blk_sz ~= (17001+48)*8 + strings > 16 KiB
#        (FP_EXEC_BLOCK_MAX) and <= 1 MiB -> heap_blk=1, then the re-exec'd
#        loader again takes argv_heap=1.
# Assertions are behavioral (rc, argc, argv[0], first/last argument).
cat > "$TD/neg_arena_probe.c" <<EOF
$PRELUDE
static void aw(const char *s) { sc6(64, 1, (long)s, (long)slen(s), 0, 0, 0); }
static void an(long v) {
    char b[24];
    int i = 23;
    b[i] = '\0';
    if (v < 0) { aw("-"); v = -v; }
    if (v == 0) b[--i] = '0';
    while (v > 0) { b[--i] = (char)('0' + (int)(v % 10)); v /= 10; }
    aw(&b[i]);
}
static const char arena_x[] = "x";
static char *arena_nargv[17010];
__attribute__((used)) void arena_start_c(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = &argv[argc + 1];
    if (argc > 1 && seq(argv[1], "reexec")) {
        arena_nargv[0] = argv[0];
        for (long i = 1; i < 17000; i++) arena_nargv[i] = (char *)arena_x;
        arena_nargv[17000] = (char *)"REEXEC_LAST";
        arena_nargv[17001] = 0;
        long r = sc6(221, (long)argv[0], (long)arena_nargv, (long)envp, 0, 0, 0);
        aw("ARENA reexec failed ");
        an(-r);
        aw("\n");
        ex(91);
    }
    aw("ARENA argc=");
    an(argc);
    aw(" argv0=");
    aw(argv[0]);
    aw(" first=");
    aw(argc > 1 ? argv[1] : "");
    aw(" last=");
    aw(argv[argc - 1]);
    aw("\n");
    ex(0);
}
__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n\tb arena_start_c\n");
}
EOF
build_probe neg_arena_probe "$TD/neg_arena_probe.c"
cp "$TD/neg_arena_probe" "$ROOT/neg_arena_probe"

arena_args=($(printf 'x %.0s' {1..14999}))
arena_args+=(ARENA_LAST_15K)
set +e
arena_out=$("$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /neg_arena_probe "${arena_args[@]}" 2>"$TD/arena15.err")
arena_rc=$?
set +e
if [ "$arena_rc" -ne 0 ] ||
   [ "$arena_out" != "ARENA argc=15001 argv0=/neg_arena_probe first=x last=ARENA_LAST_15K" ]; then
    sed 's/^/  stderr: /' "$TD/arena15.err" >&2
    fail "arena 15000 args: rc=$arena_rc out=$arena_out"
fi
ok "arena 15000 args (argv arena, ELF pair heap)"

arena_args=($(printf 'x %.0s' {1..16999}))
arena_args+=(ARENA_LAST_17K)
set +e
arena_out=$("$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /neg_arena_probe "${arena_args[@]}" 2>"$TD/arena17.err")
arena_rc=$?
set +e
if [ "$arena_rc" -ne 0 ] ||
   [ "$arena_out" != "ARENA argc=17001 argv0=/neg_arena_probe first=x last=ARENA_LAST_17K" ]; then
    sed 's/^/  stderr: /' "$TD/arena17.err" >&2
    fail "arena 17000 args: rc=$arena_rc out=$arena_out"
fi
ok "arena 17000 args (argv_heap)"

set +e
arena_out=$("$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /neg_arena_probe reexec 2>"$TD/arena_reexec.err")
arena_rc=$?
set +e
if [ "$arena_rc" -ne 0 ] ||
   [ "$arena_out" != "ARENA argc=17001 argv0=/neg_arena_probe first=x last=REEXEC_LAST" ]; then
    sed 's/^/  stderr: /' "$TD/arena_reexec.err" >&2
    fail "arena guest reexec 17000 args: rc=$arena_rc out=$arena_out"
fi
ok "arena guest reexec 17000 args (exec heap_blk + argv_heap)"
