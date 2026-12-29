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

