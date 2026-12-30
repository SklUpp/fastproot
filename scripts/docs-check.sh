#!/usr/bin/env bash
# docs-check.sh — documentation gate: ADR shape, local links, man page vs --help.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd) || exit 1
cd "$ROOT" || exit 1

fail=0
err() {
    printf 'docs-check: %s\n' "$*" >&2
    fail=1
}

tmpbase=${TMPDIR:-}
if [ -z "$tmpbase" ] || [ ! -d "$tmpbase" ]; then
    tmpbase=${PREFIX:-/tmp}/tmp
fi
if [ ! -d "$tmpbase" ]; then
    tmpbase=/tmp
fi
[ -d "$tmpbase" ] || tmpbase=.
tmp=$(mktemp "$tmpbase/docs-check.XXXXXX") || {
    printf 'docs-check: cannot create a temporary file in %s\n' "$tmpbase" >&2
    exit 1
}
trap 'rm -f "$tmp"' EXIT

# --- ADRs ---

adr_expected=1
for adr in docs/adr/*.md; do
    [ -e "$adr" ] || continue
    case ${adr##*/} in
        README.md | TEMPLATE.md) continue ;;
    esac
    base=${adr##*/}
    num=${base%%-*}
    if ! printf '%s' "$num" | grep -qE '^[0-9]{4}$'; then
        err "ADR filename is not NNNN-*.md: $adr"
        continue
    fi
    num_val=$((10#$num))
    if [ "$num_val" -ne "$adr_expected" ]; then
        err "ADR numbering gap: expected $(printf '%04d' "$adr_expected"), found $adr"
    fi
    adr_expected=$((adr_expected + 1))

    grep -qE '^##[[:space:]]+Context[[:space:]]*$' "$adr" ||
        err "$adr: missing '## Context' section"
    grep -qE '^##[[:space:]]+Decision[[:space:]]*$' "$adr" ||
        err "$adr: missing '## Decision' section"
    grep -qE '^##[[:space:]]+Consequences[[:space:]]*$' "$adr" ||
        err "$adr: missing '## Consequences' section"
    grep -q 'Status:' "$adr" ||
        err "$adr: missing a Status line"
done
[ "$adr_expected" -gt 1 ] || err "no ADRs found in docs/adr"

# --- local Markdown links ---

norm_label() {
    printf '%s' "$1" |
        LC_ALL=C tr '[:upper:]' '[:lower:]' |
        LC_ALL=C sed -e 's/^[[:space:]]*//' \
            -e 's/[[:space:]]*$//' \
            -e 's/[[:space:]]\{1,\}/ /g'
}

# GitHub-like heading slug: fold case (incl. Cyrillic), drop ASCII punct except '-'.
slugify() {
    printf '%s\n' "$1" |
        LC_ALL=C tr '[:upper:]' '[:lower:]' |
        LC_ALL=C sed -e 's/А/а/g; s/Б/б/g; s/В/в/g; s/Г/г/g; s/Д/д/g; s/Е/е/g; s/Ё/ё/g; s/Ж/ж/g; s/З/з/g; s/И/и/g; s/Й/й/g; s/К/к/g; s/Л/л/g; s/М/м/g; s/Н/н/g; s/О/о/g; s/П/п/g; s/Р/р/g; s/С/с/g; s/Т/т/g; s/У/у/g; s/Ф/ф/g; s/Х/х/g; s/Ц/ц/g; s/Ч/ч/g; s/Ш/ш/g; s/Щ/щ/g; s/Ъ/ъ/g; s/Ы/ы/g; s/Ь/ь/g; s/Э/э/g; s/Ю/ю/g; s/Я/я/g' |
        LC_ALL=C tr '-' "$(printf '\001')" |
        LC_ALL=C sed -e 's/[[:punct:]]//g' \
            -e 's/[[:space:]]\{1,\}/-/g' |
        LC_ALL=C tr "$(printf '\001')" '-' |
        LC_ALL=C sed -e 's/^-*//' -e 's/-*$//'
}

has_anchor() {
    local file=$1 want=$2
    grep -qE "(^|[[:space:]])(id|name)=\"${want}\"" "$file" && return 0
    sed -n 's/^#\{1,6\}[[:space:]]*//p' "$file" |
        while IFS= read -r h; do slugify "$h"; done |
        grep -qxF "$want"
}

# Remove fenced code blocks and inline backtick spans before Markdown scanning.
strip_code() {
    awk '
        /^[[:space:]]*(```|~~~)/ { fence = !fence; next }
        !fence { print }
    ' "$1" |
        sed -e 's/``[^`]*``//g' -e 's/`[^`]*`//g'
}

# Validate one local target, from an inline link or a reference definition.
check_link() {
    local md=$1 link=$2 frag path target

    link=${link%% *}          # drop an optional link title
    link=${link#<}
    link=${link%>}
    case $link in
        '' | '#') return ;;
        http://* | https://* | mailto:*) return ;;
    esac

    frag=''
    case $link in
        *'#'*)
            frag=${link#*#}
            path=${link%%#*}
            ;;
        *) path=$link ;;
    esac

    if [ -z "$path" ]; then
        target=$md
    else
        case $path in
            /*) target=$path ;;
            *) target=$(dirname "$md")/$path ;;
        esac
    fi

    if [ ! -e "$target" ]; then
        err "$md: broken link '$link' (missing '$target')"
        return
    fi
    [ -n "$frag" ] || return
    if [ ! -f "$target" ]; then
        err "$md: anchor '$frag' on non-file '$target'"
        return
    fi
    if ! has_anchor "$target" "$frag"; then
        err "$md: broken anchor '#$frag' in '$target'"
    fi
}

md_list=$(
    {
        printf '%s\n' README.md ARCHITECTURE.md LIMITATIONS.md KERNELS.md THIRD_PARTY_NOTICES.md tests/ENVIRONMENTS.md .github/release-body.md
        find docs -type f -name '*.md' | sort
    } | sort -u)
while IFS= read -r md; do
    [ -f "$md" ] || continue
    content=$(strip_code "$md")
    while IFS= read -r raw; do
        link=${raw#](}
        link=${link%)}
        check_link "$md" "$link"
    done < <(printf '%s\n' "$content" | grep -oE '\]\([^)]*\)' || true)
    # Reference-style definitions: [label]: target
    defs=$(printf '%s\n' "$content" |
        sed -n 's/^[[:space:]]\{0,3\}\[\([^]]*\)\]:[[:space:]]*\([^[:space:]]*\).*/\1\t\2/p')
    if [ -n "$defs" ]; then
        while IFS=$'\t' read -r dlabel dtarget; do
            [ -n "$dtarget" ] || continue
            check_link "$md" "$dtarget"
        done < <(printf '%s\n' "$defs")
    fi
    # Reference-style usages: [text][label]; empty label means [text][].
    while IFS= read -r usage; do
        body=${usage#\[}
        text=${body%%\]*}
        rest=${body#*\]\[}
        label=${rest%\]}
        [ -n "$label" ] || label=$text
        [ -n "$label" ] || continue
        nlabel=$(norm_label "$label")
        found=0
        if [ -n "$defs" ]; then
            while IFS=$'\t' read -r dlabel dtarget; do
                [ -n "$dlabel" ] || continue
                if [ "$(norm_label "$dlabel")" = "$nlabel" ]; then
                    found=1
                    break
                fi
            done < <(printf '%s\n' "$defs")
        fi
        [ "$found" -eq 1 ] || err "$md: undefined reference label '[$label]'"
    done < <(printf '%s\n' "$content" | grep -oE '\[[^]]*\]\[[^]]*\]' || true)
done <<EOF
$md_list
EOF

# --- documented source/test inventories vs tree ---

# Backticked src/*.c|*.S basenames inside ARCHITECTURE.md section 5.
arch_src=$(
    awk '
        /^##[[:space:]]+5\./ { inside = 1; next }
        inside && /^##[[:space:]]/ { exit }
        inside { print }
    ' ARCHITECTURE.md |
        grep '^|' |
        grep -oE '`src/[^`/]+\.(c|S)`' |
        sed -e 's/^`//' -e 's/`$//' -e 's#^src/##' |
        sort -u
)
if [ -z "$arch_src" ]; then
    err "ARCHITECTURE.md §5: no src/*.c|*.S backticks extracted from table rows (heading/format changed?)"
else
    {
        for f in src/*.c src/*.S; do
            [ -f "$f" ] || continue
            printf '%s\n' "${f#src/}"
        done
    } | sort -u >"$tmp"
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        if ! printf '%s\n' "$arch_src" | grep -qxF -- "$f"; then
            err "ARCHITECTURE.md §5 omits src/$f (file exists in tree)"
        fi
    done <"$tmp"
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        if ! grep -qxF -- "$f" "$tmp"; then
            err "ARCHITECTURE.md §5 lists src/$f (file does not exist in tree)"
        fi
    done <<EOF
$arch_src
EOF
fi

# Backticked tests/unit/test_*.c basenames in tests/ENVIRONMENTS.md table rows.
env_tests=$(
    grep '^|' tests/ENVIRONMENTS.md |
        grep -oE '`(tests/unit/)?test_[A-Za-z0-9_]+\.c`' |
        sed -e 's/^`//' -e 's/`$//' -e 's#^tests/unit/##' |
        sort -u
)
if [ -z "$env_tests" ]; then
    err "tests/ENVIRONMENTS.md: no test_*.c backticks extracted from table rows (format changed?)"
else
    {
        for f in tests/unit/test_*.c; do
            [ -f "$f" ] || continue
            printf '%s\n' "${f##*/}"
        done
    } | sort -u >"$tmp"
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        if ! printf '%s\n' "$env_tests" | grep -qxF -- "$f"; then
            err "tests/ENVIRONMENTS.md omits tests/unit/$f (file exists in tree)"
        fi
    done <"$tmp"
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        if ! grep -qxF -- "$f" "$tmp"; then
            err "tests/ENVIRONMENTS.md lists tests/unit/$f (file does not exist in tree)"
        fi
    done <<EOF
$env_tests
EOF
fi

# --- man page options vs --help ---

if [ ! -f bin/fastproot ]; then
    err "bin/fastproot not found; build it first (make) before running docs-check"
else
    if ! help=$(bin/fastproot --help 2>&1); then
        err "bin/fastproot --help failed"
    fi
    if [ -z "$help" ]; then
        err "bin/fastproot --help produced no output"
    fi

    if [ ! -f contrib/fastproot.1 ]; then
        err "contrib/fastproot.1 not found"
    else
        # Unescape roff `\-\-` and compare documented long options with --help.
        sed 's/\\-/-/g' contrib/fastproot.1 |
            grep -oE -- '--[a-z0-9][a-z0-9-]*' | sort -u >"$tmp"
        if [ ! -s "$tmp" ]; then
            err "no CLI options found in contrib/fastproot.1"
        fi

        while IFS= read -r opt; do
            [ -n "$opt" ] || continue
            if ! printf '%s\n' "$help" | grep -qE -- "(^|[^a-z0-9-])${opt}([^a-z0-9-]|$)"; then
                err "man page option '$opt' is not accepted by bin/fastproot --help"
            fi
        done <"$tmp"

        helpopts=$(printf '%s\n' "$help" |
            grep -oE -- '--[a-z0-9][a-z0-9-]*' | sort -u)
        while IFS= read -r opt; do
            [ -n "$opt" ] || continue
            if ! grep -qxF -- "$opt" "$tmp"; then
                err "--help option '$opt' is not documented in contrib/fastproot.1"
            fi
        done <<EOF
$helpopts
EOF
    fi
fi

if [ "$fail" -ne 0 ]; then
    printf 'docs-check: FAILED\n' >&2
    exit 1
fi
printf 'docs-check: OK\n'
