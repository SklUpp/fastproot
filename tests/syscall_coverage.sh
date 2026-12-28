#!/usr/bin/env bash
# Syscall coverage gate.
#
# Runs a small set of real guest programs under strace (inside a distro guest,
# with --no-svc-patch so every guest syscall is visible to the tracer) and
# asserts every distinct syscall number is classified:
#   * known      - fastproot has an FP_NR_* entry or lies in FP's native tier
#   * policy     - the explicit fail-closed ENOSYS table in src/trap.c
#   * passthrough- baseline syscalls fastproot forwards untouched
# Anything else is an unclassified syscall number: FAIL and list it, because
# neither translation nor the documented policy covers it.
#
# Usage: bash tests/syscall_coverage.sh [env...]     (default: debian-trixie alpine)
# Env: FP=... FPK_ENVS="..." FPK_ROOTS=...
# Runtime: a few seconds per guest; strace-less roots are skipped.
set -uo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
FP=${FP:-$REPO/bin/fastproot}
ENVS=${FPK_ENVS:-"debian-trixie alpine"}
ROOTBASE=${FPK_ROOTS:-$REPO/tests/envs/roots}
# shellcheck source=tests/lib.sh
. "$REPO/tests/lib.sh"

[ -x "$FP" ] || { echo "syscall_coverage: SKIP ($FP not built)"; exit 0; }

TMPBASE=${TMPDIR:-}
if [ -z "$TMPBASE" ] || [ ! -d "$TMPBASE" ]; then
    if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/tmp" ]; then TMPBASE=$PREFIX/tmp; else TMPBASE=/tmp; fi
fi
TD=$(mktemp -d "$TMPBASE/fp-syscov.XXXXXX") || exit 1
trap 'rm -rf "$TD"' EXIT

# Explicit fail-closed policy, mirrored from src/trap.c.  Verified against the
# source below so this list cannot drift silently.
POLICY="landlock_create_ruleset:444 landlock_add_rule:445 landlock_restrict_self:446
memfd_secret:447 map_shadow_stack:453 statmount:457 listmount:458 fanotify_mark:263"
# Baseline syscalls real programs issue that fastproot forwards natively
# (Tier 0) and that have no FP_NR_* define.  Extend deliberately.
PASSTHROUGH="set_tid_address:96 getrandom:278 prlimit64:261 umask:166 getppid:173
fadvise64:223 fstatfs:44 sendfile:71 writev:66 wait4:260"

printf '%s\n' $POLICY | tr ':' ' ' > "$TD/policy"
printf '%s\n' $PASSTHROUGH | tr ':' ' ' > "$TD/passthrough"
# Known nrs: every FP_NR_<name> <num> define.
sed -n 's/^#define FP_NR_\([a-z0-9_]*\)[[:space:]]*\([0-9][0-9]*\).*/\1 \2/p' \
    "$REPO/include/fp_sys.h" > "$TD/known"

# Drift guard: every FP_TIER_ENOSYS registry row must appear in POLICY (and
# vice versa), so a new fail-closed syscall cannot be added and left out of
# the strace classifier.
awk 'BEGIN { RS = "X\\(" }
     /FP_TIER_ENOSYS/ { if (match($0, /"[a-z0-9_]+"/)) print substr($0, RSTART + 1, RLENGTH - 2) }' \
    "$REPO/include/fp_nr_table.h" | sort -u > "$TD/registry_policy"
for name in $(cut -d' ' -f1 "$TD/policy"); do
    grep -qx "$name" "$TD/registry_policy" ||
        { echo "syscall_coverage: FAIL policy nr $name is not FP_TIER_ENOSYS in the registry" >&2; exit 1; }
    grep -q "FP_NR_$name" "$REPO/include/fp_sys.h" ||
        { echo "syscall_coverage: FAIL policy nr $name missing from fp_sys.h" >&2; exit 1; }
done
for name in $(cat "$TD/registry_policy"); do
    grep -qx "$name" <(cut -d' ' -f1 "$TD/policy") ||
        { echo "syscall_coverage: FAIL registry ENOSYS nr $name missing from POLICY" >&2; exit 1; }
done
# The fail-closed policy moved to the shared registry/policy TU; accept any
# of the implementation homes, but require the ENOSYS tier to exist.
{ grep -q "FP_TIER_ENOSYS" "$REPO/include/fp_nr_table.h" &&
  grep -q "enosys" "$REPO/src/nr_policy.c"; } ||
grep -q "static int enosys_policy" "$REPO/src/trap.c" ||
    { echo "syscall_coverage: FAIL explicit ENOSYS policy missing (registry/nr_policy/trap)" >&2; exit 1; }

lookup() { # <file> <name>
    awk -v n="$2" '$1 == n { print $2; found = 1; exit } END { exit !found }' "$1"
}

classify() { # <name> -> known|policy|passthrough|""
    local n=$1
    lookup "$TD/policy" "$n" >/dev/null && { echo policy; return; }
    lookup "$TD/known" "$n" >/dev/null && { echo known; return; }
    lookup "$TD/passthrough" "$n" >/dev/null && { echo passthrough; return; }
    echo ""
}

FAIL=0
RAN=0
[ "$#" -gt 0 ] && ENVS="$*"

for env in $ENVS; do
    root=$ROOTBASE/$env
    if [ ! -d "$root/etc" ]; then
        echo "syscall_coverage: $env SKIP (no root at $root)"
        continue
    fi
    if ! fp_guest "$root" /bin/sh -c 'command -v strace >/dev/null 2>&1'; then
        echo "syscall_coverage: $env SKIP (strace not installed in guest)"
        continue
    fi
    RAN=$((RAN + 1))
    trace=/tmp/.fp_syscov.$$
    script="echo x > /tmp/.fp_a.$$; cat /tmp/.fp_a.$$; ls -d /usr /etc >/dev/null; \
mkdir -p /tmp/.fp_d.$$; mv /tmp/.fp_a.$$ /tmp/.fp_d.$$/a; \
readlink /proc/self/exe >/dev/null 2>&1 || true; rm -rf /tmp/.fp_d.$$"
    # Propagate the inner statuses: a missing trace or a failed cat must not
    # be masked by a successful cleanup.
    if ! fp_guest "$root" --no-svc-patch /bin/sh -c \
        "strace -f -qq -o $trace /bin/sh -c '$script' >/dev/null 2>&1 || { rm -f $trace; exit 1; }; \
cat $trace || { rm -f $trace; exit 1; }; rm -f $trace" \
        > "$TD/$env.raw" 2>"$TD/$env.err"; then
        echo "syscall_coverage: $env FAIL (trace run failed)" >&2
        sed 's/^/  /' "$TD/$env.err" >&2
        FAIL=1
        continue
    fi

    # Names from normal syscall lines and from SIGSYS records; numbers from
    # strace's undecoded "syscall_0x..." fallback.
    {
        sed -n 's/^[0-9]*[[:space:]]*\([a-zA-Z_][a-zA-Z0-9_]*\)(.*/\1/p' "$TD/$env.raw"
        sed -n 's/.*si_syscall=__NR_\([a-z0-9_]*\).*/\1/p' "$TD/$env.raw"
        sed -n 's/.*syscall_0x\([0-9a-fA-F]*\)(.*/nr:\1/p' "$TD/$env.raw"
    } | sort -u > "$TD/$env.names"

    total=0 known=0 policy=0 pass=0
    unknown=$TD/$env.unknown
    : > "$unknown"
    while IFS= read -r item; do
        [ -n "$item" ] || continue
        total=$((total + 1))
        case $item in
            nr:*)
                hex=${item#nr:}
                nr=$((16#$hex))
                cls=$(awk -v nr="$nr" '$2 == nr { print "policy"; found=1; exit }
                                        END { exit !found }' "$TD/policy")
                [ -n "${cls:-}" ] || cls=$(awk -v nr="$nr" '$2 == nr { print "known"; found=1; exit }
                                                       END { exit !found }' "$TD/known")
                [ -n "${cls:-}" ] || cls=$(awk -v nr="$nr" '$2 == nr { print "passthrough"; found=1; exit }
                                                       END { exit !found }' "$TD/passthrough")
                if [ -z "${cls:-}" ]; then
                    echo "syscall_0x$hex (nr $nr)" >> "$unknown"
                fi
                ;;
            *)
                cls=$(classify "$item")
                if [ -z "$cls" ]; then
                    echo "$item" >> "$unknown"
                fi
                ;;
        esac
        case ${cls:-} in
            known) known=$((known + 1)) ;;
            policy) policy=$((policy + 1)) ;;
            passthrough) pass=$((pass + 1)) ;;
        esac
        cls=""
    done < "$TD/$env.names"

    if [ "$total" -eq 0 ]; then
        echo "syscall_coverage: $env FAIL (no syscalls observed)" >&2
        FAIL=1
        continue
    fi
    if [ -s "$unknown" ]; then
        echo "syscall_coverage: $env FAIL ($total observed; unclassified:)"
        sed 's/^/  - /' "$unknown" >&2
        FAIL=1
    else
        echo "syscall_coverage: $env PASS ($total observed: $known known, $policy policy, $pass passthrough)"
    fi
done

if [ "$RAN" -eq 0 ]; then
    echo "syscall_coverage: SKIP (no guest root with strace)"
    exit 77
fi
[ "$FAIL" -eq 0 ] || exit 1
echo "syscall_coverage: PASS"
