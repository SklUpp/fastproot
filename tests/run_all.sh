#!/usr/bin/env bash
# Orchestrator for the fastproot test suites.
# Usage: tests/run_all.sh [--tier fast|full|nightly] [--scripts-only] [--prepare] [--install] [-h]
#   --tier fast: unit, run_tests, security_path, contracts, fuzz_args (short)
#   --tier full (default): fast plus golden, tools_matrix --all, chains, deep, perf
#   --tier nightly: full plus FP_DEEP_HEAVY=1 (8500-site fixture) and 400 fuzz cases
#   abort on the first failing suite
#   --scripts-only: only tools_matrix.sh (no network), chains.sh, perf_matrix.sh
#                   (env alias: FP_SKIP_DEFAULT=1)
#   --prepare: check the environment roots first (prepare_envs.sh --check)
#   --install: --prepare plus apt/apk installation of the guest tool set
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
set -u
cd "$(dirname "$0")" && . ./lib.sh

SCRIPTS_ONLY=${FP_SKIP_DEFAULT:-0}
TIER=${FP_TIER:-full}
PREPARE=0 INSTALL_TOOLS=0
while [ $# -gt 0 ]; do
    case $1 in
        --tier) shift; TIER=${1:-} ;;
        --tier=*) TIER=${1#--tier=} ;;
        --scripts-only) SCRIPTS_ONLY=1 ;;
        --prepare) PREPARE=1 ;;
        --install) PREPARE=1; INSTALL_TOOLS=1 ;;
        -h|--help)
            sed -n '2,9p' "$SELF" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
case $TIER in fast|full|nightly) ;; *) echo "unknown tier: $TIER (fast|full|nightly)" >&2; exit 2 ;; esac

run_suite() { # <label> <script> [args...]
    local label=$1 script=$2; shift 2
    if [ ! -f "$script" ]; then
        printf '\n=== SKIP %s (%s not present)\n' "$label" "$script"
        SKIPPED=$((SKIPPED + 1))
        return 0
    fi
    printf '\n=== RUN  %s\n' "$label"
    bash "$script" "$@"
    local rc=$?
    if [ "$rc" -ne 0 ]; then
        printf '\nVERDICT: FAIL suite=%s rc=%d\n' "$label" "$rc"
        exit "$rc"
    fi
    RAN=$((RAN + 1))
}

if [ "$PREPARE" = 1 ]; then
    printf '=== RUN  prepare_envs --check\n'
    bash "$FPROOT_REPO/tests/envs/prepare_envs.sh" --check || {
        rc=$?
        printf '\nVERDICT: FAIL suite=prepare_envs rc=%d\n' "$rc"
        exit "$rc"
    }
    if [ "$INSTALL_TOOLS" = 1 ]; then
        bash "$FPROOT_REPO/tests/envs/prepare_envs.sh" --install || {
            rc=$?
            printf '\nVERDICT: FAIL suite=prepare_envs --install rc=%d\n' "$rc"
            exit "$rc"
        }
    fi
fi

RAN=0 SKIPPED=0
run_suite unit "$FPROOT_REPO/tests/unit/run.sh"
if [ "$SCRIPTS_ONLY" = 1 ]; then
    run_suite tools_matrix "$FPROOT_REPO/tests/tools_matrix.sh"
    run_suite chains "$FPROOT_REPO/tests/chains.sh"
    run_suite perf_matrix "$FPROOT_REPO/tests/perf_matrix.sh"
    printf '\nVERDICT: PASS suites=%d skipped=%d\n' "$RAN" "$SKIPPED"
    exit 0
fi
run_suite run_tests "$FPROOT_REPO/tests/run_tests.sh"
run_suite fp_rootfs "$FPROOT_REPO/tests/fp_rootfs.sh"
run_suite security_path "$FPROOT_REPO/tests/security_path.sh"
run_suite parallel_cache "$FPROOT_REPO/tests/parallel_cache.sh"
run_suite exit_contract "$FPROOT_REPO/tests/exit_contract.sh"
if [ "$TIER" = nightly ]; then
    run_suite fuzz_args "$FPROOT_REPO/tests/fuzz_args.sh" --cases 400
else
    run_suite fuzz_args "$FPROOT_REPO/tests/fuzz_args.sh" --cases 100
fi
if [ "$TIER" != fast ]; then
    run_suite golden_suite "$FPROOT_REPO/tests/golden_suite.sh"
    run_suite android_corpus "$FPROOT_REPO/tests/android_corpus.sh"
    run_suite tools_matrix "$FPROOT_REPO/tests/tools_matrix.sh" --all
    run_suite workloads_matrix "$FPROOT_REPO/tests/workloads_matrix.sh"
    run_suite chains "$FPROOT_REPO/tests/chains.sh"
    if [ "$TIER" = nightly ]; then
        FP_DEEP_HEAVY=1 run_suite deep "$FPROOT_REPO/tests/deep.sh"
    else
        run_suite deep "$FPROOT_REPO/tests/deep.sh"
    fi
    run_suite perf_matrix "$FPROOT_REPO/tests/perf_matrix.sh"
fi

printf '\nVERDICT: PASS suites=%d skipped=%d\n' "$RAN" "$SKIPPED"
