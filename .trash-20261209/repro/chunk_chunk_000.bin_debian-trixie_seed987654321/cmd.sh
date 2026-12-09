#!/bin/sh
# Minimal repro: batch hung at case 14
# seed=987654321 root=debian-trixie
set -eu
D=$(mktemp -d "${TMPDIR:-/tmp}/fprepro.XXXXXX")
trap 'rm -rf "$D"' EXIT
OUT=/data/data/com.termux/files/usr/tmp/fp-fuzz.987654321.5YjTrm/hostout
mkdir -p "$D/canary" "$D/sb" "$OUT/canary"
cp /data/data/com.termux/files/home/tmp/fastproot/tests/fuzz/repro/chunk_chunk_000.bin_debian-trixie_seed987654321/probe.bin "$D/probe"
cp /data/data/com.termux/files/home/tmp/fastproot/tests/fuzz/repro/chunk_chunk_000.bin_debian-trixie_seed987654321/case.bin "$D/case.bin"
chmod 755 "$D" "$D/probe"
cp /data/data/com.termux/files/home/tmp/fastproot/tests/fuzz/repro/chunk_chunk_000.bin_debian-trixie_seed987654321/guestmark "$D/guestmark"
cp /data/data/com.termux/files/home/tmp/fastproot/tests/fuzz/repro/chunk_chunk_000.bin_debian-trixie_seed987654321/inside.sentinel "$D/canary/sentinel"
cp /data/data/com.termux/files/home/tmp/fastproot/tests/fuzz/repro/chunk_chunk_000.bin_debian-trixie_seed987654321/outside.sentinel "$OUT/canary/sentinel"
cp /data/data/com.termux/files/home/tmp/fastproot/tests/fuzz/repro/chunk_chunk_000.bin_debian-trixie_seed987654321/hostmark "$OUT/canary/guestmark"
exec timeout -k 1 10 /data/data/com.termux/files/home/tmp/fastproot/bin/fastproot --clean-env -0 -L -k 6.6.0-fastproot -r /data/data/com.termux/files/home/tmp/fastproot/tests/envs/roots/debian-trixie -b /dev -b /proc -b /sys -b "$D:/fuzz" /fuzz/probe batch /fuzz/case.bin
