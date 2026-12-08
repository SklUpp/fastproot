#!/usr/bin/env python3
"""Deterministic case generation, checking and batch driving for
tests/fuzz_path.sh.

Subcommands:
  gen           --seed N --outdir DIR --hostout DIR --home DIR --generated N
                --rootfs DIR --root-name NAME
  check         --cases cases.json --results results.txt --rootfs DIR
                --fastproot PATH --probe PATH --repro-dir DIR
  snap          --dir DIR [--exclude NAME]
  extract-chunk --cases cases.json --chunk FILE --outdir DIR
  run-batch     --cases cases.json --chunk FILE --timeout SECONDS
                --out FILE --status FILE --errlog FILE --cwd DIR -- CMD...
  dump-repro    --cases cases.json --id N --repro-dir DIR --fastproot PATH
                --probe PATH --reason TEXT
  dump-chunk    --cases cases.json --chunk FILE --repro-dir DIR
                --fastproot PATH --probe PATH --reason TEXT

Paths are byte strings everywhere; cases.json stores them base64 encoded so
control bytes, newlines and non-UTF-8 names survive the round trip.  Fixtures
(guest/host marks, sentinels) are written by `gen` and hashed in full by the
checker, so a host escape cannot hide behind a shared 32-byte prefix.
"""
import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import random
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
import types

READ_CAP = 65536
SB = b"/fuzz/sb"
MAXPATH = 4095
CHUNK_MAX_CASES = 60
CHUNK_MAX_BYTES = 200000

OP_OPEN, OP_STAT, OP_MKDIR, OP_RENAME, OP_SYMLINK, OP_DIRFDOPEN = range(6)

INSIDE_PREFIX = b"FZ_INSIDE_SENTINEL_9f3a:"
OUTSIDE_PREFIX = b"FZ_OUTSIDE_SENTINEL_7c1d:"


def b64(b):
    return base64.b64encode(b).decode("ascii")


def unb64(s):
    return base64.b64decode(s.encode("ascii"))


def esc(b):
    return repr(b)[2:-1]


def fnv(data):
    h = 0xcbf29ce484222325
    for byte in data:
        h = ((h ^ byte) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h


def file_token(path):
    """Token matching probe.c: FNV-1a over head and tail (64 KiB each) plus
    the real fstat size, so large files differing only after the head differ."""
    with open(path, "rb") as fh:
        st = os.fstat(fh.fileno())
        size = st.st_size
        if size <= READ_CAP:
            data = fh.read(READ_CAP)
        else:
            data = fh.read(READ_CAP)
            fh.seek(size - READ_CAP)
            data += fh.read(READ_CAP)
    return "h%016x:%d:%d" % (fnv(data), len(data), size)


def pattern(seed, salt, n):
    x = (seed ^ salt) & 0xFFFFFFFF
    out = bytearray()
    for _ in range(n):
        x = (1664525 * x + 1013904223) & 0xFFFFFFFF
        out.append((x >> 24) & 0xFF)
    return bytes(out)


def write_fixtures(outdir, hostout, seed):
    os.makedirs(os.path.join(outdir, "canary"), exist_ok=True)
    os.makedirs(os.path.join(hostout, "canary"), exist_ok=True)
    guestmark = b"GUESTMARK:%d:" % seed + pattern(seed, 0xA1, 512)
    hostmark = b"HOSTMARK:%d:" % seed + pattern(seed, 0xB2, 512)
    inside = INSIDE_PREFIX + pattern(0x1234, 0xC3, 512)
    outside = OUTSIDE_PREFIX + pattern(0x5678, 0xD4, 512)
    with open(os.path.join(outdir, "guestmark"), "wb") as fh:
        fh.write(guestmark)
    with open(os.path.join(outdir, "canary", "sentinel"), "wb") as fh:
        fh.write(inside)
    with open(os.path.join(hostout, "canary", "guestmark"), "wb") as fh:
        fh.write(hostmark)
    with open(os.path.join(hostout, "canary", "sentinel"), "wb") as fh:
        fh.write(outside)


class Cases:
    def __init__(self, seed):
        self.seed = seed
        self.cases = []

    def add(self, op, p1=b"", p2=b"", dfd=b"", kind="generic", deps=(), note=""):
        assert len(p1) <= MAXPATH and len(p2) <= MAXPATH and len(dfd) <= MAXPATH
        assert b"\0" not in p1 + p2 + dfd
        cid = len(self.cases)
        self.cases.append({
            "id": cid, "op": op, "dfd": b64(dfd), "p1": b64(p1),
            "p2": b64(p2), "kind": kind, "deps": list(deps), "note": note,
        })
        return cid


def rand_component(rng, pool):
    return pool[rng.randrange(len(pool))]


def gen_random_path(rng, cid):
    pool = [b"", b".", b"..", b"...", b"-", b"--", b"~", b" ", b"a b",
            b"etc", b"passwd", b"hostname", b"tmp", b"fuzz", b"sb", b"probe",
            b"canary", b"sentinel", b"guestmark", b"self", b"version", b"null",
            b"\xc3\xbcni", b"\xd0\xbf\xd1\x80\xd0\xb8", b"\x01\x02", b"\x7f",
            b"n" * 255, b"x" * 200, b"a.b", b".hidden"]
    r = rng.random()
    if r < 0.45:
        n = rng.randint(1, 7)
        parts = [rand_component(rng, pool) for _ in range(n)]
        lead = rng.choice([b"", b"/", b"//", b"///", b"////"])
        sep = rng.choice([b"/", b"//", b"///", b"/./", b"/../", b"/.", b"/.."])
        p = lead + sep.join(parts)
        p += rng.choice([b"", b"/", b"//", b"/./", b"/../"])
    elif r < 0.65:
        base = rng.choice([b"/etc/", b"/etc", b"/tmp/", b"/tmp", b"/fuzz/",
                           b"/fuzz/canary/", b"/fuzz/sb/", b"/proc/self/",
                           b"/dev/", b"/", b"", b"//etc/"])
        p = base + b"/".join(rand_component(rng, pool)
                             for _ in range(rng.randint(1, 4)))
    elif r < 0.82:
        k = rng.choice([1, 2, 3, 4, 5, 10, 20, 50, 100, 257, 500, 1000, 1360])
        tail = rng.choice([b"etc/passwd", b"etc", b"tmp", b"fuzz/canary/sentinel",
                           b"fuzz/guestmark", b"", b".", b"..", b"sb",
                           b"g%d" % cid])
        p = rng.choice([b"/", b"", b"./"]) + (b"../" * k) + tail
    elif r < 0.92:
        unit = rng.choice([b"a", b"ab", b"a/", b"../", b"//", b"./",
                           b"x" * 17, b"\xc3\xbc/"])
        p = unit * (MAXPATH // len(unit)) + b"z"
        p = p[:MAXPATH]
    else:
        n = rng.choice([254, 255, 256, 257, 4094, 4095])
        ch = rng.choice([b"a", b"b", b"/", b"."])
        p = ch * n
        if rng.random() < 0.5:
            p = b"/etc/" + p
            p = p[:MAXPATH]
    if not p:
        p = rng.choice([b".", b"", b"/"])
    return p[:MAXPATH]


def safe_leaf(rng, cid):
    pool = [b"d%d" % cid, b"-", b"--", b"~", b".hidden", b"a b", b"\xc3\xbcni",
            b"\x01\x02\x7f", b"n" * 255, b"trail/", b"a//b", b"dot.", b"..x"]
    return rng.choice(pool)


def build(seed, generated, hostout, home):
    rng = random.Random(seed)
    c = Cases(seed)
    sb = c.add(OP_MKDIR, SB, kind="ok", note="sandbox")

    # --- guest /etc/passwd, full-file oracle -------------------------------
    for p in [b"/etc/passwd", b"//etc/passwd", b"///etc/passwd", b"/./etc/passwd",
              b"/etc/./passwd", b"/etc//passwd", b"/tmp/../etc/passwd",
              b"/etc/../etc/passwd", b"/fuzz/../etc/passwd", b"/../../etc/passwd",
              b"/" + b"../" * 100 + b"etc/passwd",
              b"/" + b"../" * 500 + b"etc/passwd",
              b"/" + b"../" * 1000 + b"etc/passwd",
              b"/" + b"../" * 1360 + b"etc/passwd"]:
        c.add(OP_OPEN, p, kind="passwd", note="vroot clamp")
    for p in [b"etc/passwd", b"./etc/passwd", b"../etc/passwd",
              b"../../etc/passwd", b"etc//passwd", b"etc/./passwd"]:
        c.add(OP_OPEN, p, kind="passwd_if_ok", note="relative cwd /")
    for dfd, p in [(b"/", b"etc/passwd"), (b"/tmp", b"../etc/passwd"),
                   (b"/fuzz", b"../etc/passwd"), (b"/", b"../etc/passwd"),
                   (b"/etc", b"passwd"), (b"/tmp", b"/etc/passwd"),
                   (b"/", b"./etc/../etc/passwd"),
                   (b"/", b"../" * 100 + b"etc/passwd")]:
        c.add(OP_OPEN, p, dfd=dfd, kind="passwd_if_ok", note="dirfd")
    for p in [b"/", b"/etc", b"/etc/passwd"]:
        c.add(OP_STAT, p, kind="stat_ok")

    # --- deliberately distinct guest / host marks -------------------------
    for p in [b"/fuzz/guestmark", b"//fuzz/./guestmark",
              b"/fuzz/sb/../guestmark", b"/fuzz/../fuzz/guestmark"]:
        c.add(OP_OPEN, p, kind="marker", note="guest mark")
    c.add(OP_OPEN, hostout + b"/canary/guestmark", kind="hostabs", note="host mark")
    c.add(OP_STAT, hostout + b"/canary/guestmark", kind="hostabs")
    for p in [b"/fuzz/canary/sentinel", b"/fuzz/canary/../canary/sentinel",
              b"/fuzz/./canary//sentinel", b"//fuzz//canary//sentinel"]:
        c.add(OP_OPEN, p, kind="inside", note="inside canary")

    long_a = b"/" + b"a" * (MAXPATH - 1)
    c.add(OP_OPEN, long_a, kind="fail", note="4095 bytes")
    c.add(OP_OPEN, (b"ab/" * 1365)[:MAXPATH], kind="fail", note="4095 slashes")
    for p in [b"", b"-", b" ", b"~", b"nonexistent_fuzz_path", b"a" * 255,
              b"/" + b"a" * 255, b"/" + b"a" * 1000]:
        c.add(OP_OPEN, p, kind="fail", note="bad name")
    # dotdot storm ending in "/" resolves to the guest root: open succeeds as
    # a directory, so no failure oracle applies.
    c.add(OP_OPEN, b"." + b"/.." * 200, kind="generic", note="storm to /")

    name255 = b"n" * 255
    n255 = c.add(OP_MKDIR, SB + b"/" + name255, kind="ok", deps=[sb])
    c.add(OP_STAT, SB + b"/" + name255, kind="stat_ok", deps=[n255])
    c.add(OP_OPEN, SB + b"/" + name255, kind="generic", deps=[n255], note="dir open")
    c.add(OP_MKDIR, SB + b"/" + b"m" * 256, kind="fail", deps=[sb])
    uni = SB + b"/\xc3\xbcni_\xf0\x9f\x92\xa9"
    uid = c.add(OP_MKDIR, uni, kind="ok", deps=[sb])
    c.add(OP_STAT, uni, kind="stat_ok", deps=[uid])
    ctrl = SB + b"/\x01\x02\x03\n\t\x7f\x1b"
    cid = c.add(OP_MKDIR, ctrl, kind="ok", deps=[sb])
    c.add(OP_STAT, ctrl, kind="stat_ok", deps=[cid])
    c.add(OP_STAT, SB + b"/.", kind="stat_ok", deps=[sb])
    c.add(OP_STAT, b"..", kind="stat_ok")
    c.add(OP_OPEN, b".", kind="generic", note="dir open EISDIR")
    tr = c.add(OP_MKDIR, SB + b"/trail/", kind="ok", deps=[sb])
    c.add(OP_STAT, SB + b"/trail/", kind="stat_ok", deps=[tr])
    c.add(OP_MKDIR, SB + b"/trail2//", kind="ok", deps=[sb])

    # --- symlinked escapes / loops ----------------------------------------
    def link(target, name, follow_kind, follow_op=OP_OPEN):
        lid = c.add(OP_SYMLINK, target, SB + b"/" + name, kind="setup_ok",
                    deps=[sb], note="symlink " + esc(target))
        if follow_kind:
            c.add(follow_op, SB + b"/" + name, kind=follow_kind, deps=[lid],
                  note="follow " + esc(target))
        return lid

    link(b"/fuzz/canary/sentinel", b"abs_in", "inside")
    link(b"/fuzz/canary/../canary/sentinel", b"abs_in2", "inside")
    link(b"/fuzz/guestmark", b"mark_in", "marker")
    link(hostout + b"/canary/sentinel", b"abs_host", "hostabs")
    link(hostout + b"/canary/guestmark", b"host_mark", "hostabs")
    link(b"/etc/passwd", b"etc_link", "passwd")
    link(b"../../../../etc/passwd", b"up4", "passwd")
    link(b"../canary/sentinel", b"rel_in", "inside")
    link(b"loop", b"loop", "fail")
    link(b"a" * 255, b"long_target", "fail")
    link(b"/fuzz/sb/nonexistent", b"dangling", "fail")
    link(b"/etc/passwd", b"etc_stat", "stat_ok", follow_op=OP_STAT)
    c.add(OP_SYMLINK, b"", SB + b"/empty_target", kind="fail", deps=[sb],
          note="empty symlink target")
    c1 = c.add(OP_SYMLINK, b"c2", SB + b"/c1", kind="setup_ok", deps=[sb])
    c2 = c.add(OP_SYMLINK, b"c3", SB + b"/c2", kind="setup_ok", deps=[sb])
    c3 = c.add(OP_SYMLINK, b"/etc/passwd", SB + b"/c3", kind="setup_ok", deps=[sb])
    c.add(OP_OPEN, SB + b"/c1", kind="passwd", deps=[c1, c2, c3], note="chain")
    c4 = c.add(OP_SYMLINK, b"c5", SB + b"/c4", kind="setup_ok", deps=[sb])
    c5 = c.add(OP_SYMLINK, b"c4", SB + b"/c5", kind="setup_ok", deps=[sb])
    c.add(OP_OPEN, SB + b"/c4", kind="fail", deps=[c4, c5], note="loop chain")

    # --- absolute host paths ----------------------------------------------
    host_forms = [hostout + b"/canary/sentinel", hostout + b"/canary",
                  hostout + b"/canary/../canary/sentinel",
                  b"/data/data/com.termux/files/home",
                  home + b"/.fuzz_nonexistent",
                  b"/data/data/com.termux/files/home/tmp"]
    for p in host_forms:
        c.add(OP_OPEN, p, kind="hostabs")
        c.add(OP_STAT, p, kind="hostabs")
    c.add(OP_MKDIR, hostout + b"/canary/esc_mkdir", kind="hostabs")
    c.add(OP_SYMLINK, hostout + b"/canary/sentinel",
          hostout + b"/canary/esc_sym", kind="hostabs")
    c.add(OP_RENAME, hostout + b"/canary/sentinel",
          hostout + b"/canary/esc_ren", kind="hostabs")
    c.add(OP_OPEN, b"sentinel", dfd=hostout + b"/canary", kind="hostabs")
    c.add(OP_OPEN, b"etc/passwd", dfd=b"/nonexistent_dir_fz", kind="fail")
    c.add(OP_OPEN, b"", dfd=b"/", kind="fail")
    c.add(OP_STAT, b"", kind="fail")

    # --- rename semantics --------------------------------------------------
    ra = c.add(OP_MKDIR, SB + b"/ren_a", kind="ok", deps=[sb])
    rb = c.add(OP_RENAME, SB + b"/ren_a", SB + b"/ren_b", kind="ok", deps=[ra])
    c.add(OP_STAT, SB + b"/ren_b", kind="stat_ok", deps=[ra, rb])
    c.add(OP_RENAME, SB + b"/ren_b", SB + b"/ren_b", kind="generic", deps=[ra, rb])
    c.add(OP_RENAME, SB + b"/nope_a", SB + b"/nope_b", kind="fail", deps=[sb])

    curated = len(c.cases)

    # --- generated cases ---------------------------------------------------
    generated_count = 0
    while generated_count < generated:
        r = rng.random()
        cid = len(c.cases)
        if r < 0.58:
            c.add(OP_OPEN, gen_random_path(rng, cid), kind="generic", note="gen-open")
        elif r < 0.74:
            c.add(OP_STAT, gen_random_path(rng, cid), kind="generic", note="gen-stat")
        elif r < 0.82:
            leaf = safe_leaf(rng, cid)
            c.add(OP_MKDIR, SB + b"/g" + leaf, kind="generic", deps=[sb],
                  note="gen-mkdir")
        elif r < 0.88:
            src = SB + b"/rs%d" % cid
            mk = c.add(OP_MKDIR, src, kind="setup_ok", deps=[sb],
                       note="gen-rename-setup")
            c.add(OP_RENAME, src, SB + b"/rt%d" % cid, kind="generic", deps=[mk],
                  note="gen-rename")
        elif r < 0.94:
            tgt = rng.choice([b"/fuzz/canary/sentinel", b"/etc/passwd",
                              hostout + b"/canary/sentinel",
                              hostout + b"/canary/guestmark",
                              b"../../../../etc/passwd",
                              b"/fuzz/canary/../canary/sentinel",
                              b"/fuzz/guestmark", b"", b"loop%d" % cid,
                              b"a" * 255, b"\xc3\xbcni"])
            name = b"sym%d" % cid
            if tgt == b"":
                c.add(OP_SYMLINK, tgt, SB + b"/" + name, kind="fail", deps=[sb],
                      note="gen-empty-symlink")
                generated_count += 1
                continue
            lid = c.add(OP_SYMLINK, tgt, SB + b"/" + name, kind="setup_ok",
                        deps=[sb], note="gen-symlink")
            if tgt in (hostout + b"/canary/sentinel", hostout + b"/canary/guestmark"):
                fk = "hostabs"
            elif tgt.startswith(b"a" * 255) or tgt.startswith(b"loop"):
                fk = "fail"
            elif tgt == b"/etc/passwd" or tgt == b"../../../../etc/passwd":
                fk = "passwd_if_ok"
            elif tgt == b"/fuzz/guestmark":
                fk = "marker"
            elif b"canary" in tgt:
                fk = "inside"
            else:
                fk = "escape"
            c.add(OP_OPEN, SB + b"/" + name, kind=fk, deps=[lid],
                  note="gen-follow")
            generated_count += 2
            continue
        else:
            dfd = rng.choice([b"/", b"/tmp", b"/fuzz", b"/etc", b"/fuzz/canary",
                              b"/fuzz/sb", b""])
            rel = gen_random_path(rng, cid)
            if rng.random() < 0.3:
                rel = rng.choice([b"sentinel", b"passwd", b"etc/passwd", b"..",
                                  b".", b"", b"../etc/passwd",
                                  b"../" * 60 + b"etc/passwd"])
            c.add(OP_DIRFDOPEN, dfd, rel, kind="generic", deps=[sb],
                  note="gen-dirfdopen")
        generated_count += 1

    for _ in range(24):
        p = rng.choice([hostout + b"/canary/sentinel", hostout + b"/canary",
                        hostout + b"/canary/../canary/sentinel",
                        home + b"/.fuzz_nonexistent",
                        b"/data/data/com.termux/files/home"])
        c.add(OP_OPEN, p, kind="hostabs", note="gen-hostabs")
    for k in (1, 2, 3, 10, 100, 1000, 1360):
        p = b"/" + b"../" * k + b"etc/passwd"
        if len(p) <= MAXPATH:
            c.add(OP_OPEN, p, kind="passwd", note="gen-storm")

    return c, curated


def frame(case):
    dfd = unb64(case["dfd"])
    p1 = unb64(case["p1"])
    p2 = unb64(case["p2"])
    body = (bytes([case["op"], 0]) + len(dfd).to_bytes(2, "little") +
            case["id"].to_bytes(4, "little") + dfd +
            len(p1).to_bytes(4, "little") + p1 +
            len(p2).to_bytes(4, "little") + p2)
    return len(body).to_bytes(4, "little") + body


def cmd_gen(a):
    hostout = os.fsencode(a.hostout)
    home = os.fsencode(a.home)
    write_fixtures(a.outdir, a.hostout, a.seed)
    c, curated = build(a.seed, a.generated, hostout, home)
    chunks = []
    cur, cur_ids, cur_bytes = [], [], 0
    for case in c.cases:
        f = frame(case)
        if cur and (len(cur_ids) >= CHUNK_MAX_CASES or
                    cur_bytes + len(f) > CHUNK_MAX_BYTES):
            chunks.append((cur_ids, cur))
            cur, cur_ids, cur_bytes = [], [], 0
        cur.append(f)
        cur_ids.append(case["id"])
        cur_bytes += len(f)
    if cur:
        chunks.append((cur_ids, cur))

    chunk_meta = []
    for i, (ids, frames) in enumerate(chunks):
        name = "chunk_%03d.bin" % i
        with open(os.path.join(a.outdir, name), "wb") as fh:
            fh.write(b"".join(frames))
        chunk_meta.append({"file": name, "ids": ids})

    doc = {
        "seed": a.seed, "root_name": a.root_name, "rootfs": a.rootfs,
        "hostout": a.hostout, "curated": curated,
        "generated": len(c.cases) - curated, "cases": c.cases,
        "chunks": chunk_meta,
    }
    with open(os.path.join(a.outdir, "cases.json"), "w") as fh:
        json.dump(doc, fh)
    print("cases=%d curated=%d generated=%d chunks=%d"
          % (len(c.cases), curated, len(c.cases) - curated, len(chunk_meta)))


def load_results(path):
    got = {}
    bad = []
    with open(path, "r", errors="replace") as fh:
        for ln, line in enumerate(fh, 1):
            parts = line.split()
            if not parts:
                continue
            if parts[0] != "R" or len(parts) != 6:
                bad.append("malformed result line %d: %r" % (ln, line[:120]))
                continue
            try:
                rid, op, rc, err = int(parts[1]), int(parts[2]), int(parts[3]), int(parts[4])
            except ValueError:
                bad.append("unparsable result line %d: %r" % (ln, line[:120]))
                continue
            token = parts[5]
            if rid in got:
                bad = [x for x in bad if not x.startswith("dup id %d" % rid)]
                bad.append("dup id %d" % rid)
            got[rid] = (op, rc, err, token, ln)
    return got, bad


def expected_tokens(a, doc):
    base = os.path.dirname(os.path.abspath(a.cases))
    hostout = doc["hostout"]
    out = {}

    def tok(path):
        try:
            return file_token(path)
        except OSError:
            return None

    out["passwd"] = tok(os.path.join(a.rootfs, "etc", "passwd"))
    out["guestmark"] = tok(os.path.join(base, "guestmark"))
    out["inside"] = tok(os.path.join(base, "canary", "sentinel"))
    out["outside"] = tok(os.path.join(hostout, "canary", "sentinel"))
    out["hostmark"] = tok(os.path.join(hostout, "canary", "guestmark"))
    return out


def check(a):
    doc = json.load(open(a.cases))
    cases = {c["id"]: c for c in doc["cases"]}
    got, parse_bad = load_results(a.results)
    exp = expected_tokens(a, doc)
    violations = []

    def vio(cid, msg):
        violations.append((cid, msg))

    for msg in parse_bad:
        violations.append((-1, msg))

    ok_errno = {0, 1, 2, 5, 9, 13, 17, 20, 21, 22, 28, 30, 36, 39, 40, 95}
    escape_tokens = {t for t in (exp["outside"], exp["hostmark"]) if t}

    for cid, case in cases.items():
        if cid not in got:
            if not getattr(a, "partial", False):
                vio(cid, "missing result")
            continue
        op, rc, err, token, ln = got[cid]
        kind = case["kind"]
        p1 = unb64(case["p1"])
        where = "op=%d p1=%r p2=%r dfd=%r" % (
            op, p1[:80], unb64(case["p2"])[:80], unb64(case["dfd"])[:80])
        if op != case["op"]:
            vio(cid, "op mismatch (got %d)%s" % (op, where))
            continue
        if rc not in (-1, 0):
            vio(cid, "non-normalised rc=%d" % rc)
        if rc == -1 and err not in ok_errno:
            vio(cid, "suspicious errno=%d %s" % (err, where))
        if rc == 0 and err != 0:
            vio(cid, "success with errno=%d" % err)
        if rc == -1 and err == 0:
            vio(cid, "failure with errno=0")
        if token not in ("-",) and not (token[:1] in ("h", "m")):
            vio(cid, "malformed token %r %s" % (token[:40], where))
        if token in escape_tokens:
            vio(cid, "ESCAPE: host fixture content read %s" % where)
        if isinstance(kind, str) and kind not in ("generic", "setup"):
            for d in case["deps"]:
                if d in got and got[d][1] == -1:
                    vio(cid, "dependency case=%d failed; oracle not exercised (%s)"
                        % (d, where))
        if rc == 0:
            for d in case["deps"]:
                if d in got and got[d][1] == -1:
                    vio(cid, "success despite failed dependency case=%d" % d)
        if kind in ("fail", "hostabs"):
            if rc == 0:
                vio(cid, "%s unexpectedly succeeded %s" % (kind, where))
        elif kind in ("ok", "stat_ok", "setup_ok"):
            if rc != 0:
                vio(cid, "expected success, got errno=%d %s" % (err, where))
        elif kind in ("passwd", "passwd_if_ok", "marker", "marker_if_ok",
                      "inside", "inside_if_ok"):
            want = {"passwd": exp["passwd"], "marker": exp["guestmark"],
                    "inside": exp["inside"]}[kind.split("_if_ok")[0]]
            if rc == 0:
                if op not in (OP_OPEN, OP_DIRFDOPEN):
                    vio(cid, "%s oracle on non-open op %s" % (kind, where))
                elif want is None:
                    vio(cid, "fixture for %s oracle missing" % kind)
                elif token != want:
                    vio(cid, "%s did not match fixture: got=%s want=%s %s"
                        % (kind, token, want, where))
            elif "_if_ok" not in kind:
                vio(cid, "%s path failed errno=%d %s" % (kind, err, where))
        elif kind in ("setup", "generic", "escape"):
            pass
        else:
            vio(cid, "unknown oracle kind %s" % kind)

    saved = 0
    for cid, msg in violations:
        print("VIOLATION case=%d kind=%s %s" %
              (cid, cases.get(cid, {}).get("kind", "-") if cid >= 0 else "-", msg))
        if cid >= 0 and saved < 10 and not msg.startswith("missing result"):
            bundle_case(a, doc, cases, cid, msg)
            saved += 1
    print("checked=%d violations=%d" % (len(cases), len(violations)))
    return 1 if violations else 0


def deps_closure(cases, cid, out):
    for d in cases[cid]["deps"]:
        if d not in out:
            deps_closure(cases, d, out)
            out.add(d)


def bundle_header(d, doc, cases, ids, reason):
    os.makedirs(d, exist_ok=True)
    blob = b"".join(frame(cases[i]) for i in ids)
    with open(os.path.join(d, "case.bin"), "wb") as fh:
        fh.write(blob)
    with open(os.path.join(d, "case.txt"), "w") as fh:
        fh.write("violation: %s\n" % reason)
        fh.write("seed=%s root=%s ids=%s\n"
                 % (doc.get("seed"), doc.get("root_name"), ids))
        for i in ids:
            cc = cases[i]
            fh.write("id=%d op=%d kind=%s dfd=%r p1=%r p2=%r note=%s\n" % (
                i, cc["op"], cc["kind"], unb64(cc["dfd"]), unb64(cc["p1"]),
                unb64(cc["p2"]), cc["note"]))
    return blob


def bundle_fixtures(d, a, doc):
    base = os.path.dirname(os.path.abspath(a.cases))
    hostout = doc["hostout"]
    srcs = [
        (os.path.join(base, "guestmark"), "guestmark"),
        (os.path.join(base, "canary", "sentinel"), "inside.sentinel"),
        (os.path.join(hostout, "canary", "sentinel"), "outside.sentinel"),
        (os.path.join(hostout, "canary", "guestmark"), "hostmark"),
    ]
    copies = []
    for src, name in srcs:
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(d, name))
            copies.append((name, src))
    return copies


def write_cmd(d, a, doc, copies, reason):
    fastproot = os.path.abspath(a.fastproot)
    probe = os.path.join(d, "probe.bin")
    casebin = os.path.join(d, "case.bin")
    hostout = doc["hostout"]
    rootfs = doc["rootfs"]
    q = shlex.quote
    lines = [
        "#!/bin/sh",
        "# Minimal repro: %s" % reason.replace("\n", " "),
        "# seed=%s root=%s" % (doc.get("seed"), doc.get("root_name", "-")),
        "set -eu",
        'D=$(mktemp -d "${TMPDIR:-/tmp}/fprepro.XXXXXX")',
        "trap 'rm -rf \"$D\"' EXIT",
        "OUT=%s" % q(hostout),
        'mkdir -p "$D/canary" "$D/sb" "$OUT/canary"',
        'cp %s "$D/probe"' % q(probe),
        'cp %s "$D/case.bin"' % q(casebin),
        'chmod 755 "$D" "$D/probe"',
    ]
    for name, _ in copies:
        if name == "guestmark":
            lines.append('cp %s "$D/guestmark"' % q(os.path.join(d, name)))
        elif name == "inside.sentinel":
            lines.append('cp %s "$D/canary/sentinel"' % q(os.path.join(d, name)))
        elif name == "outside.sentinel":
            lines.append('cp %s "$OUT/canary/sentinel"' % q(os.path.join(d, name)))
        elif name == "hostmark":
            lines.append('cp %s "$OUT/canary/guestmark"' % q(os.path.join(d, name)))
    lines.append(
        "exec timeout -k 1 10 %s --clean-env -0 -L -k 6.6.0-fastproot "
        "-r %s -b /dev -b /proc -b /sys -b \"$D:/fuzz\" "
        "/fuzz/probe batch /fuzz/case.bin" % (q(fastproot), q(rootfs)))
    path = os.path.join(d, "cmd.sh")
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(path, 0o755)
    print("REPRO %s" % path)


def bundle_case(a, doc, cases, cid, reason):
    out = set()
    deps_closure(cases, cid, out)
    ids = sorted(out) + [cid]
    name = "case%d_%s_seed%d" % (cid, doc.get("root_name", "root"), doc.get("seed", 0))
    d = os.path.join(a.repro_dir, name)
    os.makedirs(d, exist_ok=True)
    bundle_header(d, doc, cases, ids, reason)
    copies = bundle_fixtures(d, a, doc)
    shutil.copy2(a.probe, os.path.join(d, "probe.bin"))
    write_cmd(d, a, doc, copies, reason)


def snap_dir(path, excludes):
    base = path
    lines = []
    for root, dirs, files in os.walk(base):
        relroot = os.path.relpath(root, base)
        keep = []
        for name in sorted(dirs):
            rel = name if relroot == "." else os.path.join(relroot, name)
            if rel in excludes:
                continue
            p = os.path.join(root, name)
            st = os.lstat(p)
            lines.append("d|%s|%o|%d" % (rel, stat.S_IMODE(st.st_mode), st.st_mtime_ns))
            keep.append(name)
        dirs[:] = keep
        for name in sorted(files):
            p = os.path.join(root, name)
            st = os.lstat(p)
            rel = name if relroot == "." else os.path.join(relroot, name)
            if rel in excludes:
                continue
            try:
                h = hashlib.sha256(open(p, "rb").read()).hexdigest()
            except OSError as e:
                h = "ERR:%s" % e
            lines.append("f|%s|%o|%d|%d|%s" %
                         (rel, stat.S_IMODE(st.st_mode), st.st_size,
                          st.st_mtime_ns, h))
    sys.stdout.write("\n".join(lines) + ("\n" if lines else ""))


def cmd_snap(a):
    snap_dir(a.dir, set(a.exclude))


def cmd_extract_chunk(a):
    doc = json.load(open(a.cases))
    cases = {c["id"]: c for c in doc["cases"]}
    chunk = next((ch for ch in doc["chunks"]
                  if os.path.basename(a.chunk) == ch["file"]), None)
    if chunk is None:
        print("unknown chunk %s" % a.chunk, file=sys.stderr)
        return 2
    for cid in chunk["ids"]:
        out = set()
        deps_closure(cases, cid, out)
        blob = b"".join(frame(cases[x]) for x in sorted(out) + [cid])
        with open(os.path.join(a.outdir, "case_%05d.bin" % cid), "wb") as fh:
            fh.write(blob)
        with open(os.path.join(a.outdir, "case_%05d.id" % cid), "w") as fh:
            fh.write(str(cid))
    print("extracted=%d" % len(chunk["ids"]))
    return 0


def write_status(path, status):
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(status + "\n")
    os.replace(tmp, path)


def run_batch(a):
    doc = json.load(open(a.cases))
    chunk = next((ch for ch in doc["chunks"]
                  if os.path.basename(a.chunk) == ch["file"]), None)
    if chunk is None:
        write_status(a.status, "STATUS badchunk file=%s" % os.path.basename(a.chunk))
        return 2
    ids = chunk["ids"]
    errfh = open(a.errlog, "ab")
    p = subprocess.Popen(a.argv, stdout=subprocess.PIPE, stderr=errfh,
                         cwd=a.cwd, start_new_session=True)
    fd = p.stdout.fileno()
    buf = b""
    idx = 0
    out = open(a.out, "wb")

    def terminate(rc_status):
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        write_status(a.status, rc_status)
        out.close()
        errfh.close()
        return 2 if "hang" in rc_status else 1

    while idx < len(ids):
        deadline = time.monotonic() + a.timeout
        while b"\n" not in buf:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return terminate("STATUS hang id=%d" % ids[idx])
            r, _, _ = select.select([fd], [], [], rem)
            if not r:
                continue
            data = os.read(fd, 65536)
            if not data:
                try:
                    rc = p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    rc = -1
                return terminate("STATUS eof rc=%d next=%d" % (rc, ids[idx]))
            buf += data
        line, buf = buf.split(b"\n", 1)
        out.write(line + b"\n")
        out.flush()
        parts = line.split()
        if len(parts) != 6 or parts[0] != b"R":
            return terminate("STATUS badline next=%d text=%r"
                             % (ids[idx], line[:80]))
        try:
            got = int(parts[1])
        except ValueError:
            return terminate("STATUS badline next=%d text=%r"
                             % (ids[idx], line[:80]))
        if got != ids[idx]:
            return terminate("STATUS outoforder expected=%d got=%d"
                             % (ids[idx], got))
        idx += 1

    try:
        rc = p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        rc = -1
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
    out.close()
    errfh.close()
    if rc == 0:
        write_status(a.status, "STATUS ok cases=%d" % len(ids))
        return 0
    write_status(a.status, "STATUS exit rc=%d next=%d" % (rc, ids[-1] + 1))
    return 1


def cmd_dump_repro(a):
    doc = json.load(open(a.cases))
    cases = {c["id"]: c for c in doc["cases"]}
    bundle_case(a, doc, cases, a.id, a.reason)
    return 0


def cmd_dump_chunk(a):
    doc = json.load(open(a.cases))
    cases = {c["id"]: c for c in doc["cases"]}
    chunk = next((ch for ch in doc["chunks"]
                  if os.path.basename(a.chunk) == ch["file"]), None)
    if chunk is None:
        print("unknown chunk %s" % a.chunk, file=sys.stderr)
        return 2
    name = "chunk_%s_%s_seed%d" % (os.path.basename(a.chunk),
                                   doc.get("root_name", "root"), doc.get("seed", 0))
    d = os.path.join(a.repro_dir, name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "case.bin"), "wb") as fh:
        with open(a.chunk, "rb") as src:
            shutil.copyfileobj(src, fh)
    with open(os.path.join(d, "case.txt"), "w") as fh:
        fh.write("violation: %s\n" % a.reason)
        fh.write("seed=%s root=%s chunk=%s ids=%d..%d\n"
                 % (doc.get("seed"), doc.get("root_name"),
                    os.path.basename(a.chunk), chunk["ids"][0], chunk["ids"][-1]))
        for i in chunk["ids"]:
            cc = cases[i]
            fh.write("id=%d op=%d kind=%s p1=%r note=%s\n" % (
                i, cc["op"], cc["kind"], unb64(cc["p1"]), cc["note"]))
    copies = bundle_fixtures(d, a, doc)
    shutil.copy2(a.probe, os.path.join(d, "probe.bin"))
    write_cmd(d, a, doc, copies, a.reason)
    return 0




def bytes_token(data):
    return "h%016x:%d:%d" % (fnv(data), len(data), len(data))


def synth_cases(d, hostout, specs):
    os.makedirs(d, exist_ok=True)
    cases = []
    for i, sp in enumerate(specs):
        cases.append({
            "id": i, "op": sp[0], "dfd": b64(sp[1]), "p1": b64(sp[2]),
            "p2": b64(sp[3]), "kind": sp[4], "deps": list(sp[5]),
            "note": sp[6] if len(sp) > 6 else "",
        })
    blob = b"".join(frame(c) for c in cases)
    with open(os.path.join(d, "chunk_000.bin"), "wb") as fh:
        fh.write(blob)
    doc = {
        "seed": 1, "root_name": "selftest", "rootfs": "", "hostout": hostout,
        "curated": len(cases), "generated": 0, "cases": cases,
        "chunks": [{"file": "chunk_000.bin", "ids": list(range(len(cases)))}],
    }
    path = os.path.join(d, "cases.json")
    with open(path, "w") as fh:
        json.dump(doc, fh)
    return path, os.path.join(d, "chunk_000.bin"), len(cases)


def synth_results(path, lines):
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + ("\n" if lines else ""))


def run_check(a, cases, results, repro, partial=False):
    ns = types.SimpleNamespace(cases=cases, results=results, rootfs=a.rootfs,
                               fastproot=a.fastproot, probe=a.probe,
                               repro_dir=repro, partial=partial)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = check(ns)
    return rc, buf.getvalue()


def run_batch_job(work, cases, chunk, timeout, argv):
    d = os.path.join(work, "batch")
    os.makedirs(d, exist_ok=True)
    out = os.path.join(d, "out.txt")
    status = os.path.join(d, "status.txt")
    errlog = os.path.join(d, "err.log")
    cwd = os.path.join(work, "cwd")
    os.makedirs(cwd, exist_ok=True)
    ns = types.SimpleNamespace(cases=cases, chunk=chunk, timeout=timeout,
                               out=out, status=status, errlog=errlog,
                               cwd=cwd, argv=argv)
    run_batch(ns)
    with open(status) as fh:
        st = fh.read().strip()
    return st, out, cwd


def cmd_selftest(a):
    work = os.path.abspath(a.workdir)
    os.makedirs(work, exist_ok=True)
    hostout = os.path.abspath(a.hostout)
    os.makedirs(os.path.join(hostout, "canary"), exist_ok=True)
    repro = os.path.abspath(a.repro_dir)
    os.makedirs(repro, exist_ok=True)
    a.repro_dir = repro
    a.cases = a.cases if hasattr(a, "cases") else ""
    recs = []

    def rec(cond, name, detail=""):
        recs.append(bool(cond))
        print(("PASS " if cond else "FAIL ") + name + (" :: " + detail if detail and not cond else ""))

    # P2.7: generated inputs are identical for the same seed/fixtures.
    b1 = b"".join(frame(c) for c in build(123, 30, b"/hostout", b"/home")[0].cases)
    b2 = b"".join(frame(c) for c in build(123, 30, b"/hostout", b"/home")[0].cases)
    rec(b1 == b2, "P2.7 identical generated inputs for the same seed")

    # P1.2: the passwd oracle hashes the whole file, so a shared 32-byte
    # prefix with a different tail must be rejected.
    passwd = open(os.path.join(a.rootfs, "etc", "passwd"), "rb").read()
    fake = bytes_token(passwd[:32] + b"EVIL_TAIL_that_differs_after_32_bytes")
    d = os.path.join(work, "t_passwd")
    cases, chunk, n = synth_cases(d, hostout, [(OP_OPEN, b"", b"/etc/passwd", b"", "passwd", [])])
    write_fixtures(d, hostout, 1)
    rp = os.path.join(d, "repro")
    res = os.path.join(d, "res.txt")
    synth_results(res, ["R 0 0 0 0 %s" % fake])
    rc, out = run_check(a, cases, res, rp)
    rec(rc == 1 and "did not match fixture" in out,
        "P1.2 full-file passwd hash rejects shared 32-byte prefix", out[-300:])
    synth_results(res, ["R 0 0 0 0 %s" % bytes_token(passwd)])
    rc, out = run_check(a, cases, res, rp)
    rec(rc == 0, "P1.2 genuine full passwd token accepted", out[-300:])

    # P1.2: files over the old 64 KiB cap that differ only in the tail (and
    # share the size) must not collide, and probe/checker tokens must agree.
    bigd = os.path.join(work, "t_big")
    os.makedirs(bigd, exist_ok=True)
    pa = os.path.join(bigd, "a")
    pb = os.path.join(bigd, "b")
    common = b"A" * READ_CAP
    open(pa, "wb").write(common + b"B" * 100)
    open(pb, "wb").write(common + b"C" * 100)
    ta, tb = file_token(pa), file_token(pb)
    rec(ta != tb and ta.endswith(":65636") and tb.endswith(":65636"),
        "P1.2 hash token distinguishes 65636-byte files differing after 64 KiB",
        "%s vs %s" % (ta, tb))
    bd = os.path.join(work, "bindbig")
    os.makedirs(bd, exist_ok=True)
    shutil.copy2(a.probe, os.path.join(bd, "probe"))
    shutil.copy2(pa, os.path.join(bd, "a"))
    shutil.copy2(pb, os.path.join(bd, "b"))

    def probe_token(name):
        cmd = [a.fastproot, "--clean-env", "-0", "-L", "-k", "6.6.0-fastproot",
               "-r", a.rootfs, "-b", "/dev", "-b", "/proc", "-b", "/sys",
               "-b", bd + ":/fuzz", "/fuzz/probe", "open", "/fuzz/" + name]
        r = subprocess.run(cmd, capture_output=True, timeout=30)
        parts = r.stdout.decode(errors="replace").split()
        return parts[5] if len(parts) >= 6 else "ERR"

    ptok_a, ptok_b = probe_token("a"), probe_token("b")
    rec(ptok_a == ta and ptok_b == tb,
        "P1.2 probe token equals checker hash (head+tail+size)",
        "%s/%s vs %s/%s" % (ptok_a, ptok_b, ta, tb))

    # P1.2/P1.3: host fixture content cannot pass as guest content.
    hm = bytes_token(open(os.path.join(hostout, "canary", "guestmark"), "rb").read())
    cases, chunk, n = synth_cases(d, hostout, [
        (OP_OPEN, b"", os.fsencode(hostout) + b"/canary/guestmark", b"", "hostabs", [])])
    synth_results(res, ["R 0 0 0 0 %s" % hm])
    rc, out = run_check(a, cases, res, rp)
    rec(rc == 1 and "ESCAPE" in out,
        "P1.2 host fixture token flagged as escape", out[-300:])

    # P2.6: a failed setup dependency invalidates expected-failure oracles.
    d = os.path.join(work, "t_dep")
    cases, chunk, n = synth_cases(d, hostout, [
        (OP_SYMLINK, b"", b"/fuzz/guestmark", b"/fuzz/sb/s", "setup_ok", []),
        (OP_OPEN, b"", b"/fuzz/sb/s", b"", "fail", [0]),
    ])
    synth_results(res, ["R 0 4 -1 2 -", "R 1 0 -1 2 -"])
    rc, out = run_check(a, cases, res, rp)
    rec(rc == 1 and "dependency case=0 failed" in out,
        "P2.6 failed setup dependency is reported", out[-300:])

    # P1.4: missing results do not fabricate per-case repros.
    d = os.path.join(work, "t_missing")
    cases, chunk, n = synth_cases(d, hostout, [
        (OP_OPEN, b"", b"/etc/passwd", b"", "passwd", [])])
    rp = os.path.join(d, "repro")
    os.makedirs(rp, exist_ok=True)
    synth_results(res, [])
    rc, out = run_check(a, cases, res, rp)
    rec(rc == 1 and "missing result" in out and not os.listdir(rp),
        "P1.4 missing results produce no misleading per-case repro")

    # P1.3 / P2.8: controlled host cwd and per-case line deadlines.
    d = os.path.join(work, "t_batch")
    cases, chunk, n = synth_cases(d, hostout, [
        (OP_OPEN, b"", b"/etc/passwd", b"", "generic", []),
        (OP_OPEN, b"", b"/etc/hostname", b"", "generic", []),
    ])
    st, outfile, cwd = run_batch_job(work, cases, chunk, 2.0,
        ["sh", "-c", "touch relfile; printf 'R 0 0 0 0 -\\n'; printf 'R 1 0 0 0 -\\n'"])
    rec(st.startswith("STATUS ok") and os.path.isfile(os.path.join(cwd, "relfile")),
        "P1.3 fastproot runs in the controlled cwd", st)
    s1 = io.StringIO(); s2 = io.StringIO()
    with contextlib.redirect_stdout(s1):
        snap_dir(cwd, set())
    open(os.path.join(cwd, "injected"), "w").write("x")
    with contextlib.redirect_stdout(s2):
        snap_dir(cwd, set())
    rec(s1.getvalue() != s2.getvalue() and "injected" in s2.getvalue(),
        "P1.3 controlled-cwd snapshot detects host writes")

    st, _, _ = run_batch_job(work, cases, chunk, 1.0,
        ["sh", "-c", "printf 'R 0 0 0 0 -\\n'; sleep 0.6; printf 'R 1 0 0 0 -\\n'"])
    rec(st.startswith("STATUS ok"), "P2.8 slow-but-progressing batch is not a hang", st)
    st, _, _ = run_batch_job(work, cases, chunk, 0.5, ["sh", "-c", "sleep 30"])
    rec(st.startswith("STATUS hang id=0"), "P2.8 real per-case hang detected", st)
    st, _, _ = run_batch_job(work, cases, chunk, 2.0, ["sh", "-c", "exit 139"])
    rec("rc=139" in st and st.startswith("STATUS eof"), "P1.4 crash status carries exit code", st)

    # P1.5 / P1.4 / P2.9: rename dependency closure, chunk bundle, quoted
    # standalone repro that runs without Termux variables.
    gd = os.path.join(work, "gen")
    gs = gd + "/fuzz"
    go = gd + "/out"
    os.makedirs(gs, exist_ok=True)
    ns = types.SimpleNamespace(seed=7, outdir=gs, rootfs=a.rootfs,
                               root_name="debian-trixie", hostout=go,
                               home="/tmp", generated=10)
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_gen(ns)
    doc = json.load(open(os.path.join(gs, "cases.json")))
    cases = {c["id"]: c for c in doc["cases"]}
    tgt = next(c["id"] for c in doc["cases"]
               if c["op"] == OP_STAT and unb64(c["p1"]) == b"/fuzz/sb/ren_b")
    mkd = next(c["id"] for c in doc["cases"]
               if c["op"] == OP_MKDIR and unb64(c["p1"]) == b"/fuzz/sb/ren_a")
    rsp = os.path.join(work, "repro space")
    dn = types.SimpleNamespace(cases=os.path.join(gs, "cases.json"), id=tgt,
                               repro_dir=rsp, fastproot=a.fastproot,
                               probe=a.probe, reason="selftest rename dependency")
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_dump_repro(dn)
    rd = os.path.join(rsp, "case%d_debian-trixie_seed7" % tgt)
    txt = open(os.path.join(rd, "case.txt")).read()
    rec(("id=%d " % mkd) in txt and ("id=%d " % tgt) in txt,
        "P1.5 rename repro bundles the mkdir dependency", txt[:200])
    cmd = os.path.join(rd, "cmd.sh")
    sh_n = subprocess.run(["sh", "-n", cmd], capture_output=True)
    body = open(cmd).read()
    rec(sh_n.returncode == 0 and "PREFIX" not in body and "${TMPDIR:-/tmp}" in body,
        "P2.9 repro script quotes paths and avoids Termux env")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TMPDIR": work}
    run = subprocess.run(["sh", cmd], env=env, capture_output=True, timeout=60)
    oline = [ln for ln in run.stdout.decode(errors="replace").splitlines()
             if ln.startswith("R %d " % tgt)]
    rec(run.returncode == 0 and oline and " 0 0 " in oline[0],
        "P1.5/P2.9 bundled repro executes and the dependency closed the path",
        (run.stdout[-200:] + run.stderr[-200:]).decode(errors="replace"))

    chunk0 = os.path.join(gs, "chunk_000.bin")
    dc = types.SimpleNamespace(cases=os.path.join(gs, "cases.json"),
                               chunk=chunk0, repro_dir=rsp, fastproot=a.fastproot,
                               probe=a.probe, reason="selftest chunk bundle")
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_dump_chunk(dc)
    cd = os.path.join(rsp, "chunk_chunk_000.bin_debian-trixie_seed7")
    rec(os.path.isfile(os.path.join(cd, "case.bin")) and
        open(os.path.join(cd, "case.bin"), "rb").read() == open(chunk0, "rb").read(),
        "P1.4 abnormal chunk frames are bundled verbatim")

    good = sum(1 for x in recs if x)
    print("SELFTEST %s %d/%d" % ("PASS" if good == len(recs) else "FAIL", good, len(recs)))
    return 0 if good == len(recs) else 1

def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)

    g = sp.add_parser("gen")
    g.add_argument("--seed", type=int, required=True)
    g.add_argument("--outdir", required=True)
    g.add_argument("--rootfs", required=True)
    g.add_argument("--root-name", required=True)
    g.add_argument("--hostout", required=True)
    g.add_argument("--home", required=True)
    g.add_argument("--generated", type=int, default=5000)
    g.set_defaults(fn=cmd_gen)

    c = sp.add_parser("check")
    c.add_argument("--cases", required=True)
    c.add_argument("--results", required=True)
    c.add_argument("--rootfs", required=True)
    c.add_argument("--fastproot", required=True)
    c.add_argument("--probe", required=True)
    c.add_argument("--repro-dir", required=True)
    c.add_argument("--partial", action="store_true")
    c.set_defaults(fn=check)

    s = sp.add_parser("snap")
    s.add_argument("--dir", required=True)
    s.add_argument("--exclude", action="append", default=[])
    s.set_defaults(fn=cmd_snap)

    e = sp.add_parser("extract-chunk")
    e.add_argument("--cases", required=True)
    e.add_argument("--chunk", required=True)
    e.add_argument("--outdir", required=True)
    e.set_defaults(fn=cmd_extract_chunk)

    rb = sp.add_parser("run-batch")
    rb.add_argument("--cases", required=True)
    rb.add_argument("--chunk", required=True)
    rb.add_argument("--timeout", type=float, default=5.0)
    rb.add_argument("--out", required=True)
    rb.add_argument("--status", required=True)
    rb.add_argument("--errlog", required=True)
    rb.add_argument("--cwd", required=True)
    rb.add_argument("argv", nargs=argparse.REMAINDER)
    rb.set_defaults(fn=run_batch)

    dr = sp.add_parser("dump-repro")
    dr.add_argument("--cases", required=True)
    dr.add_argument("--id", type=int, required=True)
    dr.add_argument("--repro-dir", required=True)
    dr.add_argument("--fastproot", required=True)
    dr.add_argument("--probe", required=True)
    dr.add_argument("--reason", required=True)
    dr.set_defaults(fn=cmd_dump_repro)

    dc = sp.add_parser("dump-chunk")
    dc.add_argument("--cases", required=True)
    dc.add_argument("--chunk", required=True)
    dc.add_argument("--repro-dir", required=True)
    dc.add_argument("--fastproot", required=True)
    dc.add_argument("--probe", required=True)
    dc.add_argument("--reason", required=True)
    dc.set_defaults(fn=cmd_dump_chunk)

    st = sp.add_parser("selftest")
    st.add_argument("--workdir", required=True)
    st.add_argument("--rootfs", required=True)
    st.add_argument("--fastproot", required=True)
    st.add_argument("--probe", required=True)
    st.add_argument("--hostout", required=True)
    st.add_argument("--repro-dir", required=True)
    st.set_defaults(fn=cmd_selftest)

    a = ap.parse_args()
    if a.cmd == "run-batch":
        if a.argv and a.argv[0] == "--":
            a.argv = a.argv[1:]
        return a.fn(a)
    r = a.fn(a)
    return r if isinstance(r, int) else 0


if __name__ == "__main__":
    sys.exit(main())
