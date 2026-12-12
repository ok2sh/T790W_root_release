#!/usr/bin/env python3
"""Recover the per-load Keymaster TA constants with the import oracle.

Prints shell assignments B=... C=... F=... on stdout. Progress goes to stderr.
The scan is read-only: each request is a bounded IMPORT_KEY that returns -44
unless the guessed stack byte matches.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RROOT = os.path.join(ROOT, "rroot.sh")
ORACLE = "/data/local/tmp/km_oracle"

PAD = "010000"            # sp+0xb5..0xb7
X20 = "0c03000000000000"  # saved request length 780 at sp+0xd0


class ScanError(Exception):
    pass


def run(command):
    p = subprocess.run([RROOT, command], capture_output=True, text=True, timeout=240)
    return p.stdout + p.stderr


def scan(target, known):
    out = run(f"{ORACLE} --send scan 0x{target:x} {known if known else '-'}")
    m = re.search(r"\[scan\] FOUND target=0x[0-9a-f]+ value=0x([0-9a-f]{2})", out)
    if not m:
        raise ScanError(f"scan at 0x{target:x} failed:\n{out[-1000:]}")
    return m.group(1)


def check_ta():
    out = run(f"{ORACLE} --send get-version")
    if not re.search(r"status=0", out) or not re.search(r"km=4\.0 ta=4\.533", out):
        raise ScanError("unexpected Keymaster TA; need KM 4.0 / TA 4.533:\n" + out[-1000:])


def check_canary(stored):
    found = ""
    for target in range(0xb8, 0xc0):
        found += scan(target, PAD + found)
    value = int.from_bytes(bytes.fromhex(found), "little")
    if value != stored:
        raise ScanError(f"TA canary changed (stored {stored:#x}, now {value:#x})")
    print("fresh", flush=True)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--check-canary":
        check_canary(int(sys.argv[2], 0))
        return

    check_ta()
    known = ""
    for target in range(0xb5, 0xd0):
        known += scan(target, known)
        print(f"\r0x{target:02x}=0x{known[-2:]}", end="", file=sys.stderr, flush=True)
    if known[: len(PAD)] != PAD:
        raise ScanError(f"unexpected pad bytes {known[:len(PAD)]}")
    if scan(0xd0, known) != "0c":
        raise ScanError("saved request length is not 780")

    tail = ""
    for target in range(0xd8, 0xf0):
        tail += scan(target, known + X20 + tail)
        print(f"\r0x{target:02x}=0x{tail[-2:]}", end="", file=sys.stderr, flush=True)
    print(file=sys.stderr)

    blob = bytes.fromhex(known + X20 + tail)

    def at(offset):
        return offset - 0xb5

    canary = int.from_bytes(blob[at(0xb8):at(0xc0)], "little")
    fp = int.from_bytes(blob[at(0xe0):at(0xe8)], "little")
    x30 = int.from_bytes(blob[at(0xe8):at(0xf0)], "little")
    base = x30 - 0x11d0

    if base & 0xfff or not (0x10000000 <= base < 0x80000000):
        raise ScanError(f"implausible TA base {base:#x}")
    if fp & 0xf or not (0x30000000 <= fp < 0x80000000):
        raise ScanError(f"implausible import frame pointer {fp:#x}")
    if canary == 0:
        raise ScanError("zero canary")

    print(f"B={base:#x}")
    print(f"C={canary:#x}")
    print(f"F={fp:#x}")


if __name__ == "__main__":
    try:
        main()
    except ScanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
