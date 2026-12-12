#!/bin/sh
# Flip is_unlocked (offset 0x0d) in the saved baseline.
set -e

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
base=${1:-$ROOT/state/base.bin}
out=${2:-$ROOT/state/unlock.bin}

if [ ! -f "$base" ]; then
    echo "missing $base; run ./read_chain.sh read first" >&2
    exit 1
fi

python3 - "$base" "$out" <<'PY'
import hashlib
import sys

src, dst = sys.argv[1], sys.argv[2]
data = bytearray(open(src, "rb").read())
if len(data) != 4096:
    sys.exit(f"{src}: expected 4096 bytes")
if data[:13] != b"ANDROID-BOOT!":
    sys.exit(f"{src}: missing ANDROID-BOOT! magic")
if data[0x0e] != 0:
    print("warning: is_unlock_critical is not 0", file=sys.stderr)
if data[0x0d] == 1:
    sys.exit("is_unlocked is already 1; nothing to do")
if data[0x0d] != 0:
    sys.exit(f"unexpected is_unlocked value {data[0x0d]}")

data[0x0d] = 1
open(dst, "wb").write(data)
print("0xd: 00 -> 01")
print(f"payload={dst}")
print(f"sha256={hashlib.sha256(data).hexdigest()}")
PY
