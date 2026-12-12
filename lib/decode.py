#!/usr/bin/env python3
"""Print the DeviceInfo fields from a 4096-byte Keymaster read."""
import hashlib
import sys

path = sys.argv[1]
data = open(path, "rb").read()
if len(data) != 4096:
    sys.exit(f"{path}: expected 4096 bytes, got {len(data)}")
if data[:13] != b"ANDROID-BOOT!":
    sys.exit(f"{path}: missing ANDROID-BOOT! magic")


def u32(off):
    return int.from_bytes(data[off:off + 4], "little")


print(f"file={path}")
print(f"magic={data[:13].decode('ascii')}")
print(f"is_unlocked={data[0x0d]}")
print(f"is_unlock_critical={data[0x0e]}")
print(f"charger_screen={data[0x0f]}")
print(f"verity_mode={u32(0x90)}")
print(f"user_public_key_length={u32(0x94)}")
for i in range(32):
    value = int.from_bytes(data[0x898 + i * 8:0x8a0 + i * 8], "little")
    if value:
        print(f"rollback[{i}]={value:#x}")
print(f"sha256={hashlib.sha256(data).hexdigest()}")
