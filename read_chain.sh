#!/bin/sh
# Recover the TA constants and read the DeviceInfo, or verify it afterwards.
set -e

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$ROOT/lib/common.sh"

mode=${1:-read}

need_device
need_root
push_bins

case "$mode" in
read)
    echo "[*] leaking the per-load TA constants; this takes about a minute"
    python3 "$ROOT/lib/scan.py" > "$ROOT/state/chain.env"
    . "$ROOT/state/chain.env"
    echo "[*] base=$B canary=$C fp=$F"
    rroot "/data/local/tmp/km_chain --base $B --canary $C --fp $F read /data/local/tmp/deviceinfo.bin"
    rroot 'chmod 644 /data/local/tmp/deviceinfo.bin'
    $ADB pull /data/local/tmp/deviceinfo.bin "$ROOT/state/base.bin" >/dev/null
    python3 "$ROOT/lib/decode.py" "$ROOT/state/base.bin"
    echo "[*] baseline saved to state/base.bin"
    ;;
verify)
    if [ ! -f "$ROOT/state/chain.env" ]; then
        echo "run ./read_chain.sh read first" >&2
        exit 1
    fi
    . "$ROOT/state/chain.env"
    rroot "/data/local/tmp/km_chain --base $B --canary $C --fp $F read /data/local/tmp/verify.bin"
    rroot 'chmod 644 /data/local/tmp/verify.bin'
    $ADB pull /data/local/tmp/verify.bin "$ROOT/state/after.bin" >/dev/null
    python3 "$ROOT/lib/decode.py" "$ROOT/state/after.bin"
    ;;
*)
    echo "usage: $0 read|verify" >&2
    exit 2
    ;;
esac
