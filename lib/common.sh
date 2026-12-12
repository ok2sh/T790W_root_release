#!/bin/sh
# Shared helpers. The caller sets ROOT to the release directory.

ADB=${ADB:-adb}
STATE=${STATE:-$ROOT/state}
mkdir -p "$STATE"

rroot() {
    "$ROOT/rroot.sh" "$@"
}

need_device() {
    $ADB wait-for-device
}

need_root() {
    if ! "$ROOT/rroot.sh" id 2>/dev/null | grep -q 'uid=0'; then
        echo "root is not active; run ./reroot.sh first" >&2
        exit 1
    fi
}

push_bins() {
    for b in km_oracle km_chain; do
        $ADB push "$ROOT/bin/$b" /data/local/tmp/ >/dev/null || exit 1
        $ADB shell "chmod 755 /data/local/tmp/$b" >/dev/null || exit 1
    done
}
