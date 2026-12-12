#!/bin/sh
# Run one command through the root watcher created by reroot.sh.
set -e

ADB=${ADB:-adb}

if [ $# -eq 0 ]; then
    echo "usage: $0 <command...>" >&2
    exit 2
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
{
    printf '%s\n' "$*"
    printf 'echo __ROOT_DONE__\n'
} > "$tmp"

$ADB push "$tmp" /data/local/tmp/cmd2.new >/dev/null 2>&1
$ADB shell 'rm -f /data/local/tmp/out2; mv /data/local/tmp/cmd2.new /data/local/tmp/cmd2'

i=0
while [ $i -lt 200 ]; do
    if $ADB shell 'grep -q __ROOT_DONE__ /data/local/tmp/out2' 2>/dev/null; then
        break
    fi
    sleep 0.2
    i=$((i + 1))
done

if ! $ADB shell 'test -f /data/local/tmp/out2'; then
    echo "no root watcher: run ./reroot.sh" >&2
    exit 1
fi
if ! $ADB shell 'grep -q __ROOT_DONE__ /data/local/tmp/out2'; then
    echo "timed out waiting for the root command" >&2
    $ADB shell 'cat /data/local/tmp/out2' >&2 || true
    exit 1
fi

$ADB shell 'sed "/__ROOT_DONE__/d" /data/local/tmp/out2'
