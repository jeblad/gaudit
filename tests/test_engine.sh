#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# The rule engine: the Private Files and Updates reports on fixed input give the
# expected lines, and rules that loop, allocate without end, touch files,
# evaluate code or do not even read give no report at all (exit 1).
# Usage: test_engine.sh <engine built with the test rules> <data dir>
set -u
engine=$1
data=$2
status=0

for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
    if ! "$engine" report core.private-files < "$data/private-files-$n.in" > out.$$ 2>/dev/null; then
        echo "private-files-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/private-files-$n.out"; then
        echo "private-files-$n: report differs:" >&2; diff "$data/private-files-$n.out" out.$$ >&2; status=1
    fi
done
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
    if ! "$engine" report core.updates < "$data/updates-$n.in" > out.$$ 2>/dev/null; then
        echo "updates-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/updates-$n.out"; then
        echo "updates-$n: report differs:" >&2; diff "$data/updates-$n.out" out.$$ >&2; status=1
    fi
done
for n in 1 2 3 4 5 6 7 8; do
    if ! "$engine" report core.cloud < "$data/cloud-$n.in" > out.$$ 2>/dev/null; then
        echo "cloud-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/cloud-$n.out"; then
        echo "cloud-$n: report differs:" >&2; diff "$data/cloud-$n.out" out.$$ >&2; status=1
    fi
done
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if ! "$engine" report core.firewall < "$data/firewall-$n.in" > out.$$ 2>/dev/null; then
        echo "firewall-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/firewall-$n.out"; then
        echo "firewall-$n: report differs:" >&2; diff "$data/firewall-$n.out" out.$$ >&2; status=1
    fi
done
for n in 1 2 3 4 5 6 7 8 9; do
    if ! "$engine" report core.flatpak < "$data/flatpak-$n.in" > out.$$ 2>/dev/null; then
        echo "flatpak-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/flatpak-$n.out"; then
        echo "flatpak-$n: report differs:" >&2; diff "$data/flatpak-$n.out" out.$$ >&2; status=1
    fi
done
for n in $(seq 1 12); do
    if ! "$engine" report core.antivirus < "$data/antivirus-$n.in" > out.$$ 2>/dev/null; then
        echo "antivirus-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/antivirus-$n.out"; then
        echo "antivirus-$n: report differs:" >&2; diff "$data/antivirus-$n.out" out.$$ >&2; status=1
    fi
done
for n in $(seq 1 37); do
    if ! "$engine" report core.backup < "$data/backup-$n.in" > out.$$ 2>/dev/null; then
        echo "backup-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/backup-$n.out"; then
        echo "backup-$n: report differs:" >&2; diff "$data/backup-$n.out" out.$$ >&2; status=1
    fi
done
for n in 1 2; do
    if ! "$engine" report core.file-sharing < "$data/file-sharing-$n.in" > out.$$ 2>/dev/null; then
        echo "file-sharing-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/file-sharing-$n.out"; then
        echo "file-sharing-$n: report differs:" >&2; diff "$data/file-sharing-$n.out" out.$$ >&2; status=1
    fi
done
for n in 1 2 3 4 5 6 7 8; do
    if ! "$engine" report core.appimage < "$data/appimage-$n.in" > out.$$ 2>/dev/null; then
        echo "appimage-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/appimage-$n.out"; then
        echo "appimage-$n: report differs:" >&2; diff "$data/appimage-$n.out" out.$$ >&2; status=1
    fi
done
for n in 1 2 3 4; do
    if ! "$engine" report core.snap < "$data/snap-$n.in" > out.$$ 2>/dev/null; then
        echo "snap-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/snap-$n.out"; then
        echo "snap-$n: report differs:" >&2; diff "$data/snap-$n.out" out.$$ >&2; status=1
    fi
done
for n in $(seq 1 17); do
    if ! "$engine" report core.shared-folder < "$data/shared-folder-$n.in" > out.$$ 2>/dev/null; then
        echo "shared-folder-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/shared-folder-$n.out"; then
        echo "shared-folder-$n: report differs:" >&2; diff "$data/shared-folder-$n.out" out.$$ >&2; status=1
    fi
done
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    if ! "$engine" report core.remote-access < "$data/remote-access-$n.in" > out.$$ 2>/dev/null; then
        echo "remote-access-$n: no report" >&2; status=1
    elif ! cmp -s out.$$ "$data/remote-access-$n.out"; then
        echo "remote-access-$n: report differs:" >&2; diff "$data/remote-access-$n.out" out.$$ >&2; status=1
    fi
done
rm -f out.$$

# Each must stop for its own reason, not by accident.
for case in loop:limit-exceeded alloc:limit-exceeded io:unbound-variable \
            eval:unbound-variable bad:read-error; do
    rule=${case%%:*}
    why=${case#*:}
    "$engine" report "$rule" < "$data/private-files-1.in" > out.$$ 2> err.$$
    code=$?
    if [ "$code" -ne 1 ] || [ -s out.$$ ] || ! grep -q "^$why" err.$$; then
        echo "rule $rule: exit $code, expected $why, got: $(head -c 200 err.$$)" >&2; status=1
    fi
done
rm -f out.$$ err.$$

# Once confined, the process itself can do none of it either.
if ! "$engine" selftest > out.$$ 2>&1; then
    echo "selftest:" >&2; cat out.$$ >&2; status=1
fi
rm -f out.$$

# The plugin id is a name, never a path.
for id in ../etc x/y .hidden ""; do
    if "$engine" report "$id" < /dev/null > /dev/null 2>&1 || [ $? -ne 2 ]; then
        echo "id '$id' was accepted" >&2; status=1
    fi
done
[ "$status" -eq 0 ] && echo "engine: all checks passed"
exit $status
