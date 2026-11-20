#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# The orchestrator passes every cloud command on to the plugin's mode:
# each is sent with arguments the mode refuses before it reads any home
# folder, so a command that did not get through (exit 2 and the usage)
# is told apart from one the mode refused itself.
orch="$1"
status=0
check() {
    want="$1"; shift
    out=$("$orch" "$@" 2>/dev/null); got=$?
    if [ "$got" -ne "$want" ]; then
        echo "cloud $*: exit $got, wanted $want" >&2; status=1
    fi
    printf '%s' "$out"
}
check 1 cloud plain -x >/dev/null
check 1 cloud names -x >/dev/null
out=$(check 0 cloud unit dropbox both dropbox Cloud en)
case "$out" in
    *'(result "refused")'*) ;;
    *) echo "cloud unit: not refused by the mode: $out" >&2; status=1 ;;
esac
out=$(check 0 cloud switch on ../x.service)
case "$out" in
    *'(result "refused")'*) ;;
    *) echo "cloud switch: not refused by the mode: $out" >&2; status=1 ;;
esac
check 2 cloud nothing-of-the-kind >/dev/null
[ "$status" -eq 0 ] && echo "orchestrator-cloud: all checks passed"
exit "$status"
