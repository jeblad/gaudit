#!/bin/sh
# "clean" only if nothing leaked from the caller's environment and HOME is set.
if [ -z "$GAUDIT_TEST_LEAK" ] && [ -n "$HOME" ]; then echo "(env clean)"; else echo "(env leaked)"; fi
