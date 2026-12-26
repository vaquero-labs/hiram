#!/bin/sh
# Compatibility entry point for a checkout. Use the workspace installer.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
exec sh "$root/install.sh" "$@"
