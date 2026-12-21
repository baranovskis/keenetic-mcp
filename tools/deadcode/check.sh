#!/bin/sh
# Fails when any function in our code is reachable from no command and no test, on any GOOS we
# build: a replaced thing is removed with its replacement, not left behind.
# Exceptions live in tools/deadcode/allow.txt, each with its reason.
set -eu
allow="$(dirname "$0")/allow.txt"
status=0
for os in ${LINT_GOOS:-linux windows darwin freebsd}; do
	echo ">> deadcode GOOS=$os"
	# Paths are made repository-relative with forward slashes, and line:column dropped, so the
	# allow list holds on every machine and survives edits above a listed function.
	# Run on its own first: in a pipeline its exit status would be lost, and a
	# deadcode that cannot load the packages would pass as "nothing dead".
	out=$(GOOS=$os deadcode -test ./...)
	dead=$(printf '%s\n' "$out" | sed -e 's#[\\]#/#g' -e 's#^.*keenetic-mcp/##' -e 's#:[0-9]*:[0-9]*:#:#' |
		grep -vxF -f "$allow" || true)
	if [ -n "$dead" ]; then
		echo "$dead"
		status=1
	fi
done
[ "$status" -eq 0 ] || { echo "remove the dead code above, or list it in $allow with why"; exit 1; }
