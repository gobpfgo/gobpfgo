#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-only
#
# Checks that the pinned libbpf commit in Makefile LIBBPF_COMMIT is the one
# every ported Go file header and every oracle fixture records. A file that
# names another commit has not been reviewed against the pin, and a fixture
# that does is a parity test measuring against a library the port no longer
# tracks; both are the drift this check exists to catch.
#
# Usage: check-pin.sh

set -eu

root=$(git rev-parse --show-toplevel)
cd "$root"

pin=$(sed -n 's/^LIBBPF_COMMIT ?=[[:space:]]*//p' Makefile | head -1)
if [ -z "$pin" ]; then
	echo "check-pin: no LIBBPF_COMMIT in Makefile" >&2
	exit 1
fi

status=0

# The Go file headers. A file with libbpf-commit is ported; one with
# gobpfgo-origin alone is original and names no commit.
while IFS= read -r f; do
	got=$(sed -n 's|^// libbpf-commit:[[:space:]]*||p' "$f" | head -1)
	if [ -n "$got" ] && [ "$got" != "$pin" ]; then
		echo "check-pin: $f names libbpf $got, the pin is $pin"
		status=1
	fi
done <<EOF
$(git ls-files '*.go')
EOF

# The oracle fixtures, one JSON object each with a libbpf_commit field.
for f in testdata/oracle/*.json; do
	got=$(sed -n 's/.*"libbpf_commit":[[:space:]]*"\([0-9a-f]*\)".*/\1/p' "$f" | head -1)
	if [ -n "$got" ] && [ "$got" != "$pin" ]; then
		echo "check-pin: $f records libbpf $got, the pin is $pin"
		status=1
	fi
done

if [ "$status" -eq 0 ]; then
	echo "check-pin: every header and fixture names $pin"
fi
exit "$status"
