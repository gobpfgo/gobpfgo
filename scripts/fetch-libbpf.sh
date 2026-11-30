#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-only
#
# Fetches the pinned libbpf source tree that the C-side builds use: the
# examples' BPF objects, the test fixtures and the oracle. The Go module
# build never needs it. The checkout is not part of the repository; it goes
# to third_party/libbpf, which .gitignore keeps out of git.
#
# Usage: fetch-libbpf.sh [DIR] [COMMIT]

set -eu

dir=${1:-third_party/libbpf}
commit=${2:-4f05fb027a08a8a66d03916cf6a68a91e2c720ea}

if [ -f "$dir/src/libbpf.c" ]; then
	if [ -d "$dir/.git" ]; then
		head=$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)
		if [ "$head" != "$commit" ]; then
			cat >&2 <<EOF
$dir is at ${head:-an unknown commit}, not the pinned $commit.
Remove it and run make deps again, or pass LIBBPF=/path/to/libbpf to the build.
EOF
			exit 1
		fi
	fi
	printf 'libbpf %s at %s\n' "$(printf '%s' "$commit" | cut -c1-12)" "$dir"
	exit 0
fi

if ! command -v git >/dev/null 2>&1; then
	echo "git is needed to fetch libbpf into $dir" >&2
	exit 1
fi

mkdir -p "$(dirname "$dir")"
git init -q "$dir"
git -C "$dir" remote add origin https://github.com/libbpf/libbpf.git
if ! git -C "$dir" fetch -q --depth 1 origin "$commit" 2>/dev/null; then
	# A server that refuses a fetch by object ID still serves the commit
	# from its refs; the full fetch is small.
	git -C "$dir" fetch -q origin
fi
git -C "$dir" checkout -q --detach "$commit"

if [ ! -f "$dir/src/libbpf.c" ] || [ ! -f "$dir/include/uapi/linux/bpf.h" ]; then
	echo "$dir does not look like a libbpf checkout" >&2
	exit 1
fi

printf 'libbpf %s at %s\n' "$(printf '%s' "$commit" | cut -c1-12)" "$dir"
