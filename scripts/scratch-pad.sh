#!/usr/bin/env bash
#
# scratch-pad.sh — tiny "something random" script for the repo.
#
# Purpose: confirm that the repo tooling works and that a commit can be
# pushed back to GitHub. It prints a greeting, a random-ish number and a
# timestamp.
#
# Usage:
#   scripts/scratch-pad.sh           # prints one entry
#   scripts/scratch-pad.sh --times 5 # prints five entries
#
# The random part is intentionally cheap: the shell's own $RANDOM is fine
# for a repo this size, no awk or python needed.

set -u

times=1

while [ "$#" -gt 0 ]; do
	case "$1" in
		--times)
			times="${2:-1}"
			shift 2
			;;
		-h|--help)
			echo "Usage: $(basename "$0") [--times N]"
			echo "  --times N   Print N entries (default: 1)"
			exit 0
			;;
		*)
			echo "unknown option: $1" >&2
			echo "Usage: $(basename "$0") [--times N]" >&2
			exit 2
			;;
	esac
done

# Seed $RANDOM so the output varies per invocation.
RANDOM="$((RANDOM + 32767))"

printf 'hi\n'

for ((i = 0; i < times; i++)); do
	number=$((RANDOM % 100))
	printf 'random: %d\n' "$number"
done

date '+%Y-%m-%d %H:%M:%S %Z'