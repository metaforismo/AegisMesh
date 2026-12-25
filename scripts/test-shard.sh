#!/usr/bin/env bash
# Run one part of a package's tests under the race detector, so that a package
# with many slow tests can be split over CI jobs.
#
#   scripts/test-shard.sh ./internal/console 1 3
#
# The names come from the compiled package and are dealt out in turn, so the
# parts together hold every test, example and fuzz seed exactly once.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 PACKAGE PART PARTS" >&2
  exit 2
fi
package=$1 part=$2 parts=$3
case "$part$parts" in *[!0-9]*) echo "PART and PARTS must be numbers" >&2; exit 2 ;; esac
if [ "$part" -lt 1 ] || [ "$part" -gt "$parts" ]; then
  echo "PART must be between 1 and PARTS" >&2
  exit 2
fi

listed=$(go test -race -list '^(Test|Example|Fuzz)' "$package")
names=$(printf '%s\n' "$listed" | grep -E '^(Test|Example|Fuzz)' || true)
mine=$(printf '%s\n' "$names" | awk -v part="$part" -v parts="$parts" 'NF && NR % parts == part - 1')
if [ -z "$mine" ]; then
  echo "no tests for part $part of $parts in $package" >&2
  exit 1
fi
echo "$package, part $part of $parts: $(printf '%s\n' "$mine" | wc -l | tr -d ' ') of $(printf '%s\n' "$names" | wc -l | tr -d ' ')"
if [ -n "${LIST_ONLY:-}" ]; then
  printf '%s\n' "$mine"
  exit 0
fi
go test -race -run "^($(printf '%s\n' "$mine" | paste -sd '|' -))\$" "$package"
