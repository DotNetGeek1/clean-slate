#!/usr/bin/env bash
# Tests storage-memory-result.sh on every combination of job results and answers.
# Run: bash scripts/storage-memory-result-test.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
failures=0
ran=0
passed=()

for changes in success failure cancelled skipped "" unknown; do
  for changed in true false "" True; do
    for run in success failure cancelled skipped "" unknown; do
      ran=$((ran + 1))
      if bash "$here/storage-memory-result.sh" "$changes" "$changed" "$run" > /dev/null 2>&1; then
        passed+=("$changes/$changed/$run")
      fi
    done
  done
done

expected="success/true/success success/false/skipped"
if [ "${passed[*]:-}" != "$expected" ]; then
  echo "FAIL: passing combinations are '${passed[*]:-}', expected '$expected'"
  failures=$((failures + 1))
fi
if bash "$here/storage-memory-result.sh" > /dev/null 2>&1; then
  echo "FAIL: it passes with no arguments"
  failures=$((failures + 1))
fi

[ "$failures" -eq 0 ] || exit 1
echo "storage-memory-result.sh: $ran combinations, only the two right ones pass"
