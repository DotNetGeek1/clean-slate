#!/usr/bin/env bash
# The verdict of the `storage-memory` check (.github/workflows/storage-memory.yml, #550, #719).
#
#   storage-memory-result.sh CHANGES_RESULT CHANGED RUN_RESULT
#
# The results of the jobs `storage-changes` and `storage-memory-run` (success, failure, cancelled or
# skipped; the second covers its whole matrix), and the first one's answer. It passes in two cases:
# storage changed and all runs succeeded, or nothing did and they were skipped. Every other
# combination fails, one this script does not know included.
#
# Test: scripts/storage-memory-result-test.sh.
set -euo pipefail

changes=${1:-}
changed=${2:-}
run=${3:-}

case "$changes/$changed/$run" in
  success/true/success)
    echo "storage-memory: PASS, storage changed and every memory run succeeded"
    ;;
  success/false/skipped)
    echo "storage-memory: PASS, nothing that counts as storage changed"
    ;;
  *)
    echo "storage-memory: FAIL, storage-changes='$changes' changed='$changed' storage-memory-run='$run'" >&2
    if [ "$changes/$changed" = success/true ]; then
      echo "Storage changed, so all three memory runs must succeed: read the run that did not." >&2
    fi
    exit 1
    ;;
esac
