#!/usr/bin/env bash
# Says whether a pull request or a push changes anything the storage memory runs depend on
# (.github/workflows/storage-memory.yml, #550, #719).
#
#   storage-changed.sh pull_request MAIN HEAD   HEAD against its merge base with MAIN
#   storage-changed.sh push BEFORE AFTER        the two commits against each other
#   storage-changed.sh ANYTHING-ELSE            always changed (a manual run)
#
# MAIN is main's commit whatever the pull request's own base is: one stacked on a storage branch
# brings that branch's changes to main too, and is not looked at again when its base changes.
#
# Prints one line, `changed=true` or `changed=false`, for $GITHUB_OUTPUT; the reason goes to stderr.
# Everything counts as storage except the short list below, so a new crate or file counts until
# somebody decides that it does not. Any comparison that cannot be made counts as changed.
#
# Test: scripts/storage-changed-test.sh. xtask/tests/storage_memory_ci.rs checks the two lists
# against the crates and sources the runs are really built from.
set -uo pipefail

# What does not count. `*` also matches `/`. One quoted pattern a line: the xtask test reads them.
NOT_STORAGE=(
  # Documentation.
  "docs/*"
  "*.md"
  # Apps and interface crates. `graphics` and `network` are not here: the storage service links
  # both through `service-fixtures`. Every kernel embeds the network service, but the memory gate's
  # never start it.
  "compositor/*"
  "console/*"
  "cs/*"
  "desktop-shell/*"
  "documents/*"
  "examples/*"
  "file-picker/*"
  "hostile/*"
  "monitor/*"
  "net-probe/*"
  "net-service/*"
  "nsh/*"
  "playground/*"
  "programs/*"
  "raster/*"
  "settings/*"
  "terminal/*"
  "ui/*"
  # The Linux personality and its fixtures: the memory gate's kernels refuse to build with it.
  "linux-abi/*"
  "rootfs/*"
  "fixtures/*"
  # Kernel files for display, input, network, console and Linux only.
  "kernel/src/capability/display.rs"
  "kernel/src/capability/graphics.rs"
  "kernel/src/capability/input.rs"
  "kernel/src/capability/network.rs"
  "kernel/src/capability/console.rs"
  "kernel/src/service/net_*"
  "kernel/src/service/linux_launch.rs"
  "kernel/src/service/display_syscall.rs"
  "kernel/src/service/input_syscall.rs"
  "kernel/src/service/desktop_image.rs"
  # Other milestones' self-tests. M5 and M10 hold storage ones and count.
  "kernel/src/selftest/m1_*"
  "kernel/src/selftest/m2_*"
  "kernel/src/selftest/m3_*"
  "kernel/src/selftest/m4_*"
  "kernel/src/selftest/m6_*"
  "kernel/src/selftest/m7_*"
  "kernel/src/selftest/m8_*"
  "kernel/src/selftest/m9_*"
  # Other lanes, and the suite scripts, which do not start the memory runs.
  "xtask/src/m7_*"
  "xtask/src/m8_*"
  "xtask/src/m9_*"
  "xtask/src/system_*"
  "scripts/run-tests.ps1"
  "scripts/run-tests.sh"
)

# Files the patterns above cover that count all the same.
STORAGE_ANYWAY=(
  # Every object request asks it for the caller's app.
  "kernel/src/service/net_app.rs"
  # Compiled into the memory gate's kernels.
  "kernel/src/selftest/m2_timer.rs"
  "kernel/src/selftest/m3_entry.rs"
  # The hash of the gate's disks, and how it finds the kernel's lines in a transcript.
  "xtask/src/m8_fixture.rs"
  "xtask/src/system_shell.rs"
  # How the lane, whose guest runner the gate shares, starts the default image.
  "xtask/src/system_boot.rs"
)

counts() {
  local file=$1 pattern
  for pattern in "${STORAGE_ANYWAY[@]}"; do
    [[ $file == $pattern ]] && return 0
  done
  for pattern in "${NOT_STORAGE[@]}"; do
    [[ $file == $pattern ]] && return 1
  done
  return 0
}

answer() {
  echo "storage-changed: $2" >&2
  echo "changed=$1"
  exit 0
}

event=${1:-}
from=${2:-}
to=${3:-}

case "$event" in
  pull_request | push) ;;
  *) answer true "not a pull request or a push: the memory runs are wanted" ;;
esac

# Commit IDs only, so nothing else can reach git as an option or a revision expression.
for commit in "$from" "$to"; do
  [[ $commit =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || answer true "no commit to compare with"
done

if [ "$event" = pull_request ]; then
  from=$(git merge-base "$from" "$to") || answer true "no merge base: the comparison failed"
fi

# --no-renames: a file moved out of storage must still show where it was. A name git has to quote
# begins with a quote mark, matches no pattern and counts.
files=$(git -c core.quotePath=off diff --name-only --no-renames "$from" "$to" --) \
  || answer true "git diff failed: the comparison failed"

changed=()
total=0
while IFS= read -r file; do
  [ -n "$file" ] || continue
  total=$((total + 1))
  if counts "$file"; then changed+=("$file"); fi
done <<< "$files"

if [ "${#changed[@]}" -eq 0 ]; then
  answer false "none of the $total changed files counts as storage"
fi
echo "storage-changed: files that count as storage:" >&2
# File names come from the change: a runner obeys `##[command]` anywhere in a line, and `::command`
# only at its start.
printf '%s\n' "${changed[@]}" | sed -e 's/##\[/## [/g' -e 's/^/  | /' >&2
answer true "${#changed[@]} of $total changed files count as storage"
