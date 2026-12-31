#!/usr/bin/env bash
# Tests storage-changed.sh in a small repository of its own.
# Run: bash scripts/storage-changed-test.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_CONFIG_GLOBAL="$work/config" GIT_CONFIG_NOSYSTEM=1
git config --global user.name test
git config --global user.email test@example.invalid
git config --global core.autocrlf false
# With renames on by default, as in git: the script must turn them off itself.
git config --global diff.renames true

git init -q "$work/repo"
cd "$work/repo"

failures=0
fail() {
  echo "FAIL: $1"
  sed 's/^/    /' "$work/err"
  failures=$((failures + 1))
}

# expect NAME true|false ARGS...: runs the script and requires exactly that one line.
expect() {
  local name=$1 want=$2 out status=0
  shift 2
  out=$(bash "$here/storage-changed.sh" "$@" 2> "$work/err") || status=$?
  [ "$status" -eq 0 ] || fail "$name: exit status $status"
  [ "$out" = "changed=$want" ] || fail "$name: said '$out', not changed=$want"
  echo "ran: $name"
}

put() {
  mkdir -p "$(dirname "$1")"
  printf '%s\n' "${2:-$1}" > "$1"
}

commit() {
  git add -A
  git commit -q --allow-empty -m "$1"
  git rev-parse HEAD
}

# A file long enough for git to see a move as a rename.
seq 1 200 > "$work/long"
mkdir -p store/src docs
cp "$work/long" store/src/engine.rs
cp "$work/long" docs/old.txt
put README.md
base=$(commit base)

# only NAME true|false FILE...: a change of these files alone, as a pull request and as a push.
only() {
  local name=$1 want=$2 head file
  shift 2
  git checkout -q --detach "$base"
  for file in "$@"; do put "$file" changed; done
  head=$(commit "$name")
  expect "$name (pull request)" "$want" pull_request "$base" "$head"
  expect "$name (push)" "$want" push "$base" "$head"
}

# One example of each kind that does not count.
only "documentation" false docs/DEVELOPMENT.md docs/design/a.png README.md store/NOTES.md
only "app and interface crates" false terminal/src/lib.rs ui/Cargo.toml examples/hello/src/main.rs net-service/src/lib.rs
only "Linux parts" false linux-abi/src/lib.rs rootfs/src/lib.rs fixtures/busybox/frozen/busybox
only "kernel files of other subsystems" false kernel/src/capability/display.rs kernel/src/service/net_bridge.rs kernel/src/service/linux_launch.rs
only "other milestones' self-tests" false kernel/src/selftest/m9_rootfs.rs kernel/src/selftest/m1_memory.rs
only "other lanes" false xtask/src/system_lane.rs xtask/src/m7_fixture.rs scripts/run-tests.sh scripts/run-tests.ps1

# One example of each kind that does.
only "the store" true store/src/engine.rs
only "a crate the service links" true network/src/lib.rs
only "the shared kernel" true kernel/src/limits.rs
only "the object path's app lookup" true kernel/src/service/net_app.rs
only "the file picker's sessions" true kernel/src/service/file_picker.rs
only "the gate's own self-test" true kernel/src/selftest/slatefs_service.rs
only "a storage self-test of M10" true kernel/src/selftest/m10_storage.rs
only "a self-test in the gate's kernels" true kernel/src/selftest/m3_entry.rs
only "a helper of the gate among other lanes" true xtask/src/system_shell.rs
only "the client library" true runtime/src/storage.rs
only "the build action" true .github/actions/build-userspace/action.yml
only "the workflow" true .github/workflows/storage-memory.yml
only "this script" true scripts/storage-changed.sh
only "the lock file" true Cargo.lock
only "a crate nobody listed" true new-crate/src/lib.rs
only "a name that only begins like a listed one" true docs-tool/src/lib.rs
only "one storage file among many others" true docs/a.txt terminal/a.rs block/src/lib.rs ui/a.rs
only "a name outside ASCII, not storage" false "docs/é.txt"

# Moves and removals.
git checkout -q --detach "$base"
git mv store/src/engine.rs docs/engine.rs
head=$(commit "moved out")
[ "$(git diff --name-only "$base" "$head")" = docs/engine.rs ] || { echo "the move is no rename"; exit 1; }
expect "a file moved out of storage" true pull_request "$base" "$head"
expect "a file moved out of storage (push)" true push "$base" "$head"
git checkout -q --detach "$base"
git mv docs/old.txt docs/new.txt
expect "a move inside the documentation" false pull_request "$base" "$(commit "moved docs")"
git checkout -q --detach "$base"
git rm -q store/src/engine.rs
expect "a storage file removed" true pull_request "$base" "$(commit removed)"
git checkout -q --detach "$base"
expect "an empty commit" false pull_request "$base" "$(commit empty)"

# main moved on in storage after the pull request branched: that is not the pull request's change.
git checkout -q --detach "$base"
put docs/mine.txt
head=$(commit "docs only")
git checkout -q --detach "$base"
put store/src/other.rs
main=$(commit "main moved")
expect "main moved in storage" false pull_request "$main" "$head"
# A push that takes a storage commit back changes storage.
expect "main set back" true push "$main" "$base"

# A pull request with only documentation, stacked on a storage branch and given main as its base
# before that branch has landed: against main the storage change counts, against its first base it
# does not, so the workflow must never ask with that one.
git checkout -q --detach "$base"
put store/src/stacked.rs
stack=$(commit "the storage branch")
put docs/on-top.txt
top=$(commit "docs on the storage branch")
expect "a stacked pull request against main" true pull_request "$base" "$top"
grep -qF 'store/src/stacked.rs' "$work/err" || fail "the storage branch's file was not named"
expect "a stacked pull request against its first base" false pull_request "$stack" "$top"

# A comparison that cannot be made.
missing=1111111111111111111111111111111111111111
expect "an unknown base" true pull_request "$missing" "$head"
expect "an unknown base (push)" true push "$missing" "$head"
expect "an unknown head" true pull_request "$base" "$missing"
expect "a new branch" true push 0000000000000000000000000000000000000000 "$head"
expect "no commits" true pull_request
expect "an empty base" true pull_request "" "$head"
expect "an option for a commit" true push --output=owned "$head"
expect "a name for a commit" true push HEAD "$head"
[ ! -e owned ] || fail "git took an option from the arguments"
git checkout -q --orphan unrelated
expect "no common history" true pull_request "$base" "$(commit unrelated)"
mkdir "$work/none"
cd "$work/none"
GIT_CEILING_DIRECTORIES="$work" expect "no repository" true pull_request "$base" "$head"
cd "$work/repo"

expect "a manual run" true workflow_dispatch
expect "an event nobody planned for" true merge_group "$base" "$head"
expect "no event" true

# What a pull request may name its files must not reach the log as a command. The tree is written
# as an object, because Windows cannot check such names out.
blob=$(echo x | git hash-object -w --stdin)
names=("::error::x ##[command]y" $'a\n::warning::z')
tree=$(printf "100644 blob $blob\t%s\0" "${names[@]}" | git mktree -z)
head=$(git commit-tree -p "$base" -m names "$tree")
from=$(git commit-tree -p "$base" -m nothing "$(git mktree < /dev/null)")
expect "hostile file names" true push "$from" "$head"
if grep -qE '^::|##\[' "$work/err"; then fail "a file name reached the log as a command"; fi
grep -qF '2 of 2 changed files' "$work/err" || fail "a name with a line break was split"

[ "$failures" -eq 0 ] || { echo "$failures failures"; exit 1; }
echo "storage-changed.sh: all cases pass"
