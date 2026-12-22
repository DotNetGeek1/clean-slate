#!/usr/bin/env bash
# Host test of check-candidates.sh with a stubbed apt-cache; needs no apt and no root.
# Run: bash .github/actions/install-qemu/check-candidates-test.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"

# OFFERED lists the packages with a candidate, NONE those apt knows but cannot install. Any other
# name gets no output, as from the real apt-cache.
cat > "$work/bin/apt-cache" <<'EOF'
#!/usr/bin/env bash
[ "$1" = policy ] || exit 64
shift
[ -z "${APT_CACHE_FAILS:-}" ] || exit 100
for package in "$@"; do
  case " ${OFFERED:-} " in
    *" $package "*) printf '%s:\n  Installed: (none)\n  Candidate: 1:10.2.1\n  Version table:\n' "$package" ;;
  esac
  case " ${NONE:-} " in
    *" $package "*) printf '%s:\n  Installed: (none)\n  Candidate: (none)\n  Version table:\n' "$package" ;;
  esac
done
EOF
# The check must not run apt-get (a retry) or sudo.
for tool in apt-get sudo; do
  printf '#!/usr/bin/env bash\necho "%s $*" >> "%s/forbidden"\n' "$tool" "$work" > "$work/bin/$tool"
done
chmod +x "$work"/bin/*

failures=0
fail() {
  echo "FAIL: $case_name: $1"
  echo "$out" | sed 's/^/    /'
  failures=$((failures + 1))
}
has() { case "$out" in *"$1"*) ;; *) fail "output lacks '$1'" ;; esac; }
lacks() { case "$out" in *"$1"*) fail "output has '$1'" ;; esac; }

# run NAME EXPECTED_STATUS [VAR=VALUE...]: runs the check for both packages into $out.
run() {
  case_name=$1
  local expected=$2 status=0
  shift 2
  out=$(env -u GITEA_ACTIONS PATH="$work/bin:$PATH" APT_ETC_DIR="$etc" \
    ImageOS=ubuntu26 ImageVersion=20261207.23.1 "$@" \
    bash "$here/check-candidates.sh" qemu-system-x86 ovmf 2>&1) || status=$?
  [ "$status" -eq "$expected" ] || fail "exit status $status, expected $expected"
  echo "ran: $case_name"
}

etc="$work/apt"
mkdir -p "$etc/sources.list.d" "$etc/auth.conf.d"
: > "$etc/sources.list.d/ubuntu.sources"
echo "deb [arch=amd64] https://packages.microsoft.com/ubuntu/26.04/prod resolute main" > "$etc/sources.list.d/microsoft-prod.list"
printf 'http://us-west-2.ec2.archive.ubuntu.com/ubuntu/\tpriority:1\n' > "$etc/apt-mirrors.txt"
echo "machine example.com login u password auth-conf-secret" | tee "$etc/auth.conf" > "$etc/auth.conf.d/x.conf"

run "both offered" 0 OFFERED="qemu-system-x86 ovmf"
[ "$out" = "apt has an install candidate for: qemu-system-x86 ovmf" ] || fail "unexpected output"

run "one missing" 1 OFFERED="qemu-system-x86"
has "::error::apt has no install candidate for: ovmf. "

run "both missing, empty ubuntu.sources" 1
has "::error::apt has no install candidate for: qemu-system-x86 ovmf. "
has "Most likely this runner's apt sources do not include the Ubuntu archive"
has "actions/runner-images#15501"
has "Re-running the job usually lands on a healthy runner"
has "ImageOS=ubuntu26 ImageVersion=20261207.23.1"
has "$etc/sources.list: not present"
has "$etc/sources.list.d/ubuntu.sources: 0 bytes"
has "| deb [arch=amd64] https://packages.microsoft.com/ubuntu/26.04/prod resolute main"
has "| http://us-west-2.ec2.archive.ubuntu.com/ubuntu/"
lacks "auth-conf-secret"

run "known but not installable" 1 OFFERED="ovmf" NONE="qemu-system-x86"
has "::error::apt has no install candidate for: qemu-system-x86. "
has "|   Candidate: (none)"

run "apt-cache fails" 1 APT_CACHE_FAILS=1
has "::error::apt has no install candidate for: qemu-system-x86 ovmf. "

run "Gitea gets a plain line" 1 GITEA_ACTIONS=true
has "error: apt has no install candidate for: qemu-system-x86 ovmf. "
lacks "::error::"

printf 'Types: deb\nURIs: https://alice-login:p/w@rd-secret@private.example/ubuntu\n' > "$etc/sources.list.d/private.sources"
echo "deb https://bare-token@private.example/debian stable main" > "$etc/sources.list"
printf '::add-mask::x\n# note ##[group]y\n' > "$etc/sources.list.d/command.list"
run "credentials are redacted" 1
has "| URIs: https://REDACTED@private.example/ubuntu"
has "| deb https://REDACTED@private.example/debian stable main"
has "| ::add-mask::x"
has "| # note ## [group]y"
lacks "##["
for secret in alice-login p/w rd-secret bare-token; do lacks "$secret"; done

# The line after every update must be exactly the check for both packages: a suffix such as
# `|| true`, or a dropped package, fails here.
case_name="the check follows every apt-get update"
wired() {
  local file=$1 expected=$2 line=$3 updates checks
  out=$(grep -vE '^ *#' "$root/$file" | grep -A1 -E 'apt-get update$' | sed 's/^ *//' || true)
  updates=$(grep -c 'apt-get update$' <<< "$out" || true)
  checks=$(grep -cxF -- "$line" <<< "$out" || true)
  if [ "$updates" -ne "$expected" ] || [ "$checks" -ne "$expected" ]; then
    fail "$file: $updates updates, $checks followed by exactly '$line', expected $expected"
  fi
}
wired .github/actions/install-qemu/action.yml 1 'bash "$GITHUB_ACTION_PATH/check-candidates.sh" $packages'
wired .gitea/workflows/build.yaml 2 'bash .github/actions/install-qemu/check-candidates.sh qemu-system-x86 ovmf'
echo "ran: $case_name"

case_name="no apt-get and no sudo"
out=$(cat "$work/forbidden" 2>/dev/null || true)
[ -z "$out" ] || fail "the check ran them"

[ "$failures" -eq 0 ] || { echo "$failures failures"; exit 1; }
echo "check-candidates.sh: all cases pass"
