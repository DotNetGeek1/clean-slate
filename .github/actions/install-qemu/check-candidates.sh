#!/usr/bin/env bash
# Usage: check-candidates.sh PACKAGE...
#
# Run after `apt-get update`: exits 0 only if apt has an install candidate for every PACKAGE.
# Otherwise it prints the runner image and the apt sources and exits 1 with a message naming the
# likely cause (#737: some runners start with an empty ubuntu.sources, and `apt-get update` then
# exits 0 without the Ubuntu archive). Detection only: it changes no apt file and does not retry.
#
# auth.conf and auth.conf.d are never read, and the user:password@ part of a URI is redacted. A
# token elsewhere in a URI (its path or query) is printed as it is, so a self-hosted runner must
# not keep one in its apt sources. APT_ETC_DIR replaces /etc/apt in the printed files only, for
# check-candidates-test.sh.

# No -e: a failing diagnostic must not hide the message at the end.
set -uo pipefail

if [ $# -eq 0 ]; then
  echo "usage: check-candidates.sh PACKAGE..." >&2
  exit 2
fi

missing=()
for package in "$@"; do
  # apt prints no Candidate line for a name it does not know, and "(none)" for one it knows but
  # cannot install. A failing apt-cache counts as missing too.
  candidate=$(LC_ALL=C apt-cache policy "$package" | awk '$1 == "Candidate:" { print $2 }') || candidate=
  if [ -z "$candidate" ] || [ "$candidate" = "(none)" ]; then
    missing+=("$package")
  fi
done

if [ ${#missing[@]} -eq 0 ]; then
  echo "apt has an install candidate for: $*"
  exit 0
fi

# Everything up to the last @ of a URI goes, so a password holding / or @ is covered. The prefix
# keeps a line starting with :: from being read as a workflow command; the older ##[command] form
# is matched anywhere in a line, so it is broken up.
show() {
  sed -E 's#://[^[:space:]]*@#://REDACTED@#g; s/##\[/## [/g' | awk '{ print "  | " $0 }'
}

show_file() {
  if [ ! -f "$1" ]; then
    echo "$1: not present as a regular file"
    return
  fi
  echo "$1: $(stat -L -c %s "$1") bytes"
  if [ -r "$1" ]; then
    show < "$1"
  else
    echo "  (not readable by this user, contents not shown)"
  fi
}

etc=${APT_ETC_DIR:-/etc/apt}
echo "Runner image: ImageOS=${ImageOS:-unset} ImageVersion=${ImageVersion:-unset}"
echo "Package sources:"
show_file "$etc/sources.list"
shopt -s nullglob
listed=("$etc"/sources.list.d/*)
if [ ${#listed[@]} -eq 0 ]; then
  echo "$etc/sources.list.d: no files"
else
  for file in "${listed[@]}"; do
    show_file "$file"
  done
fi
if [ -e "$etc/apt-mirrors.txt" ]; then
  show_file "$etc/apt-mirrors.txt"
fi
echo "apt-cache policy $*:"
LC_ALL=C apt-cache policy "$@" 2>&1 | show

message="apt has no install candidate for: ${missing[*]}. Most likely this runner's apt sources do not include the Ubuntu archive (see the sources and their sizes above)"
# Gitea sets GITHUB_ACTIONS too, so it is told apart by GITEA_ACTIONS and gets a plain line.
if [ -n "${GITEA_ACTIONS:-}" ]; then
  echo "error: $message; https://github.com/actions/runner-images/issues/15501 is this fault on GitHub's runners. Check the runner's image, or re-run the job on another runner."
else
  echo "::error::$message, as in https://github.com/actions/runner-images/issues/15501 (actions/runner-images#15501). Re-running the job usually lands on a healthy runner."
fi
exit 1
