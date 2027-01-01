#!/usr/bin/env bash
# This repository is built and tested with the commit of uddin-lang-rs named in uddin-lang-rs.rev, which the workflows
# check out. Prints the commit of the checkout at $1 (default ../uddin-lang-rs), with -dirty for uncommitted changes.
# A copy without .git cannot be asked: WAFIO_UDDIN_COMMIT, set by whoever made the copy, says it then, in the same form.
# Exit 0: the pinned commit, clean. 1: something else. 2: WAFIO_UDDIN_COMMIT is no commit. 3: not known (prints unknown).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
pin=$(cat "$root/uddin-lang-rs.rev")
dir=${1:-$root/../uddin-lang-rs}
if [ -e "$dir/.git" ]; then
  head=$(git -C "$dir" rev-parse HEAD)
  dirty=$(git -C "$dir" status --porcelain)
  commit=$head${dirty:+-dirty}
elif [ -n "${WAFIO_UDDIN_COMMIT:-}" ]; then
  [[ $WAFIO_UDDIN_COMMIT =~ ^[0-9a-f]{40}(-dirty)?$ ]] || {
    echo "uddin-commit.sh: WAFIO_UDDIN_COMMIT is not a commit of 40 hex digits" >&2
    exit 2
  }
  commit=$WAFIO_UDDIN_COMMIT
else
  echo unknown
  exit 3
fi
echo "$commit"
[ "$commit" = "$pin" ]
