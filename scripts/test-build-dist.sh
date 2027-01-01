#!/usr/bin/env bash
# Checks the interpreter pin (uddin-commit.sh, the workflows) and what build-dist.sh does for a release version, with
# stubs for cargo, rustc and install: nothing is compiled. Needs a linux/x86_64 host, as the build does.
set -euo pipefail
cd "$(dirname "$0")/.."
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
fail() { echo "test-build-dist.sh: $1" >&2; exit 1; }
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
unset WAFIO_IN_CONTAINER WAFIO_MUSL WAFIO_WORKSPACE_DIR WAFIO_BIN_PACKAGE WAFIO_BIN_NAME WAFIO_LIB_PACKAGE WAFIO_LIB_FILE \
  WAFIO_LIB_NAME WAFIO_UDDIN_COMMIT

for w in .github/workflows/ci.yml .github/workflows/codeql.yml; do
  [ "$(grep -cF 'ref: ${{ steps.uddin.outputs.ref }}' "$w")" = 1 ] || fail "$w does not check out the pinned interpreter"
done

# A copy of the build scripts, next to an interpreter checkout of its own.
mkdir -p "$tree/agent/scripts" "$tree/agent/crates" "$tree/bin" "$tree/uddin-lang-rs"
cp scripts/build-dist.sh scripts/uddin-commit.sh "$tree/agent/scripts/"
uddin=$tree/uddin-lang-rs
git -C "$uddin" init -q
touch "$uddin/Cargo.toml"
git -C "$uddin" add Cargo.toml
commit() {
  git -C "$uddin" -c user.name=test -c user.email=test@example.invalid commit -q --allow-empty -m "$1"
  git -C "$uddin" rev-parse HEAD
}
pinned=$(commit one)
echo "$pinned" >"$tree/agent/uddin-lang-rs.rev"

# expect STATUS OUTPUT: what uddin-commit.sh says about the checkout now.
expect() {
  local rc=0 out
  out=$("$tree/agent/scripts/uddin-commit.sh") || rc=$?
  [ "$rc $out" = "$1 $2" ] || fail "uddin-commit.sh: got '$rc $out', expected '$1 $2'"
}
expect 0 "$pinned"
: >"$uddin/new"
expect 1 "$pinned-dirty"
rm "$uddin/new"
other=$(commit two)
expect 1 "$other"
# A checkout is asked itself, whatever the variable says.
WAFIO_UDDIN_COMMIT=$pinned expect 1 "$other"
# A copy without .git takes the variable.
mv "$uddin/.git" "$tree/git"
expect 3 unknown
WAFIO_UDDIN_COMMIT=$pinned expect 0 "$pinned"
WAFIO_UDDIN_COMMIT=$pinned-dirty expect 1 "$pinned-dirty"
WAFIO_UDDIN_COMMIT=$other expect 1 "$other"
WAFIO_UDDIN_COMMIT=v0.1.0 expect 2 '' 2>/dev/null
mv "$tree/git" "$uddin/.git"

cat >"$tree/bin/cargo" <<'STUB'
#!/bin/sh
mkdir -p "$CARGO_TARGET_DIR/release"
: >"$CARGO_TARGET_DIR/release/wafio-waf-agent-open"
STUB
cat >"$tree/bin/rustc" <<'STUB'
#!/bin/sh
case $1 in -vV) echo 'commit-hash: 0' ;; *) echo /none ;; esac
STUB
cat >"$tree/bin/install" <<'STUB'
#!/bin/sh
for a; do src=$dst dst=$a; done
cp "$src" "$dst"
STUB
printf '#!/bin/sh\n' >"$tree/bin/objdump"
chmod +x "$tree"/bin/*
: >"$tree/notices.py"

build() {
  PATH=$tree/bin:$PATH WAFIO_VERSION=$1 WAFIO_NOTICES_SCRIPT=$tree/notices.py WAFIO_UDDIN_DIR=$uddin \
    WAFIO_DIST_DIR=$tree/dist WAFIO_DEBUG_DIR=$tree/debug CARGO_TARGET_DIR=$tree/target \
    "$tree/agent/scripts/build-dist.sh" >"$tree/log" 2>&1
}
built_from() { [ "$(cat "$tree/dist/UDDIN_COMMIT")" = "$1" ] || fail "UDDIN_COMMIT does not say $1"; }
stale=$tree/target/dist-baseline/stale
mkdir -p "${stale%/*}"
: >"$stale"

build dev || { cat "$tree/log"; fail 'a development build from another interpreter commit failed'; }
built_from "$other"
[ -e "$stale" ] || fail 'a development build emptied its target directory'
! build v0.0.0 || fail 'a release was built from another interpreter commit'
git -C "$uddin" checkout -q "$pinned"
build v0.0.0 || { cat "$tree/log"; fail 'a release build failed'; }
built_from "$pinned"
[ ! -e "$stale" ] || fail 'a release build reused its target directory'
# A copy without .git: a release only when the variable names the pinned commit.
mv "$uddin/.git" "$tree/git"
! build v0.0.0 || fail 'a release was built without knowing the interpreter commit'
! WAFIO_UDDIN_COMMIT=$other build v0.0.0 || fail 'a release was built from a copy of another interpreter commit'
WAFIO_UDDIN_COMMIT=$pinned build v0.0.0 || { cat "$tree/log"; fail 'a release build from a copy failed'; }
built_from "$pinned"
build dev || { cat "$tree/log"; fail 'a development build from a copy failed'; }
built_from unknown
echo 'build script: ok'
