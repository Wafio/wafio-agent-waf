#!/usr/bin/env bash
# Every gate of this repo, cheapest first. Run it on a Linux host that has cargo.
#
# The repo holds the agent without a detection engine, so its tests run with the engine that detects nothing or with the
# small fake of crates/engine-fake. What detection finds is tested in the engine repository, which has its own gate.
#
# WAFIO_CARGO_PROFILE (default conformance): the cargo profile of clippy and the tests. It is the release
#   profile without LTO, so the crates build in minutes instead of tens of minutes.
set -euo pipefail
cd "$(dirname "$0")/.."

profile=${WAFIO_CARGO_PROFILE:-conformance}

echo '== agent material'
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  scripts/check-ai.sh
else
  echo 'skipped: no .git here (run scripts/check-ai.sh in the checkout)'
fi

echo '== secrets'
command -v gitleaks >/dev/null || { echo 'gitleaks not installed (pinned to 8.30.1)' >&2; exit 1; }
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  gitleaks git --redact --exit-code 1 --config .gitleaks.toml .
else
  # A copy without .git: scan the tree. build/ can be a link, which gitleaks dir does not follow.
  gitleaks dir --redact --exit-code 1 --config .gitleaks.toml .
fi

echo '== build script'
# The gate runs on the commit of uddin-lang-rs.rev, the one CI checks out. A copy without .git cannot be asked.
rc=0
uddin=$(scripts/uddin-commit.sh) || rc=$?
echo "uddin-lang-rs: $uddin"
[ "$rc" = 0 ] || [ "$rc" = 3 ] || { echo 'not the commit of uddin-lang-rs.rev: check that one out, or change the file' >&2; exit 1; }
scripts/test-build-dist.sh

echo '== proto'
scripts/test-sync-proto.sh
scripts/sync-proto.sh --check

echo '== notices'
python3 scripts/test_gen_notices.py
python3 scripts/gen-notices.py -o /dev/null --spdx /dev/null

echo '== advisories'
# Asks OSV about the locked crates; offline it warns and passes (scripts/advisories.py).
python3 scripts/test_advisories.py
python3 scripts/advisories.py Cargo.lock

echo '== test certificates'
scripts/gen-test-certs.sh

echo '== fmt'
cargo fmt --all --check

# test-tls: the agent reads its key directory from WAFIO_TEST_TLS_DIR, which the tests of the binary need, as it cannot be
# made owned by the user the tests run as at the fixed path. test-cache-delay: the agent waits before it writes the bundle
# cache, for the test that signals it while a write is pending. test-response-cache: the agent keeps its response cache in
# WAFIO_TEST_CACHE_DIR, which the test of the binary needs as it cannot make the fixed directory. No release build enables any.
echo '== clippy'
cargo clippy --locked --workspace --all-targets --profile "$profile" --features wafio-waf-agent/test-tls,wafio-waf-agent/test-cache-delay,wafio-waf-agent/test-response-cache -- -D warnings

# The Pebble cases run in the step `acme`; a Pebble the caller's shell still points at (the README's by-hand flow leaves its variables)
# must not make this step run them against a Pebble that is down.
echo '== test'
env -u WAFIO_PEBBLE_DIRECTORY cargo test --locked --workspace --profile "$profile" --features wafio-waf-agent/test-tls,wafio-waf-agent/test-cache-delay,wafio-waf-agent/test-response-cache

# The agent against Pebble, the ACME test server (needs docker). test-acme-gate.sh checks the step on a host with no docker.
echo '== acme'
scripts/test-acme-gate.sh
scripts/acme-gate.sh
