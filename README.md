# wafio-agent-waf

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16868/badge)](https://www.bestpractices.dev/projects/16868) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Wafio/wafio-agent-waf/badge)](https://scorecard.dev/viewer/?uri=github.com/Wafio/wafio-agent-waf)

This repository is one part of [WAFio](https://github.com/Wafio/wafio). Start there to install WAFio, to see the releases, or to report a problem when you do not know which part it is in.

The open part of the Wafio WAF agent, written in Rust. It runs on a customer host as a reverse proxy in front of the
applications you protect, and takes its routes, upstreams and rules from the Wafio control plane over mTLS gRPC. It does everything
around detection: routing, body and path limits, rate limits, geo rules, bot checks, IP rules, custom rules, login protection,
upload scan, the challenge, WebSocket limits, the decision events and the control link.

What decides whether a request is an attack is the semantic detection engine, which is not in this repository. The agent asks it
through one small interface, the crate `wafio-engine-api`, and knows no engine by name. Built from this repository alone the agent has
an engine that detects nothing: it proxies, enforces everything else, and marks what it did not inspect (see "Without an engine").
The official agent, `wafio-waf-agent`, is this agent with the engine installed; the private repository wafio-semantic-engine builds it,
in two forms: with the engine linked in, or as this agent plus a library that it loads at start (see "The engine in a library").

## Place in the platform

| Repo | Contents |
|---|---|
| wafio-cp-backend | Go control plane, migrations, `shared/` module |
| wafio-cp-frontend | SvelteKit dashboard |
| **wafio-agent-waf (this repo)** | Rust WAF agent without its detection engine |
| wafio-semantic-engine | the detection engine, and the build of the official agent (private) |
| wafio-agent-host | Go host agent, BPF C |
| wafio-portal | wafio.cloud site and blog (SvelteKit), portal API (Go) (private) |
| uddin-lang-rs | Rust uddin interpreter |
| wafio-release | installers, release bundle layout, release and publish scripts (private) |
| wafio-docs | skills, role agents, specs, findings, plans, ops notes (private) |

The agent speaks the protocol defined in wafio-cp-backend (`shared/proto`). A copy of that `.proto` file is vendored in
`proto/`; see "Protocol file" below.

## Requirements

- Rust 1.95.0, pinned in `rust-toolchain.toml` with clippy and rustfmt; rustup installs it on first use. 1.95 is the
  highest `rust-version` among the locked dependencies, and the workspace `rust-version` in `Cargo.toml` says the same.
  Raise both together when a dependency needs more.
- A Linux host to build and test on. The agent uses `sd-notify` and Unix sockets, and the release builds are
  `linux/x86_64`.
- `docker` on the build host for `scripts/build-dist.sh --container`, which builds a release input; that host needs no Rust.
- `bash` for the scripts, `gitleaks` 8.30.1 for the gate, `go` only for `tools/core-gen`.
- A checkout of uddin-lang-rs next to this one (`../uddin-lang-rs`), at the commit in `uddin-lang-rs.rev`, which CI checks
  out and the gate expects. The agent runs script rules with its crate `uddin-waf`, which
  `Cargo.toml` takes by path for now. uddin-lang-rs has the tag v0.1.0; a git dependency on a tag replaces the path later.
- No `protoc`: the build compiles the proto file with `protox`.

## Build

```sh
cargo build --release -p wafio-waf-agent          # target/release/wafio-waf-agent-open
scripts/build-dist.sh --container                 # target/dist/: baseline binary, notices, SHA256SUMS, VERSION
scripts/build-dist.sh                             # the same on the host itself, with the host's glibc: development only
```

This repository builds the agent without an engine, and names the binary `wafio-waf-agent-open` (the files of `build-dist.sh` are
`wafio-waf-agent-open-linux-amd64-baseline` and so on), so that it cannot be taken for the official one. The official
`wafio-waf-agent` is built by the private repository wafio-semantic-engine: its `scripts/build-dist.sh` runs the script of this
repository over its own workspace, which adds the engine to the same crates. The flags, the help text and the version stamp are the
same in both. `--features` (a hidden flag) prints the version and the engine the agent would run with. The official binary prints
`engine: wafio-semantic-engine`, and wafio-release `scripts/release.sh` refuses a binary without that name. `wafio-waf-agent-open`
prints `engine: none`, unless a library loads at the path a start would use (see "The engine in a library").

`build-dist.sh` reads these variables so that the other repository can use it: `WAFIO_WORKSPACE_DIR` (the checkout whose Cargo workspace is
built), `WAFIO_BIN_PACKAGE`, `WAFIO_BIN_NAME` and `WAFIO_NOTICES_SCRIPT`. A container build mounts that checkout at `/src` and this one
at `/wafio-agent-waf`, next to each other as they are on the host.

The files that ship are stripped by the script, not by cargo, and the build maps the directories it compiled in to short tokens
(`--remap-path-prefix`: the workspace `w`, this checkout `o`, the cargo home `c`, the toolchain and the standard library `t`,
uddin-lang-rs `u`), so panic locations and `file!()` strings name no build host directory. When the workspace is another checkout, each of
its `crates/*/src` source files becomes `p001`, `p002` and so on in sorted order, so its file names are not in the binary either.
A library built through `WAFIO_LIB_PACKAGE` also leaves an unstripped copy with line tables in `WAFIO_DEBUG_DIR` (default `~/wr/debug`
on the build host, never the output directory), named by its build id, with a `.paths` file that maps the tokens back. The header of
`build-dist.sh` shows how to resolve an address and a panic location with them.

`build-dist.sh` must run on a linux/x86_64 host (`WAFIO_VERSION=v2.0.0 scripts/build-dist.sh --container`).
`WAFIO_VERSION` (default `dev`) is stamped into the agent and sent to the control plane in its Hello message. It builds
the baseline binary (any x86-64 CPU), which is the one a release ships; `scripts/build-dist.sh --container baseline v3` adds an
x86-64-v3 binary that needs AVX2 and dies with SIGILL on an older CPU. Next to the binaries it writes
`NOTICES.txt` (`scripts/gen-notices.py`: the crates the agent links, from `cargo metadata` and the licence files in the
crate sources; the crates it links from other repositories (uddin-lang-rs), the code adapted from other projects, the
copyright lines found only in source headers and the runtime data the agent downloads, from `scripts/notices/`),
`SBOM.spdx.json` (the same crates as SPDX JSON, made by `gen-notices.py --spdx` from the build's own dependency tree, so it holds
no dev-dependency and no build tool), `SHA256SUMS` of the binaries it built, `VERSION` with the stamped version and
`UDDIN_COMMIT` with the interpreter commit. A version other than `dev` is compiled into emptied target directories and is built
only when the interpreter is known to be at the pinned commit with no uncommitted change. A copy of uddin-lang-rs without `.git`
cannot be asked: whoever copies it sets `WAFIO_UDDIN_COMMIT` to the commit, with `-dirty` after it for uncommitted changes. They go
to `target/dist/` of the checkout, not to `build/`, which on a shared build host can be a link to a directory several checkouts
use; `WAFIO_DIST_DIR` overrides it. Release builds do not run on a host that serves downloads.

`--container` runs the same script inside the AlmaLinux 8 image `quay.io/pypa/manylinux_2_28_x86_64` (glibc 2.28,
gcc 14), pinned by digest in `build-dist.sh`. The checkout is mounted read-only, rustup installs the Rust version of
`rust-toolchain.toml` into `WAFIO_CACHE_DIR` (default `~/.cache/wafio-dist`, which also keeps the downloaded crates), and
the objects go to `<target>/container`, apart from a host build. The binary therefore names glibc 2.28 at most and
starts on any distribution with glibc 2.28 or newer, where a build on Ubuntu 24.04 names glibc 2.39. `WAFIO_DOCKER_ARGS`
adds docker options on a shared host (`--cpuset-cpus 10,11,12 --cpus 3 --memory 8g`), and `CARGO_BUILD_JOBS` caps the jobs.
Two builds of the same source are not byte for byte equal: `const-random`, which `ahash` uses, draws random constants when it is compiled.

`--musl` builds a fully static binary instead (static-pie, no glibc, no loader) in the pinned image `rust:1.95.0-alpine3.23`,
into `target/dist-musl` as `wafio-waf-agent-open-linux-amd64-baseline-musl`. It is an option, not what a release ships. What
differs from a glibc build: names are resolved by musl's own resolver, which has no NSS and applies the search domains of
`resolv.conf` only to names with fewer dots than `ndots` (with the default `ndots:1`, the upstream `http://app.sub` does not
find `app.sub.corp.example` from `search corp.example`, where glibc does); and `scripts/gen-notices.py` does not yet add the
notices of musl and libunwind that a static binary carries. (`wafio-allocs`, a tool of the engine repository, does not build
either, because it calls glibc's `backtrace`.)

## Test

```sh
scripts/ci-local.sh
```

In order: agent-material check (`scripts/check-ai.sh`), secret scan (`gitleaks`), proto copy check
(`scripts/test-sync-proto.sh`, then `scripts/sync-proto.sh --check`), notices (`scripts/gen-notices.py`), advisories, the test certificates,
`cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets --features wafio-waf-agent/test-tls,wafio-waf-agent/test-cache-delay,wafio-waf-agent/test-response-cache -- -D warnings`,
`cargo test --locked --workspace --features wafio-waf-agent/test-tls,wafio-waf-agent/test-cache-delay,wafio-waf-agent/test-response-cache` and the certificate orders against Pebble (below). In a copy of the tree without `.git` the gate skips the agent-material check
and scans the files for secrets instead of the history; run `scripts/check-ai.sh` in the checkout then.

The feature `test-tls` of `wafio-waf-agent` lets `WAFIO_TEST_TLS_DIR` name the key directory, so that the tests of the binary can use a
directory that the user they run as owns (the fixed path needs the user of the unit); `tests/tls_bundle.rs` and `tests/control_plane.rs`
are built only with it. No release build enables it.

The feature `test-good-bot-sources`, which `test-tls` turns on, lets `WAFIO_TEST_GOODBOT_SOURCES` name the sources of the good-bot
ranges, so that the tests of the binary do not call the real ones. No release build enables it.

The feature `test-response-cache` lets `WAFIO_TEST_CACHE_DIR` name the response cache directory, for the same reason (the fixed
`/var/cache/wafio-waf` belongs to the user of the unit); `tests/control_plane.rs` and `tests/cache_perf.rs` are built only with it. No
release build enables it. `cache_perf` is a measurement and is ignored by default: it runs the agent binary behind a load generator with the cache
off, with copies from memory and with copies from disk, and prints the rate, the CPU the agent spends on a request, the latency and the
requests the upstream saw (`cargo test --profile conformance --features wafio-waf-agent/test-tls,wafio-waf-agent/test-response-cache -p wafio-waf-agent
--test cache_perf -- --ignored --nocapture`; the variables are named at the top of the file).

The feature `test-cache-delay` makes the agent wait `WAFIO_TEST_CACHE_WRITE_DELAY_MS` milliseconds before it writes the bundle
cache, so that the last tests of `tests/control_plane.rs` can signal an agent while a write is pending; those tests are built
only with it, and no release build enables it.

The feature `test-owner` lets the agent load an engine library that the user it runs as owns, for tests that cannot be root; no
release build enables it.

Pebble is the ACME test server of Let's Encrypt. The tests of `tests/tls_bundle.rs` named `pebble_*` have the real binary order
certificates from it, with a fake control plane. They cover TLS-ALPN-01 and HTTP-01 (on the redirect listener, and on the HTTPS listener
behind something that sends port 80 to HTTPS), the renewal of a two minute certificate while a connection is open, a failed order and its
next attempt, a new request id, an agent killed in the middle of an order, a reload in the middle of one, and a new request id after an
issue when Pebble gives the valid authorization back, which finalizes with no challenge. Without `WAFIO_PEBBLE_DIRECTORY` they print that
they are skipped, so a plain `cargo test` needs no docker.

`eval "$(scripts/pebble.sh up)"` starts Pebble and its DNS server in two containers pinned by digest (docker is needed; the header of the
script lists what it sets) and sets `WAFIO_PEBBLE_DIRECTORY`. Several runs can be up at once. The ports Pebble connects to for a validation
are free ports of the run, which the test's agent, or a relay in front of it, listens on. A test knows which Pebble it has from
`WAFIO_PEBBLE_VA_NOSLEEP`, `WAFIO_PEBBLE_VA_SLEEPTIME` and `WAFIO_PEBBLE_AUTHZREUSE`, the values `up` started Pebble with (the
`PEBBLE_*` variables of the same name, defaults `1`, none and `0`). Most cases want the defaults. The case that needs `PEBBLE_AUTHZREUSE=100`
has a name that starts with `pebble_reuse_`, and stops with a message when it runs against another Pebble. A case that needs a setting of
its own gets a name prefix of its own and a second `up` in `scripts/acme-gate.sh`.

The gate ends with the step `acme` (`scripts/acme-gate.sh`): it starts a Pebble, runs the cases against it, and starts another with
`PEBBLE_AUTHZREUSE=100` for the `pebble_reuse_` cases. It takes about four minutes, holds the first run to 900 seconds and the second to 300,
and takes every Pebble it started down however it ends, a `kill` included. A gate that is killed with `kill -9` cannot, so the next
`scripts/pebble.sh up` takes down the Pebble of a caller that is gone (the step names itself as the owner with `WAFIO_PEBBLE_OWNER`).
`WAFIO_SKIP_ACME=1` skips the step and prints `acme: skipped`, and where docker is missing or cannot be used the step is skipped with a
line that says so. Neither is allowed in the private gate, which `WAFIO_TARGET=private` marks: there the step fails, so a green private gate always has the Pebble cases behind it. The step prints which
gate it saw. `scripts/test-acme-gate.sh` checks all this with a PATH that has no docker and with stubs for the rest, at the start of the
step. By hand, after `scripts/gen-test-certs.sh`:

```sh
eval "$(scripts/pebble.sh up)"
cargo test -p wafio-waf-agent --features test-tls --test tls_bundle pebble_ -- --test-threads=1 --skip pebble_reuse_
scripts/pebble.sh down
```

The gate needs nothing from the private repository. The loader's file checks are tested here (`crates/engine-loader`) and the
encodings with random and damaged buffers of a fixed seed (`crates/engine-abi/tests`); loading a real library, the failure cases that need
one (another interface version, a failing init, a panic in a scan) and the comparison of the two forms are tested in wafio-semantic-engine. The tests run with the engine that detects nothing, or with
`crates/engine-fake`, which takes the text `wafio-test-sql` for an SQL injection and `wafio-test-xss` for a cross-site
scripting attempt: enough to drive verdicts, modes, log-only engines, decision events and WebSocket closes. What real
detection finds, and the regression snapshot of its verdicts, are tested in wafio-semantic-engine.

The test certificates and keys in `crates/control/tests/fixtures` are not in git. `scripts/gen-test-certs.sh` makes
a set with openssl (an authority, a server certificate for localhost and two client certificates), and `ci-local.sh`
runs it when a file is missing. The control-plane link tests and the agent integration tests need them; run the
script once before `cargo test` by hand.

The rules documents the reader of `engine-rules` is replayed against (`rules_golden`) and the bundle scenarios
(`crates/waf-agent/tests/fixtures/bundle_golden.jsonl`) hold no verdict of an engine. `bundle_golden` is rewritten with
`WAFIO_WRITE_SNAPSHOT=1 cargo test -p wafio-waf-agent --test bundle_golden`; the other golden data is written by
`scripts/make-snapshot.sh` of wafio-semantic-engine.

Tests that compare against the control plane's Go code through a dump skip when the variable of their dump is unset:
`geo_differential` (`GODUMP_GEO`, the databases in `GEO_DB_DIR`), `net_differential` (`WAFIO_GONET_ORACLE`),
`pattern_differential` (`WAFIO_REGEXP_ORACLE`) and the websocket rules check of `wafio-domain` (`GODUMP_WS`). Go tests in
wafio-cp-backend (`shared/geo`, `internal/engine`, `internal/domain`) write the dumps, each when its `*_OUT` variable names a file.
The script replay (`crates/waf-agent/tests/script_rules.rs`) runs the recorded cases of `build/regression/script-golden.jsonl`
(`WAFIO_SCRIPT_GOLDEN` names another file) through the agent's runner, and skips when the file is missing. The file is not in git:
`scripts/make-snapshot.sh` of wafio-semantic-engine writes it, with the results of this runner, from recorded script cases.

The black-box suites that start an agent binary and drive it over HTTP and gRPC live in wafio-cp-backend
(`internal/conformance/blackbox`). They take the binary from `WAFIO_AGENT_BIN`, so they run against this agent too.

`WAFIO_CARGO_PROFILE` (default `conformance`, the release profile without LTO) picks the profile of clippy and the tests.

## Hello features

The agent reports in `Hello.features`: `script_rules` (it runs script rules in its own process), `maintenance_mode` (it
serves the maintenance page, see below), `edge_redirects`, `edge_compression`, `edge_static_files` and `edge_cache` (it applies the
main host name and the path prefix of an app, compresses its answers, serves files from a folder and keeps copies of answers, and
reports them in `EdgeStatus`, see "Main host name and path prefix", "Compression", "Static files" and "Response cache"; a build
sends `edge_cache` even when its cache directory cannot be used, because the control plane reads a missing feature as an agent that
is too old and the refusal reaches it through `EdgeStatus`), `path_upstreams` (it sends some paths of an app to a backend of their
own, see "Backends by path"), `body_spool` (it writes long request bodies to files and keeps those of an app with
`proxy_config.body_spool: false` in memory), `fingerprint_headers` (it takes
`proxy_config.fingerprint_headers_any_peer`, see "Client headers and the challenge"), `crawler_addresses` (it takes
`proxy_config.verify_crawler_addresses`), `rule_long_text` (a regex of a custom rule reads a request head or field past the
request's regex budget), `bot_score` (the engine gives each request a bot score, see "Bot score"), `tls_certificates` (it takes `CertificateInstall` and sends `CertificateStatus`, see
"HTTPS from the agent") and, only when no engine is installed, `no_semantic_engine`. The official agent never sends the last
one. `tls_certificates` goes in every Hello of an agent that could use its key directory at start; without one the start logs a
warning that names the directory and the cause, the feature is left out, and the `tls` objects of the bundles are ignored. The
control plane ignores names it does not know.

## Maintenance mode

An app whose bundle entry carries a `maintenance` object with `enabled: true` answers every request itself with status 503, before
any other step: no inspection, no challenge, no upstream contact, and it is not recorded as a decision. This holds for every
method, for a WebSocket handshake (refused, nothing is upgraded), for HEAD (headers only) and in monitor mode.

The answer is decided from the request head. The body is not read into memory and not forwarded, so an upload over the body limit
gets 503, not 413, and `Expect: 100-continue` gets the final 503 with no `100 Continue` first. Only the bytes that arrived with the
head, at most the header buffer, are held. A request with no body or with `Content-Length: 0` keeps its connection, and the next
pipelined request is served. A request with a body (`Content-Length` above 0, chunked, or `Expect: 100-continue`) gets
`Connection: close`: the agent writes the answer, closes its side and drains at most 256 KiB or one second of what the client still
sends, so the client can read the answer. Requests pipelined behind such a body are dropped; the client may retry them. Draining an
unknown body to keep the connection would buy nothing during maintenance.

- `allow_ips`: IP addresses or CIDR ranges. A request from one of them, judged by the client IP after trusted-proxy handling, gets
  the site and runs the full normal pipeline.
- `allow_paths`: a request whose decoded, dot-resolved path (the path the upstream receives) equals an entry, lies below it
  (`/healthz` covers `/healthz/x`, not `/healthzx`), or starts with an entry that ends in `/` gets the site. The match is
  case-sensitive. A path that holds `;` must also match with the path parameters removed from it and from the entries,
  because servlet containers route `/healthz/..;/admin` to `/admin`. An entry of `/` lets every path through.
- The format follows the `Accept` header: `text/html` gets HTML, else `json` gets JSON, else `xml` gets XML, else HTML. Only the
  HTML page can be replaced (`custom_html`). `{{WAFIO_MESSAGE}}` is the message, or a default text, escaped for the format.
  `{{WAFIO_END_TIME}}` is the expected end as `YYYY-MM-DDTHH:MM:SSZ` while it lies ahead, else empty. The bodies are built once when
  the bundle is applied (HTML, JSON and XML, each with the end time shown and hidden), so a request only picks one and copies it.
  Each `{{WAFIO_MESSAGE}}` in a custom page becomes the escaped message (up to 2,500 bytes for 500 characters), so a 64 KiB page that
  repeats it thousands of times makes a body of up to about 10 MB, held twice while an end time is set and copied for every answer.
- While the end time lies ahead the answer carries `Retry-After`, counted per request from the clock. A past end time counts as no end
  time. The agent never ends maintenance by itself: the control plane has to send a bundle without the object.
- Every answer carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Vary: Origin`.

### Open connections

Turning maintenance on, or changing `allow_ips` or `allow_paths`, ends what is already open for the clients that are not allowed
(judged by the client and path of the original request). Other apps on the agent are not touched. Turning it off does nothing to
connections.

- A WebSocket session gets a close frame with code 1001 and the reason `Maintenance` on both sides, then both connections are cut
  without waiting for the peers' replies. A close frame that cannot be written within two seconds, or that would follow a message
  the relay was still writing to that side, is left out, and that side sees only the connection close. A session of an allowed
  client or path keeps running, until a change of the lists takes that permission away.
- A streamed response with `Content-Type: text/event-stream` ends the same way for a client that is not allowed: the closing chunk
  `0\r\n\r\n` when the response is chunked, then the connection closes, and the upstream connection is dropped, not reused. An
  event stream is open-ended, like a session, and would keep the backend busy through the whole maintenance window.
- Every other streamed body (a chunked download, an export, a streamed API answer) finishes. It is a request that started before
  maintenance; cutting it hands the visitor a broken file, and the upstream timeout already ends a stalled one. Answers with a
  `Content-Length` of at most 8 MiB (or the app's cache `max_object_bytes`, when larger), and FastCGI replies of that size, are read
  whole before they are sent and are not affected; a longer one is streamed and finishes like the others. A request that is still waiting for its answer (a long
  poll, for example) gets it, within the app's upstream timeout.
- When the listener stops, which a reload (SIGUSR2) and a shutdown do and removing the app from the bundle does, every open WebSocket
  session gets close 1001 with the reason `Going away`. After a reload the old process never learns of a later bundle, so it closes
  its sessions at once; clients reconnect to the successor, which holds the current bundle and answers the handshake with 503 while
  maintenance is on. Without this the 30 second drain would have cut them with no close frame. Event streams are not ended when the
  listener stops: after a reload the old process keeps them until they end or the drain cuts them, and maintenance turned on in
  that window does not reach them, since the old process receives no bundle after the handover. Ending every event stream at every
  reload would cut streamed answers (an API that answers with `text/event-stream`) that finish within the drain.

### Browser apps on another origin

The 503 carries CORS headers, so a browser app can read it instead of seeing a network error. Only the maintenance answer does;
requests that bypass maintenance and apps that are not in maintenance are untouched.

- A valid `Origin` (`null`, or `scheme://host[:port]`, printable ASCII, no comma, at most 256 bytes, exactly one `Origin` line) is
  reflected in `Access-Control-Allow-Origin`, with `Access-Control-Allow-Credentials: true` and `Access-Control-Expose-Headers:
  Retry-After`. The body is public text (the message and the end time), no cookie is set and no upstream data is involved, so reading
  it with credentials from any origin leaks nothing.
- A preflight (`OPTIONS` with a valid `Origin` and an `Access-Control-Request-Method` that is a token of at most 32 bytes) gets 204 with
  no body: the origin, the requested method, the requested headers when they are header names separated by commas (spaces around them
  allowed) within 1024 bytes, `Access-Control-Max-Age: 0`, `Cache-Control: no-store` and `Vary` for the three request headers. It carries no
  `Access-Control-Allow-Credentials`, and it is counted like any other maintenance answer. The agent cannot link a preflight to the
  request after it, and maintenance may end in between: an approval that allowed credentials, or stayed in the browser's cache, would let
  a page on another site send a credentialed request that needs a preflight into the upstream. The remaining limit: such a request still
  fails in the browser during maintenance. Without credentials the approval can still let one request through to the upstream when
  maintenance ends between the preflight and that request. It carries no cookie and no HTTP authentication, so it can do nothing a
  direct request from anywhere could not, except come from the visitor's address. No `Access-Control-Allow-Private-Network` is sent.

The agent ignores keys it does not know, drops an entry it cannot read (an end time that is not exactly `YYYY-MM-DDTHH:MM:SSZ`,
an address that is not an IP or CIDR range, a path that does not start with `/`) with one log line each, and never fails the app over
them. The counter `wafio_waf_maintenance_responses_total` counts the answers, preflights included.

The agent accepts control messages of at most 4 MiB, a bundle included (tonic's limit, set explicitly). The control plane keeps a bundle
under it; a larger one would end the stream and the agent would keep its last bundle.

A dial to the control plane gives the TCP connect, the TLS handshake and the answer to the stream 60 seconds each. A control
plane that takes the connection and then says nothing is given up after that and dialled again.

With `HTTPS_PROXY` set, and no `NO_PROXY` entry for the control plane, the dial goes through the proxy with `CONNECT`. A proxy
given as `https://` is spoken to over TLS, checked against the platform's root certificates, and a certificate that is not
trusted ends the dial. For a proxy with a certificate of an authority of your own, add that authority to the system's
certificate store. `SSL_CERT_FILE` does not add to the store: it replaces it, for the agent's downloads too, so a file named
there has to hold the public authorities as well. Many addresses say `https://` for a proxy that speaks plain HTTP: when the
answer to the TLS handshake is not TLS, the connection is closed or nothing comes for 15 seconds, the agent goes on in plain
HTTP and logs one warning, unless the address has a user name and password. With them it does not, so they do not cross the
network in clear, and the dial fails with the same advice: write such a proxy as `http://`. A proxy URL without a port means
port 443, whatever its scheme, and SOCKS is not used for this link. The agent's downloads and certificate orders have no such
way back: through a plain proxy written as `https://` they fail, and the error says to write `http://`.

## Request targets, `Host` and trailers

- A target that starts with `/` is a path, whatever follows. An absolute URL needs a scheme and a host, and the application
  gets that host as `Host`. Rules on the header read that host, and the engines scan the header as written.
- A user name in the target (`http://user@host/`) and an `@` in `Host` are answered 400.
- An HTTP/1.0 request without a `Host` goes to an HTTP application under the address of the upstream. `OPTIONS *` goes to it
  as written.
- The trailer lines of a chunked body are analysed and recorded in events, and no application gets them. What rules read of
  them is under [What custom rules read of a body](#what-custom-rules-read-of-a-body).

## WebSocket frames

A binary frame that is not text is scanned by its runs of printable text. A run with line breaks is scanned whole and then
line by line. Runs past the app's text size limit, or past an engine's own limit, are not scanned. Such a frame is relayed
whatever `semantic_policies.on_uninspected` and the content scan's `on_incomplete` say, and the first one of a connection is
logged as `ws_scan_incomplete:value_truncated`.

A message is held whole until it is scanned and handed on. What messages hold beyond their first 4 KiB shares 64 MiB for the whole
agent, in both directions:

- An address (an IPv6 one with its /64) holds no more than what is left free, so one alone gets at most half.
- A message that finds no room waits for it. For one from a client that is up to 20 seconds, then the connection is closed with code
  1013, `Try again later`. One from the application waits as long as the connection may be idle, and the application with it. A message
  is never relayed without its scan.
- While messages of clients with up to 4 MiB of the room wait, a client that sends or takes less than 64 KiB of a message in 3 seconds loses its connection: with
  the same code when it sends, without a close frame when it takes. A slow application costs no client its connection.
- One message at a time goes past the room: one over 32 MiB, where a limit of the app allows it, or one that came in parts and holds
  some of them.

The log says `no memory in time for the message`, at most once a minute.

`websocket.limits.max_connections` in an app's `rules_json` is the most WebSocket connections of the app open at once. A
handshake over it is answered 503 with the code `ws_connection_limit` and recorded as a blocked request, in monitor mode too,
like the other limits. Absent or 0 means no limit. `max_conns` of `proxy_config` counts the connections the agent opens for HTTP
requests, not WebSocket connections. When all of them are in use, a request waits, and a connection that becomes free goes to
the waiting client address that holds the fewest, among those to the one that got one longest ago: the requests of one address
do not keep those of others waiting behind them. An eighth of the connections stays free for addresses that hold none; an
address that is the only one using the app leaves a quarter of that eighth.

## Request body limits

`proxy_config.max_body_bytes` of the app (default 64 MiB) holds in block and monitor mode: a longer body gets 413 and a decision
event of category `BodyLimit`, and a change applies to a running listener. `request_body_limit` of the policy (default 5 MB) holds
in block mode: a longer body gets the 403 block page and the same category. Monitor mode records it and forwards the request.

A declared `Content-Length` over a limit is answered before the body is read; a chunked body is read up to the limit. A chunked
body over both limits gets the 403 of the policy in block mode, not 413, unless one chunk takes it past `max_body_bytes`, and
like any block it counts toward `--jail-threshold`. For a policy refusal the agent reads the first 64 KiB, which holds the body
preview of the event. A body with a `Content-Encoding`, or one whose client waits for `100 Continue`, is refused without reading
it and has no preview. The rest of a refused body is read and dropped, so the client gets the answer and not a reset. After a
policy refusal this lasts as long as the read timeout of the request allows (30 s without one), otherwise at most 30 s, and it
ends after 5 s without data. A 403 for a declared length then keeps the connection; any other refusal closes it. A body the
agent has no memory to hold gets 503.

What bodies hold in memory beyond their first 4 KiB shares 64 MiB for the whole agent, from their first byte until they are handed on:

- An address (an IPv6 one with its /64) holds no more than what is left free, so one alone gets at most half. Behind a proxy that the app
  trusts, the address is the visitor's.
- A body that finds no room goes to a file in pieces of 4 KiB (see below).
- When no file takes it either, it waits up to 20 seconds for memory and then gets 503, whatever `semantic_policies.on_uninspected`
  says. One body at a time may be longer than the share of its address, and the turn goes round between addresses. No body is passed on without its inspection for lack of room.
- While bodies of clients with up to 4 MiB of the room wait and no file has room, a body that brings less than 64 KiB in 3 seconds gets
  408. An app that keeps uploads in memory needs its read timeout, which ends every other slow body.

A request that a `decrypt_aes` field rule applies to is read whole before the policy limit is applied, which counts the plaintext.
Behind a FastCGI backend any decrypt rule of the app counts, whatever its path.

Long request bodies take little memory when many arrive at once. A body longer than 64 KiB that has a declared length stays in
memory only while such bodies together fit 80 MiB, so a single upload of 64 MiB does not touch the disk. The agent decides
that when 64 KiB have arrived. Past that, and for a chunked body past 64 KiB, the body is written to a temporary file while it arrives, as nginx does. The file has no name (`O_TMPFILE`, mode
0600) and lies in the cache directory `/var/cache/wafio-waf`, so nothing is left after a restart. Before the verdict the agent
reads the body back into memory and inspects it as before; the application gets nothing until then, and then gets it from the
file. Bodies read back at the same time take at most 128 MiB together, and a longer one is inspected alone. The agent
keeps those buffers for the next body while bodies are in files. A body that a
decrypt or encrypt field rule rewrites is sent from memory. The files together take at most 4 GiB (`WAFIO_BODY_SPOOL_BYTES`, in
bytes; `0` keeps every body in memory), shared between addresses like the memory, and the file system keeps 1 GiB or 5 % free,
whichever is less. Long FastCGI replies
that wait for their client use these files too (see "FastCGI upstreams").
Past a limit, or when a file cannot be written (a full or read-only file system), the body goes back to memory if the 64 MiB
have room for all of it, and the agent logs one line a minute. A request gets 503 when they have none, when what was written
of its body cannot be read back for inspection, or when the disk stops answering while the body arrives. A file that cannot be
read while its body goes to the application gives 502. An agent that cannot use the cache directory, or cannot make a file in
it, keeps bodies in memory, within the same 64 MiB.

When many large downloads from a PHP application run at once and the disk is slow, all its PHP workers wait until the agent has written
their replies, so its small PHP pages wait too, and long uploads, which go to the same disk, are slower. Other requests of other applications
are not held up. Give the path of the large downloads a second PHP-FPM pool (see "Backends by path"), or put `/var/cache/wafio-waf` on a
faster disk or on a tmpfs (the response cache is there too).

An app can turn the files off with `proxy_config.body_spool: false`; absent or `null` means on. Its bodies then stay in memory and
are never written to a file. Its long FastCGI replies are not written to a file either. The price is that long uploads at the
same time wait for one another in the shared 64 MiB, and get 503 after 20 seconds. Turn the files off only when request bodies must
not reach the disk.

## FastCGI upstreams

An app whose upstream starts with `fcgi:` talks FastCGI to PHP-FPM or another FastCGI server, over a Unix socket
(`fcgi:unix:/run/php/php-fpm.sock`) or TCP (`fcgi://127.0.0.1:9000`). The bundle keys `fcgi_doc_root` and `fcgi_index` (`index.php` when
empty) say where the scripts are.

**Which script runs.** A path that ends with `.php`, or with the ending of the index file (`.pl` for `index.pl`), runs the script it
names. For any other path the agent looks in the doc root, once for each request:

- `/blog/` runs `/blog/index.php` when that file exists, and `/blog` is answered `308` to `/blog/`, with the query. The file name is the
  last part of `fcgi_index`. This is what WordPress needs for `/wp-admin/`.
- Every other path runs `fcgi_index` in the doc root, the front controller of the application.
- The agent must be able to see the folder. A doc root inside a container, under `/home`, `/root` or `/run/user` (the unit hides them), or
  one the agent's user cannot read looks empty. Every path that names no script then runs
  `fcgi_index`, as it did before the agent looked. The same happens to one request when the disk does not answer in time or no thread is
  free to look: it is counted in `wafio_waf_static_unavailable`, and the response cache neither answers it nor keeps the answer. The
  threads that look are not the ones that serve static folders and the cache, so a site root on a dead mount does not stop those. To run the index of one folder of such a site, give the path a backend of its own (see
  "Backends by path") with the same address and doc root and `wp-admin/index.php` as its index.
- `/a.php/` and `/a.php/b.php` run `/a.php`: PHP-FPM goes back along the path to the first file it finds (`cgi.fix_pathinfo`, on by
  default). `/a.php/b` names no script and runs `fcgi_index`.
- A path that ends like a script but leads through a file that is no script, such as `/docs/a.txt/x.php`, is a `404`, when the agent
  can see the files (see above). When it cannot, as with PHP-FPM on another host or in a container, keep `security.limit_extensions`
  of the PHP-FPM pool at its default, `.php .phar`.

**Rules below a path, and fields that must be encrypted.** The `block` and `ip_rules` of a path exception with
`access_below` also hold where a more specific exception decides the path, unless that one has its own or says
`access_open`.

**Exemptions by file ending.** On a FastCGI application `/x.css` and `/index.php/x.css` run `index.php`. A path
exception with `match_script` whose `match` is `regex` and whose path ends in a file ending (`\.css$`, `\.jpe?g$`,
`\.(css|js)$`) therefore holds only when the path of the script that runs matches it too, and not when the agent cannot
tell that script. Without the key the request path alone decides. Rules with `block` or `ip_rules`, other patterns and
HTTP backends are not affected.

A field rule with `on_failure: "refuse"` refuses, in block mode, a request whose field it cannot encrypt.
With a `source` it refuses only a body of that type by its `Content-Type`, one without a `Content-Type`, or one that
is JSON or a form under another type and holds the field. The body preview of a decision shows the value of no field that has a rule.

**Rules and the script that runs.** When the path does not name the script (a folder, or more path after a script), the rules see both:

- What limits access is tested on the path that was asked for and on the script: the block, the IP list, the rate limit, the body size and the
  login protection of a path, and custom rules that block, log or challenge. A rule that closes `.php` files under `/uploads` also closes
  `/uploads/x/` when that folder holds an `index.php`. The path that was asked for keeps every rule it has; the script adds its own.
- A condition of a custom rule that says what the path is not (`not_equals`, `not_in`, `not_contains`, or a negated one) must hold for both
  paths. A rule that blocks every path but `/admin/` leaves `/admin/` open, whatever its script is called.
- A script rule runs once for each path, and a block, a challenge or a log from either run counts. A script that blocks every path but a list
  it holds must have the script in that list too (`/admin/index.php` next to `/admin/`).
- Exemptions, allow rules and tuning look at the path that was asked for only.
- A path with parameters (`/shop;v=1/cart`) is also read without them, as servlet containers do, unless a script runs for it. Custom and script
  rules that block, log or challenge hold for either reading; exemptions, allow rules and tuning need both.
- Field rules of the script apply when the path has none; next to field rules of the path, only its `mask` rules do. A cache rule that never keeps
  the script covers the folder.
- `fcgi_index` in the doc root answers every path that names nothing, the front page included. Rules on `/index.php` are not tested on those
  paths. The backend of a path is different in one case: a rule on `/blog/index.php` covers `/blog` and `/blog/` at the backend of `/blog`.

The option `fcgi_keep_conn` is off by default, as nginx without `fastcgi_keep_conn`. The agent then opens one connection for each
request, sends FCGI_BEGIN_REQUEST without FCGI_KEEP_CONN and closes the connection after the reply. The open connections are still
limited to `max_conns` of the app's `proxy_config`. The control plane sends the bundle key `fcgi_keep_conn: true` only when the
option is on for the app, and an agent that does not know the key ignores it.

With the option on, the agent sends FCGI_KEEP_CONN, puts the connection back in a pool after the reply and reuses the newest idle one
until it has been idle for `idle_conn_ms`. A kept connection pins one PHP-FPM worker while it is open.

Turn it on only when PHP is at least 8.2.36, 8.3.37, 8.4.28 or 8.5.13 for its 8.2, 8.3, 8.4 or 8.5 series. On any other series leave
it off. PHP-FPM before these releases runs request body bytes that the application left unread as a second request on a kept
connection (CVE-2026-129289). The agent takes two precautions on a kept connection: every request carries a random id, and a reply
record with another id breaks the connection and fails the request with 502; a connection with input waiting is closed instead of
pooled or reused. These checks narrow the risk. They do not replace the PHP update.

With the option on or off, the agent never sends a request again after a write to PHP-FPM failed: the script may already be running,
and a second copy could run a POST twice.

**Replies.** A reply with a body of at most 8 MiB (or the app's cache `max_object_bytes`, when larger) is read whole before it is
sent, so compression and the response cache work on it. A longer one has no size limit: it is sent on as the FastCGI server writes it,
with the `Content-Length` the script set, or in chunks without one.

- A slow client does not hold a PHP-FPM worker: the agent takes the reply as fast as PHP writes it. What the client has not taken
  yet waits in memory, up to 8 MiB (64 KiB once eight replies wait that way), and past that in a file with no name in the
  directory of large request bodies (see "Request body limits" for that directory and `WAFIO_BODY_SPOOL_BYTES`). One reply takes
  at most 1 GiB there, and all replies together at most half of `WAFIO_BODY_SPOOL_BYTES` (2 GiB by default).
- Past a limit, or when no file can be written, the agent reads on at the client's pace and the PHP-FPM worker waits, as it does
  for an event stream, for a reply with `X-Accel-Buffering: no` and for an app with `proxy_config.body_spool: false`. Slow clients
  of such replies can hold every worker of a pool: size `pm.max_children` for them, and give `request_terminate_timeout`, when it
  is set, room for the slowest.
- A script that declares a longer `Content-Length` than it writes: up to the size above, the client gets what was written, with
  that length, as a whole reply. Over it, the client gets the declared length, a body that breaks off and a closed connection.
  Bytes past a declared length are dropped.
- A reply that breaks off, or that the server ends as not completed, is a `502` while nothing has been sent. Later it closes the
  client connection with the body incomplete. An HTTP/1.0 client cannot tell such a body from a whole one unless it has a
  `Content-Length`.
- The FastCGI server has `upstream_ms` for the part that is held, and then for each read. The client has `write_ms` for each piece
  of at most 64 KiB, and 60 seconds when the app has no write timeout.
- A path with `response_decrypt_aes` or `response_field_rules` is read whole, up to 64 MiB. A longer reply there is a `502`.

**Memory for answers.** The answers over 64 KiB that are held whole, over HTTP and FastCGI, share 64 MiB for the whole agent.

- An answer that finds no room is sent as it arrives, without compression and without being kept in the cache. It then has the
  application's own `ETag`, no `Vary: Accept-Encoding`, and a visitor who already has it gets it again and no `304`.
- An answer that a rule of its path rewrites is never sent without the rule. Those share 64 MiB of their own. When that is full, one
  at a time goes past it, and one whose turn does not come within 20 seconds is answered 502.
- What a client has not taken after a second goes to a file in the directory of large request bodies, under the limits of long replies.
  With `proxy_config.body_spool: false`, or when no file can be written, it stays in memory and keeps its room. A client that then
  takes less than 32 KiB in 3 seconds is disconnected while less than an eighth of the room, or of the 128 MiB for cached copies on
  their way, is free. A rest of at most 64 KiB needs no room, and the client has 60 seconds to take it. The same holds for the client of a long FastCGI reply that has not taken the part that was held.
- When every connection of `max_conns` is taken, the rest of an answer of up to 64 MiB with a known length is read into
  such a file before a slow client takes it. For a client that takes nothing it is not. A client whose answer still comes in over
  one of the connections, because it takes nothing or because the answer cannot be put in a file, is disconnected when it takes less
  than 32 KiB in 3 seconds of being waited for and less than 64 KiB in the last 6 (11 KiB a second, and up to twice that over HTTPS),
  so that others are served. One that took nothing before is disconnected after 3 seconds. Every connection counts as taken when
  only those kept for new addresses, an eighth, are free.
- The kernel holds at most about 32 KiB of an answer for a client beyond what is on its way, and 128 KiB for a client on the same
  machine, such as an nginx in front of the agent.

## How a multipart body is read

Applications read the same multipart body in different ways. The agent reads it as its own strict reader, PHP,
python-multipart and other CRLF readers, Django and Werkzeug do, and every check gets the parts of all of them: the
engine, custom rules, login protection, the upload hash scan and the masks of stored bodies. An honest body reads the
same to all, one entry per part. A part is a field value when one of these readers hands it to the application as one, so
a part whose only file name is `filename*` is read as a value and as a file. A part with a `quoted-printable` or `base64`
label is read as sent and decoded, and a byte that is not valid in the encoding is passed over.

A request whose `multipart` Content-Type names more than one boundary for these readers (two `boundary` parameters, a
space after `boundary=`, a `,` in an unquoted value, or text after a quoted value) is answered 400 with
`multipart_two_boundaries`, and in monitor mode logged. An unquoted value such as `boundary=----=_Part_1`, and a blank
before the next `;`, are one boundary. The boundary token that Werkzeug and
`@fastify/busboy` stop at is read as well and never refused.

A part header longer than 16 KiB is answered 400 with `multipart_part_header_too_long`, and in monitor mode logged. Each
reader takes up to 4,096 parts: a body with more counts as malformed, so the engine also scans it whole and login
protection counts it as incomplete. A part with a file name and no `Content-Type` is a file, and formidable also hands
it to the application as a field: the engine reads its text and logs what it finds there, without blocking for it.

Where the readers take a body differently, a rule on names or values holds when it holds on what the strict reader takes
(one name, one file name and one value for each part) or on what all of them take together. A condition that says what a
value is not (`not_equals`, `not_in`, `not_contains`, `not_cidr`, or a negated one) is asked of the strict reader's
parts alone. A GUI `allow` rule and a tuning rule need their condition to hold on both. A script rule runs on both
readings: either run can block, challenge or log, and both must allow.

## Body charsets

Some charsets give ASCII bytes another meaning: the EBCDIC code pages (`ibm037`, `cp500` and the like),
`unicode_escape`, `raw_unicode_escape`, `punycode`, `hz`, `mac_arabic` and `mac_farsi`. The engines do not read them, so a
request whose `Content-Type`, or the `Content-Type` of one of its multipart parts, names one is answered 400 with
`unreadable_charset:<name>`, and in monitor mode logged. A path with inspection off is not checked. UTF-8, UTF-16,
UTF-32 and UTF-7, ASCII, ISO-8859, windows-125x and the other code pages of PCs and Macs, KOI8 and the East Asian
charsets pass. A body that names a charset of no such family is inspected as it is and carries `body_charset:<name>`,
so that `semantic_policies.on_uninspected` decides: `log` (the default) or `block`.

When an ISO 2022 charset is declared (`iso-2022-jp` and its variants, `iso-2022-kr`, `iso-2022-cn`), the engine and the
custom rules also read each text of the body and the query without its escape sequences and shift codes, as the decoder
of the application does.
The application gets the bytes as they came.

## What custom rules read of a body

A body is parsed when the first GUI rule, tuning rule or script rule asks for it: JSON up to 1 MiB, urlencoded and multipart
up to 64 KiB (the first 64 KiB of a longer one). The `body` field stays the first 4 KiB. Of a JSON body over 1 MiB the
rules read only a document that ends within the first 64 KiB and has nothing but blank space after it there. A byte order
mark before a JSON document is skipped.

The JSON bodies over 64 KiB that are read share 192 MiB of memory for the whole agent, counted as six times the length of
a body and 64 bytes for each of its values and names. A request that finds no room waits up to 200 ms. Then its rules
read the body as one over the limit, so only a document that ends within the first 64 KiB, and the decision carries
`rule_body_unread`. It is logged, not blocked, also under `on_uninspected: block`, since the cause is load. A tuning
rule that asked for such a body does not apply, nor does the `allow` of a script that asked for it. A body that is alone
is always read. A third of the memory is left to bodies that count for at most 4 MiB, so that a few very long ones cannot
take it all. Newline-delimited JSON whose first document is at most 64 KiB takes none of that memory, since only that
document is read.

When a rule asks for a JSON body it cannot read in full (over the limit, not delivered or decoded whole, or not valid JSON),
the decision carries `rule_body_unread` and is logged at least. This mark never blocks, also not under
`on_uninspected: block`. A GUI `allow` rule does not apply when one of its own conditions asked for such a body. A rule
asks only when its other conditions leave the outcome open. An empty or blank body is not marked, nor is a form or
multipart body over its limit, nor a withheld body that content scanning answers for.

Newline-delimited JSON sent with a JSON type (every line that is not blank is a whole document) is never marked, and
`wafio_waf_rule_bodies_json_lines_total` counts it. Up to 64 KiB, and over 1 MiB, the rules see no JSON in it, as when
the body is not JSON. In between they read its first document and treat the other lines as data after it (next
paragraph). Over 1 MiB the agent tells the format from the first 64 KiB.

When other data follows a JSON document, the decision is marked, except for newline-delimited JSON. A rule that blocks,
challenges or logs, and a script rule, holds when it holds with the first document read or with nothing of the body read,
since some frameworks ignore what follows. A script's `allow` needs both readings. A tuning rule reads such a body as empty. `application/connect+json`,
`application/grpc+json`, `application/grpc-web+json` and `application/grpc-web-text+json` are streams of binary frames:
they are read up to 64 KiB, as one document, and never marked.

A condition reads its target as one text. In a JSON body the members of an object are read sorted by name, and of a
repeated name the last value counts. `json` without a pointer joins every value of the document in the order of their
dotted names (`a.10` comes before `a.2`). Where two paths have one dotted name, such as a key `a.b` and `b` inside `a`,
that text has both values, a second text has only the later one, a rule that blocks, challenges or logs holds on either,
and an allow rule needs both. Names that differ only in case are different names, and a `json:` pointer reads all of them.
A query parameter or form field with more than one value is its values joined with commas, a header or cookie is one of
its values, and `multipart:filename` and `multipart:content_type` show the last part of each field. A part can have more
than one file name (`filename` and `filename*`): a condition that reads single values tests each of them.

A rule on a named form field (conditions, field rules) and login protection take a name as PHP binds it: leading spaces are
dropped, it ends at a NUL, `cmd[x]` is a value of `cmd`, and `user[name` is `user_name`.

`header:Host` is the host the application gets: of an absolute URL, the URL's. A trailer line of a chunked body is a `header:`
value too in a GUI rule that blocks, challenges or logs, except for a condition that says what a value is not (`not_equals`,
`not_in`, `not_contains`, `not_cidr`, or a negated one). A script rule runs on the header lines and again with the trailer
lines added: either run can block, challenge or log, and only the first can allow. Allow and tuning rules read no trailer
line.

A `wildcard` condition matches the whole value: `*` stands for any run of characters without a `/`, `?` for one of them
and `[a-z]` for one of a set. `/admin/*` therefore covers `/admin/x` and not `/admin/x/y`, and `*.php` covers no path,
since a path starts with `/`. For paths, `starts_with`, `ends_with` and `matches` cross the `/`.

A condition with `each_value` set to true also reads each value by itself. In a GUI rule that blocks, challenges or logs,
such a condition that looks for something (`contains`, `starts_with`, `ends_with`, `equals`, `matches`, `wildcard`,
`contains_word`, `cidr`, `in`, `len_gt` and the `num_` comparisons, not negated and without the `length` transform) holds
when it holds for the text or for any one value behind `json`, `json:`, `param:`, `query:`, `form:`, `multipart:`,
`header:` or `cookie:`, of every repeated name. A position in an array is not a value, the member names of an object are
values only with the body scope `key`, and a blank value never holds. The flag is off in a rule that does not set it.

A header has the value of its first line. A name is met in every spelling an application may read as that name: CGI and
PHP take `X_Role` and `X.Role` for `X-Role`. Set `each_value` to true to have a condition of a rule that blocks,
challenges or logs read every line in every spelling. A condition of an `allow` or tuning rule must hold for every line
in every spelling.

Negated conditions, `len_eq`, `len_lt` and `exists` never read single values. When a JSON body repeats a name, such a
condition of a rule that blocks, challenges or logs holds if it holds with the last value of each name or with every
value, and a condition of an `allow` or tuning rule, of any kind, must hold for both. None of this applies to script
rules: `waf_field()` and `waf_json()` have the last value of a repeated name, and `waf_values()` lists the values that
reader has first and then the others, for a repeated header or cookie too.

The transforms `url_decode_uni`, `html_entity_decode`, `js_decode` and `base64_decode` decode more than in v2.3.0. Where
one of them gives another text than it did then, a GUI or tuning condition reads both. In a GUI rule that blocks,
challenges or logs, it holds when it holds for either text, and a condition of an `allow` or tuning rule must hold for
both, negated or not. So such a rule matches what it matched before, and an exemption takes no request that it did not.
`base64_decode` allows white space only where every piece but the last has a length divisible by four, so a phrase of
words stays as it is.

The second text has budgets of its own, each as large as the first: for regex, for single values and for the transforms of
a long JSON body. So the text of v2.3.0 is tested as far as it would be alone. What the second budgets leave unread is
logged with `regex_budget` or `rule_value_limit` and changes no decision: a rule that blocks, challenges or logs has what
the first text says, and an `allow` or tuning condition that was not read both ways is not met.

Regex conditions have budgets for one request. Most patterns also run as a lazy DFA, which reads one byte a step whatever
the pattern. Two kinds are not sure to: a pattern with `\B` that can match nothing has no DFA, and a text can need more
states of a DFA than it keeps (a long counted gap, such as `a.{100}b`, can). The pattern's own matcher is sure to answer,
at up to compiled instructions times bytes.

All text that is not from a JSON body, which is the head of the request (path, query, headers, cookies and the rest) and
a form, multipart or raw body, is read by the pattern's own matcher while 512 Ki, counted as compiled instructions times
bytes read, cover it. Past that the DFA reads it, from a budget of 256 Mi: one unit a byte it reads and 8 for each byte
of states it builds, so a condition is read at the end of a long head as at its start. 256 Mi is 200 conditions that each
read a head of 1 MiB, the longest an agent takes, or 12,800 that each read 16 KiB, with the states of ordinary patterns.
A text that leads a DFA to a new state at most bytes costs far more than its length, up to 16 Mi for one condition on a
text that stops it. When neither matcher reads a condition, it does not hold, the decision carries `regex_budget`, a GUI
`allow` rule does not apply, and `on_uninspected: block` may block.

Text of a JSON body is matched by the DFA and has a budget of its own, 160 Mi, counted the same way. The single values
that `each_value` tests, those of the head too, are read from it as well, so 64 to 128 patterns read a body of 1 MiB. A
text that stops a DFA, and every text of a pattern without one, goes to the pattern's own matcher only when it is short:
its length times the compiled instructions at most 512 Ki, at 16 units for each of those. A condition on JSON text that
cannot be paid for does not hold and the decision carries `regex_budget`. On a body up to 64 KiB this counts as any
other text that could not be read: a GUI `allow` rule does not apply and `on_uninspected: block` may block. On a body
over 64 KiB it only logs, and a rule that blocks, challenges or logs reads such a target as if nothing of the body had
been read, so a condition that says what a value is not still holds. On such a body a `wildcard` with `?`, `[` or `\`
after a `*` is paid for from the same budget, the length of that part times the bytes read.

A request whose regex conditions may read 8 KiB of it or more, each condition counted over the part it reads (the
request target, the header it names, the body), is inspected off the connection's worker thread, as a body of 32 KiB or
more is.

Testing single values has a budget too, for one request about eight million short values without a transform and over
a million and a half under three, so that 100 rules test each of 15,000 numbers. A value under `md5` or `sha1`, which
take several times as long, and a value that the transforms read in two ways cost more: four for the test and eight
for each transform (`sha256` 32), so about 700,000 short values under one. Past it conditions compare the joined text
only and the decision carries `rule_value_limit`. That is logged, and `on_uninspected: block` refuses the request. The
transforms of conditions on the text of a JSON body over 64 KiB may read 192 Mi bytes for one request, a `sha256`
counting as four of the others. Past that such a condition is taken like one whose regex cannot be paid for, and the
decision carries `rule_value_limit`. After any of these budgets ran out a GUI `allow` rule does not apply, whatever
the length of the body: a rule before it may have gone without its test.

## Upload hash scan

With `content_scan` on in `rules_json`, the agent takes the SHA-256 of each uploaded file and looks it up in the malware
database and in the project's own lists. A listed file is blocked, or logged when the scan's `mode` is `log`. A part of a
multipart body is a file when it has a `Content-Type`, or when its `Content-Disposition` names a file in any form or does
not parse. With `scan_raw_body`, a body that is not multipart is one file.

A part sent as `7bit`, `8bit` or `binary` is hashed as it is. A part sent as `quoted-printable` or `base64` is hashed
both as sent and unpacked, and a match of either counts; one that does not unpack is marked as not scanned. A part
with another `Content-Transfer-Encoding` is hashed as sent, so a listed file is blocked, and is still marked as not
scanned. The scan goes on with the next part. The scan stops where the parts together pass `max_scan_size_bytes` and
after 128 parts. The strict reader's parts are counted for themselves; of what only other readers take, bytes read twice
count once. In a body that is not well formed every part that one of the readers above finds is hashed, and the
body is marked. A request with something that was not scanned (also a body with a `Content-Encoding`, or no malware
database) is marked `ContentScanIncomplete`. `on_incomplete` decides: `log` (the default) logs it, `block` refuses it,
except in `log` mode, which never blocks, and `allow` lets it through. A body with a `Content-Encoding` is hashed as sent
first, so a listed file is found whatever the header says, and then unpacked. It counts as not scanned only when the agent
cannot unpack it in full and nothing in the bytes as sent is listed. It also stays marked when the bytes as sent leave a
file or part unread, and when the body has more than one coding or more than one gzip member.
`semantic_policies.on_uninspected` `block` still refuses a body the agent could not decode, whatever content scanning
is set to.

The agent unpacks a compressed request body to at most 8 MiB, or `max_body_bytes` when that is smaller, to at most 100
times its size once above 256 KiB, and at most 3 codings deep (`body_decompress_limit`).
`semantic_policies.on_decompress_limit: block` refuses a body past one of these limits in block mode; `log`, the
default, forwards it. A body that the shared decode memory cuts, or that cannot be read for another reason, is not
affected, and neither is a path that is not inspected or a body of a binary content type whose unpacked start is no text.

## Script rules

The agent runs the script rules of a bundle with the uddin interpreter (crate `uddin-waf`), in its own process. There is no
second process and no flag. When a bundle is applied, every enabled rule of every app is compiled once. A rule that does not
compile (a syntax error, a builtin outside the sandbox profile, a source over 64 KiB, a `break` or `continue` outside a loop)
is dropped with a log line and counted in `script_rules_rejected_total`; the others are kept.

A request runs the rules of its app in the order priority, creation time, id, on the thread that handles the request, each
under the sandbox limits of the profile and the script deadline (5 ms) and all under the budget of the request (15 ms). The
first `block` or `log` ends the run, so does an `allow` unless a rule before it did not finish. A rule that fails with a
runtime error, hits a limit, passes the deadline, panics or finds the budget spent did not finish: the verdict is LOG at
worst, the coverage says `script_error` (a runtime error) or `script_timeout` (anything else), and a gap the request itself
causes (an error, a limit or a panic) may be raised to a block by `on_uninspected: block`, while a gap that load causes
(the deadline, the budget) never is. A script that read the JSON of a body over 64 KiB is only logged when it does not
finish. The time it takes to parse the body and to convert it for `waf_json()` is not counted against a script.

`waf_json()` of a document of more than 262,144 members and elements returns nothing, since it cannot fit the memory
limit of a script. In that case the decision carries `rule_body_unread`, and
`on_uninspected: block` blocks it. A document over 64 KiB is converted only while the process holds at most 4 MiB of such
documents, counted as sent (of newline-delimited JSON the first document alone); past that `waf_json()` returns nothing
too. That is load: the decision carries `rule_body_unread` and is only logged, and the `allow` of the script that asked
does not apply.

A script rule that was not given the document, or that does not finish on a JSON body over 64 KiB, runs once more with
nothing of the body read, in 15 ms of its own for all such runs of a request. The stronger verdict of the two runs counts,
an `allow` only when both allow. A second run that does not finish counts as any script that did not finish. Nothing a
script does changes the request: the variables are copies and the `waf_*` builtins only read.

## Without an engine

An agent that has no engine linked in and loads no library installs no engine. It proxies and enforces everything that is not semantic detection, and
every scan of the engine boundary finds nothing. It says so: the Hello carries `no_semantic_engine`, and each decision that reaches
the stage where the engines would run lists `engine_absent` in its `coverage` text, next to the `engine_disabled:<key>` marks. The mark is
informational. It is not a coverage gap, never raises an allow to a log line or a block, and is not counted in the partial-coverage
metric. The detector switches below are still read from the rules documents, and the baseline of query parameters is not kept.

## The engine boundary

`crates/engine-api` holds what the agent and an engine agree on: the scan configuration (`SemanticConfig`, the policy of each detector,
the SSRF blocklist), the reasons of the findings and their CWE and ATT&CK labels, the coverage marks (`ScanCoverage`), and the `Engine`
trait. The agent never names an engine: it calls `wafio_engine_api::engine()`, which is the engine that detects nothing until a binary
calls `wafio_engine_api::install` once, before it starts. The trait has one call per request (`scan_request`: the request, the
configuration with the policy, the path override and the tuning skips already applied, in; the strongest finding, where it sat and
what was not covered, out), one per WebSocket frame (`scan_value`, after `frame_fields` has cut the payload into values), and a few small ones: the GraphQL
batch limit, which detectors a configuration switches off, where an undecided verdict points, whether a header value looks hostile (for
the snippets of a decision event), the stack budget of a detection thread, the engine's counters, the JA4 fingerprints it ships for the
bot check, the bot score and the browser check, and a new baseline of query parameters. An engine is a static object behind one pointer, so the
boundary adds one indirect call per request and copies nothing.

A finding has a tier: strong (the decision is a BLOCK) or weak (a LOG). No score, threshold, base score or score scale
crosses the boundary. The decision event keeps a `score` for the wire and for old dashboards, and the agent fills it from the
reason and the tier (`decision_score` in `engine-api`): a weak detection is 115, a strong one is the number of its category
(SQLi, LFI, SSRF, XXE, NoSQLi and LDAP 180, PHP, Python, Java, SSTI and deserialization 190, command injection and JWT 200,
prototype pollution 185, everything else 150). Nothing reads that number for a verdict; an engine also uses it to order two
findings of one tier, so that the same one is reported on every run.

## The engine in a library

The engine can also live in a shared library, `libwafio_semantic_engine.so`, that the agent loads at start. The private repository
wafio-semantic-engine builds it from the same engine code as the official agent with the engine linked in. The crate
`wafio-engine-loader` is the only code of the agent that opens a library or calls into it; the rest of the agent sees the `Engine`
trait, as before.

The interface. Rust has no stable ABI, so no Rust type crosses the boundary. `crates/engine-abi` holds what does: the `extern "C"`
functions (`crates/engine-abi/include/wafio_engine.h`), `#[repr(C)]` structs of pointers, lengths and integers, and byte buffers in
documented encodings (`wire.rs` for results, `config.rs` for the scan configuration). The first call is
`wafio_engine_interface_version`, the second `wafio_engine_identity` (the engine name, the build version, and the revision of
`wafio-engine-api` the library was built against), and `wafio_engine_init` comes before anything else. A request goes over as borrowed
slices, so its body is not copied. The scan configuration of an application (with the path override and the tuning skips applied)
is handed over once, as a row of 29 words, and every scan names the handle the library returned for it; the agent finds the handle of a
configuration by comparing rows, and keeps the last eight of each thread without a lock. A result is written into a 4 KiB buffer
of the calling thread. A scan that finds nothing is five bytes and allocates on neither side. A result that does not fit comes back
in a buffer the library allocated, which the agent returns with `wafio_engine_buffer_free`. Memory is never freed by the allocator
of the other side: the library uses mimalloc, as the agent does, and each has its own heap.

The version rule. `INTERFACE_VERSION` is one number. A change of a layout, a symbol, an encoding or the meaning of a field raises it, and the
agent loads a library of exactly its own number: there is no range, because the agent and the library ship in one bundle. A library of another
number is not loaded, and the log line says both numbers. The number is 2: version 2 took the score thresholds, the base scores and
the tuning multiplier out of the scan request and the configuration row, and a finding carries a tier where it carried a score.

Where the library comes from. `--engine-lib` (`WAFIO_ENGINE_LIB`), default `/usr/lib/wafio/libwafio_semantic_engine.so`. Nothing is
searched: not `LD_LIBRARY_PATH`, not the working directory, and a relative path is refused. Only an agent with no engine linked in
looks for a library; the official agent with the engine linked in ignores the flag and says so.

What is checked before loading. Loading runs the code of the file, so who can write it decides who can run code in the agent:

1. the path is absolute;
2. every directory above the file, as the path is written and as it resolves, is owned by root and not writable by group or others;
3. the file, opened without following a link, is a regular file owned by root and not writable by group or others;
4. `<path>.sha256` passes the checks of 3 and starts with the SHA-256 of the library in hex, and the bytes of the library hash to it (the
   installer writes this file from the checksum in the signed bundle);
5. the file is an ELF shared object whose segments and section headers lie inside the file, because a library that was cut short and then
   checksummed kills the process with SIGBUS when the dynamic loader reads it.

The library is then opened through the file descriptor that was checked (`/proc/self/fd/N`), so a file replaced after the checks is
not the one that runs. It is loaded with `RTLD_NODELETE` and kept for the life of the process. After the version, the agent reads the identity, resolves every
symbol and calls `wafio_engine_init`, which also scans a probe string to start the lazy tables of the engines.

When it does not load. A missing file, a failed check, an interface version the agent does not know or an init that fails: the agent logs
one line that names the file and the reason, and runs as it does without an engine (`no_semantic_engine` in the Hello,
`engine_absent` in the decisions). It is never half loaded: the engine is installed only after every step passed. When a scan
fails at run time (a panic caught inside the library, or a result the agent cannot read), the request is allowed unanalysed through the
recover path of `analyze` and counted in `recovered_panics`, as any analyzer fault is; the engine stays installed, because a panic on one
request must not turn detection off for all of them. The calls that have no such path (frame fields, a value scan, the
GraphQL limit, the header check, the match source) return what an engine that finds nothing returns, and are logged when their count is a power of two.

Required. `WAFIO_ENGINE_LIB_REQUIRED=1` makes a library that is missing or cannot be used fatal: the agent does not start. The release installers write
it into `/etc/wafio/waf-agent.env`, so a cold start without the library fails, and the log line names the variable. Without it, such a library is the case
above and the agent runs without an engine. `--features` takes the same step as a start, with the same path (the library that was named, else the default),
so it prints the engine the service would run with. When no library is there it prints `engine: none` and exits 0. It fails where a start fails over the
library: the variable is set and the library cannot be used, or a static musl agent was told to load one.

A reload. The successor of a SIGUSR2 reload runs the same start and loads the library itself. If the predecessor ran with a library, it starts the
successor with `WAFIO_ENGINE_LIB_REQUIRED=1`, and a successor that cannot load the library then refuses to start: the predecessor keeps serving, as it does for any
failed handover. The log line says that the process it replaces runs with the library. The installer replaces the library by rename, so a running agent keeps the file it loaded.

musl. A static musl agent cannot load a shared library. Started with `--engine-lib` or `WAFIO_ENGINE_LIB`, it refuses to start with a log line that says so; without
either it runs without an engine. `scripts/build-dist.sh` of this repository refuses to build the library for musl.

Building. `cargo build --release -p wafio-waf-agent` builds the agent here without an engine, whichever way it gets one later. The library, and the two
forms of the official agent (the engine linked in; this agent plus the library), are built by wafio-semantic-engine. The loader uses
`libloading` 0.9.0 (checked against OSV on 2026-11-16: no advisory for any version).

## Run locally

The agent needs a control plane to get its routes from, so there is no static mode. Register a WAF agent in the
dashboard, download its mTLS bundle, then:

```sh
target/release/wafio-waf-agent-open \
  --grpc-server cp.example.test:9090 \
  --client-cert client.crt --client-key client.key --ca-cert ca.crt \
  --agent-name my-agent \
  --geo-country-db /etc/wafio/security-data/geoip/country.mmdb \
  --geo-city-db /etc/wafio/security-data/geoip/city.mmdb \
  --geo-asn-db /etc/wafio/security-data/geoip/asn.mmdb \
  --bot-ua-file /etc/wafio/security-data/user-agents/bot.txt \
  --bot-ja4-file /etc/wafio/security-data/ja4/ja4.txt
```

The listen ports and upstreams come from the control plane. Fetch the security data (GeoIP databases, IP reputation
lists, bot fingerprints, malware hashes) once, and again from time to time. `--dir` defaults to
`/etc/wafio/security-data`; `--maxmind-key` (or `WAFIO_MAXMIND_LICENSE_KEY`) is for the MaxMind databases;
`--profile` is `agent` by default, `--only` picks single components and `--force` downloads again:

```sh
wafio-waf-agent-open fetch-data --dir /etc/wafio/security-data --maxmind-key <key>
```

## Configuration

Flags fall back to `WAFIO_*` environment variables, and the command line wins over the environment. `--engine-lib` (`WAFIO_ENGINE_LIB`) names the
engine library (see "The engine in a library"). Required (the agent stops at
start and names every missing one): `--grpc-server` (`WAFIO_GRPC_SERVER`), `--client-cert`, `--client-key`,
`--ca-cert`, `--agent-name`, `--geo-country-db`, `--geo-city-db`, `--geo-asn-db`, `--bot-ua-file`, and one of
`--bot-ja4-file` or `--bot-ja3-file` (when `--bot-ja4-file` is empty the agent uses the first non-empty `ja4.txt` it finds under
`security-data/ja4/`, `/etc/wafio/security-data/ja4/` and `/usr/local/share/wafio/ja4/`; the first is under the working
directory and counts only when the file and those two folders belong to root or to the user the agent runs as). Optional ones include `--host-key`,
`--state-dir`, `--bundle-cache-max-age` (default `168h0m0s`), the IP reputation and
jail files, `--pid-file` and `--acme-directory` (`WAFIO_ACME_DIRECTORY`, the directory certificates are ordered from for apps
whose source is `acme`; an https address only, the agent stops at start for any other; default
`https://acme-v02.api.letsencrypt.org/directory`, that of Let's Encrypt). `wafio-waf-agent-open --help` lists all of them.

The security data (GeoIP databases, user-agent and fingerprint lists, IP reputation lists, malware hashes) lives in one
directory: `--security-data-dir` (`WAFIO_SECURITY_DATA_DIR`, default `/etc/wafio/security-data`). The control plane
reports what is in it and can ask the agent to refresh it. An install of version 1 set `--crs-default-dir` /
`WAFIO_CRS_DEFAULT_DIR` instead; the agent still reads it (a trailing `/rules`, then `/coreruleset`, then `/crs` is
stripped from the value), logs one warning naming the new setting, and uses the new setting when both are set.

The IP reputation lists come from `--iprep-level1-file` and `--iprep-level2-file`, or without them are downloaded at start and
every 24 hours. A list replaces the one in use only when it was read whole and, for a download, the answer is 200 and holds at
least one address or network. After a list that could not be read the agent tries again in 5 minutes, then with twice the pause
each time, up to the 24 hours. A file in which no line is one (an error page) is not taken either; an empty file, or one of
comments only, is an empty list. While a list cannot be downloaded and none was downloaded since the start, the agent
reads the copy in `firehol/` of the security-data directory, and goes on trying the download.

When the settings of one application in a bundle cannot be used (a value of the wrong kind in `proxy_config`, rules that do
not pass the check, an upstream that is no address), that application keeps the settings it ran with, or is not served when it is
new, and every other application takes the bundle. The same holds for the applications that take the rules of the project when
those do not pass. The agent logs it and reports the application in its `EdgeStatus` as the feature `app`, state `refused`,
with the field and the cause. The bundle cache keeps what is in force, so a restart serves the same.

An application that runs and gets a listen address that cannot be bound keeps listening where it did, and takes every other
setting of that bundle and of later ones. One that was to change between HTTP and HTTPS stays as it was until the new address
can be bound. The same holds for a redirect address. Here the feature `app` has the code `listen_refused`. An application
that was not running, or whose old address another application takes, is not served until it can have its address.

State lives in `--state-dir` (`/var/lib/wafio-waf-agent` under systemd): the last applied bundle, so a restart while
the control plane is down still serves the protected applications, and the challenge secret. Certificates, the ACME account and the
certificate state live in `/var/lib/wafio-waf-agent/tls/`, a fixed path that `--state-dir` does not change (see "HTTPS from the
agent"). `--tls-sites-file` no longer exists; the variable `WAFIO_TLS_SITES_FILE` is ignored with one warning.

The agent starts from the cached bundle, `last-bundle.json`, when it is a regular file that not every user can write and
that belongs to root, to the user the agent runs as, or to the owner of the state directory. The last of these counts only
when not every user can write the directory, or the directory has the sticky bit. A file that fails this is logged as an
error with what to do, and the agent starts as if there were no cache. A file that its group can write, or a directory
that other users can write, gives one warning and the file is used.

`WAFIO_METRICS_ADDR` (no flag) opens the OpenMetrics listener. It must be a loopback IP literal and port, and the agent stops at start
for any other address; a reload's successor reads the same variable. It asks for no login, serves 16 connections at once (the
next one waits) and reads a request head of at most 8 KiB.

| Setting | What it does |
|---|---|
| `--grpc-server-name` (`WAFIO_GRPC_SERVER_NAME`) | Name checked in the control plane's gRPC certificate; default the host of `--grpc-server` |
| `HTTPS_PROXY`, `HTTP_PROXY` | Proxy for the connections the agent opens itself, such as those to the control plane and for downloads: `https` requests use the first, `http` requests the second. Lower-case spellings work too |
| `NO_PROXY` | Comma-separated hosts, domains and networks reached directly; `*` for all. Loopback is always direct |
| `WAFIO_WAF_STORE_MAX_ENTRIES` | Entries each in-memory rate-limit and block store may hold; default 100000, at least 1000, an unreadable or smaller value gives the default |

The agent acks a bundle without waiting for the cache write, which a thread of its own does (temp file, fsync, rename).
A slow disk therefore does not hold up the commands that come after the bundle. A bundle that arrives while a write runs
replaces one that is still waiting, so the file never goes back to an older bundle. A successor and the next start read the
file, so the agent finishes the pending writes before it starts a successor and before it ends. That wait covers the bundles
queued when it starts, so a control plane that keeps sending bundles cannot hold a reload or a stop. A stop that cuts a bundle
apply short waits once more, after that apply has ended, for the write the apply queued. If the process dies between the ack
and the write, the file still holds the bundle before it, and the control plane sends the current one when the agent connects
again.

`ssrf.ssrf_blocklist_path` in an app's `rules_json` names a list file on this host, one host or `.suffix` per line. It must be a
regular file of at most 16 MB. When it cannot be read, the application runs without it and the log says so.

systemd: the unit is wafio-release `deploy/systemd/wafio-waf-agent.service`, the only copy.
It is `Type=notify`, `NotifyAccess=all`, runs the binary from
`/usr/local/bin` with `/etc/wafio/waf-agent.env`, and reloads on `SIGUSR2`:

```sh
systemctl reload wafio-waf-agent    # a successor takes the listening sockets, the old process drains and exits
```

The agent sends `READY=1` after its first bundle (live or cached). The unit runs as the system user `wafio`, keeps
`CAP_NET_BIND_SERVICE` so an app can listen below port 1024, and applies the containment that the header of the
unit file lists, with what stays writable. The Rust
agent has not been started under the unit on a real systemd yet: test a start, a reload and a script rule on a test host
before a production host.

The log goes to stderr, written by a thread of its own, so a start and the requests served go on when stderr takes nothing
(a journal that hangs, a file on a busy disk). Up to 1 MiB of lines wait for it; the lines after that are left out, and one
line says how many. A process that ends, with an error too, gives the log up after 5 seconds without a line written.

## Connection limit

One number holds for the whole agent, over every listener (plain, HTTPS and redirect). The control plane sets it for each
agent (`max_connections` in the bundle, 1,000 to 262,144); without one it is automatic: 2,000 for each GiB of the memory
of the host or of the agent's cgroup, the memory rounded up to half a GiB (2 GB gives 4,000, 8 GB gives 16,000), and
4,000 where the memory cannot be read. A new number needs no restart and closes nothing that is open.

When the table is full, a waiting connection of the address with the most of them ends and the new one is served. Among
equals the one with the earliest time goes. An idle connection (kept alive between two requests, or a WebSocket since the
last message of the visitor) counts from the moment it became idle. One in the middle of something counts from 6 seconds
after that began (an answer that is held up from 12), and a body that keeps the pace from 9 seconds after its last such moment, an answer from 12. So idle ones end
first, then those that make no progress, and steady transfers last. An idle connection can be lost while new ones arrive;
a browser opens another, and a page with a WebSocket has to connect again. A connection waits whenever the agent waits for its client, and while its request stands in a
queue:

- during the TLS handshake and until the first request head is whole. The next head of a kept-alive connection counts as
  idle until it is whole;
- while a request body is not whole, from its first missing byte. It keeps the pace with 22 KiB in a second;
- once a write of an answer was held up by the client for 100 ms, or for one and a half round trips to it, at most 500 ms: until its next request, or until no write was held up
  that long for 3 seconds. A client that takes 22 KiB for each second keeps the pace, also when it takes
  them in parts up to 6 seconds apart, as a program that reads slowly does. A client that takes
  everything as it comes never waits for this;
- an established WebSocket, always;
- while its request waits for a free connection to the application, for the inspection to get to it, for memory for its
  body, or for another request to fetch the page it asked for into the cache.

An answer that a client takes slowly costs the most memory, so only an eighth of the number may be in the third state above
at once (500 of 4,000), of the automatic number when that is larger; WebSockets do not count. One more closes one of them. A client
that takes 64 KiB in a second, and one that was held up for the first time in the last 1.5 seconds, comes after the slower ones,
unless its address or its IPv6 /48 has more than an eighth of these places, or its address has 8 or more while such clients have
more than half of them. Those held up for the first time go before the slower ones
while they have more than half of the places, the address with the most of them first, or, when none has 8, the one that left most of them untaken in the last 5 to 10 seconds. Of the slower ones an address with 8 or more goes first,
then the one that has kept no pace for longest; a client that takes less than 22 KiB a second has its time set ahead by less, in proportion. Closed ones count like those of a full table, with a log line of their own.

The limit keeps the memory of the agent within bounds. It does not replace protection of the network in front of the
server against floods from very many addresses.

A connection is served while the agent, the engine or the application works, and is then not ended, with two exceptions:
a WebSocket, and a client that was slow with its answer a moment ago. The latter closes as if the client had
left. A request ended in a queue never reaches the application. Requests to a slow page hold only as many places of
served connections as the application may have connections (`max_conns`, 512 by default). An ended answer of a known length or in chunks
is cut short of it, so the client sees that it is not whole. IPv6 addresses count by their /56. A trusted proxy is not
counted as one address for a request to an app that trusts it, and before its first request only when every app of the
listener does: its WebSockets count for the visitor it names, and its connections end only when no other waits. When
nothing waits, a new connection gets 503, or is closed on an HTTPS listener. WebSockets of all apps together take half of
the number at most; past it a waiting one ends. The handshake gets 503 `ws_connection_limit` only when none waits, which
is while the others are still being opened.

A proxied connection takes two file descriptors, so the limit on open files bounds the number in force to
(`Max open files` - 1024) / 2: 261,632 with `LimitNOFILE=524288`. The agent warns when the number asked for is larger.
Reaching the limit is logged once a minute at most, counted in `wafio_waf_connection_limit_closed_total` and reported in
the heartbeat.

## Country rules

`geo.allow_countries` of an app's `rules_json` refuses a client from any other country, `geo.block_countries` one from a
listed country; `allow_ips` and `block_ips` are read first. An address the country database has no country for passes.
With `geo.block_unknown_country` `true` and `allow_countries` set, such an address is refused when it is public, and the
decision says that no country is known for it. With no country database loaded, no country rule applies. A lookup that
fails, as with a database of another type, lets the request pass and is logged once. The rules of a new project have the
key set; an older document has none.

A NAT64 address (`64:ff9b::/96`) is looked up as it stands, and a country database has no country for it: the IPv4 address
inside is not read. Where clients arrive through NAT64, add `64:ff9b::/96` to `allow_ips` or leave the key off.

## Block pages

With `proxy_config.block_details` `false`, the page of a blocked request does not say what was found: a stock page has
no score, category, method, match detail or CWE, and in a template of the project those placeholders show a dash (`null`
for the score in JSON). The message is `Request blocked by WAF.`. Policy and geo pages are unchanged. Without the key
the details are shown, as before; the control plane creates new apps with `false`.

A block page names the request with ten letters and digits, which the decision event carries too: in the header
`X-WAFio-Request-Id`, on the stock pages, and wherever a template of the project says `{{WAFIO_REQUEST_ID}}`.

## Block policy and the host firewall

The `block_policy` of an app's `rules_json` counts blocks per client and opens a block window (`block_after_n_blocks`
blocks, `block_duration_sec` long). Its `target` says where the window applies:

- `"waf"` (the default, also when `target` is missing or empty): the agent refuses the client's requests while the window
  is open, and nothing else happens.
- `"kernel"`: the agent also pushes the client address to the host agent's XDP jail for the time left in the window (at
  least one second). The kernel then drops what the address sends on every port of the host, except answers to
  connections this host opened to it. A window is pushed once, and again, with the time then left, while requests of
  the client still arrive more than 30 seconds after the last push; these repeated pushes are logged once in 5 minutes
  with a count. An app in monitor mode never pushes.

Any other value is refused when the rules load: `block_policy.target must be waf or kernel`.

With `count_window_sec` (3600 to 2592000) the count of blocked requests of a client starts again when that long has passed
since it began. Without the key, or with 0, it never does: the count ends only with a block window, an unblock, a restart
of the agent, or the eviction of the record from a full store. The agent keeps the counts in memory.

With `ipv6_network` on the block policy, on `l7_flood` or on the rate limit of a path, an IPv6 client counts by its /64.
An unblock of the block policy by client address clears every record of that address, whatever the `key_fields` hold.

A client is named by the `key_fields` of the block policy, and of `l7_flood` for the flood limit: `remote_addr`,
`user_agent`, `host` and `header:Name`, joined, `remote_addr` alone when the list is empty. A request for which every
listed part is empty is counted by its client address. `request_id`, which an older policy may name, is never filled.

`l7_flood.max_requests_per_address` is a second limit of the same window on the client address alone, an IPv6 client
counting by its /64. It holds whatever the `key_fields` say, so a client gets no new count by sending a new value.

The address is the client address of the request. If it came from forwarded headers, it is pushed only when the TCP peer
is loopback (a web server on the same host). Behind any other proxy the push is skipped and counted as
`forwarded_remote_peer` in `wafio_waf_jail_refused`. The other refusals of the jail (loopback, an address of this host,
the control plane, a trusted proxy, link-local) apply as well.

The push goes to the host agent at `--jail-url` (default `http://127.0.0.1:18089/api/ebpf/blocklist`) with the token in
`--jail-token-file` (`WAFIO_LOCAL_API_TOKEN_FILE`, default `/run/wafio/host-agent.token`), which is read on every push.
The host agent writes a token there that only adds jail entries; a host agent of 2.3.0 or older writes its full token.
With an empty `--jail-url` the agent logs once that the kernel target has nothing to push to, and the WAF block still
applies. With an unreadable token the pushes are skipped and the skip is logged every five minutes.

`--jail-threshold N` is a separate, agent-wide jail: after N blocks of one address within `--jail-window-sec` (default
60) it is jailed for `--jail-duration-sec` (default 3600) on every app, whatever the block policy says. Requests to an app in monitor mode do
not count. It is off by default (0). Before v2.2.1 the default was 5.

## Request headers to the upstream

The agent writes `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` itself. A client's lines of these four, and its
`Proxy` lines (httpoxy), are not sent on, in any spelling an application reads as the same name: any letter case, and `_`, `.` or a space
for `-`. `X-Forwarded-Host` is the host of the request, for HTTP and FastCGI applications. One case differs, so that a FastCGI application
keeps the public name of a proxy in front: with the response cache off, it gets the `X-Forwarded-Host` of a proxy the route trusts
(`trust_forwarded` and `trusted_proxies`) as the proxy sent it.

The header rules of an app (`proxy_config.req_headers`) run after that. "remove" takes every line of a name, in the same spellings. "set"
takes them too and writes its own line. `Cookie` is the exception: "set" keeps the visitor's cookies and adds the rule's value to them, in
one line. A cookie the visitor sends under the same name stands before the rule's, and PHP reads that one: an application must not take the
cookie of a rule as proof of anything.

For a FastCGI application the rules act on the parameters made from request headers (`HTTP_*` and `CONTENT_TYPE`). A rule cannot
replace a parameter that no header makes, such as `SCRIPT_FILENAME`. A rule that sets `X-Forwarded-Proto` to `https` also sets
`HTTPS=on`.

## Client headers and the challenge

`proxy_config.trust_forwarded` and `trusted_proxies` say which peers are proxies: `X-Forwarded-For` and `X-Real-IP` are read only
from them. When both arrive, `X-Forwarded-For` is used and `X-Real-IP` is not read. A proxy in front must therefore set
`X-Forwarded-For` itself or remove it: one that sets only `X-Real-IP` passes on the chain the client wrote, and that chain
is what counts. The agent logs once for an app when the two name different clients.

`proxy_config.fingerprint_headers_any_peer` says who else may send the JA4 and JA3 headers. Unless it is `false`, they are read from
any client of an app the agent does not serve over TLS, whatever `trust_forwarded` says, so a client can name its own fingerprint.
With `false` they are read from a trusted proxy only. An app stored before this key has none and keeps reading them from any client;
the control plane creates new apps with `false`. An app with a `tls` object reads them from a trusted proxy only, and the
fingerprint of its own handshake comes first.

The agent reads `CF-JA4-Hash`, `CF-JA4`, `X-JA4`, `X-JA4-Fingerprint`, `JA4`, `CF-JA3-Hash`, `X-JA3`, `X-JA3-Fingerprint` and
`JA3`. A proxy that sets one of them has to clear the others it does not set, or a client's own value arrives beside it. When the
headers of a request disagree, a block list matches if any value is on it, and an allow list only if every value is.

A visitor who passes a check comes back to the address of the request as a `GET`: the body of a challenged `POST` is lost,
and so is the `#fragment` of a URL.

The bot challenge lets a crawler of `challenge.good_bot_allowlist` through by its User-Agent, and any address in a published
IPv4 range of Googlebot or Bingbot whatever its User-Agent says. With `proxy_config.verify_crawler_addresses` on, an entry that
names Googlebot or Bingbot also needs the client address to be in that crawler's published ranges when its User-Agent says it is
that crawler. The check is enforced for each host name on its own: only while the app has had that crawler from one of its
published addresses, with the same `Host`, within the last 7 days. Until then, and again after a restart of the agent, the crawler
passes by its name on that host name. So a proxy that hides every client address does not get the real crawler challenged, also
when the server answers directly under another name. The `Host` counts without port and final dot, in any case of letters. The
agent keeps up to 64 host names for an app; while that many are held, another one is not checked, and the agent logs that once for
the app. The names tell visitors apart only when a proxy in front passes on the visitor's `Host`: one that sends the same `Host` for
every request has to be listed in `trusted_proxies`. An app stored before this key has none and is not checked; the control plane creates new apps with it on. Behind a CDN or another proxy, turn on `trust_forwarded`
and list the proxy in `trusted_proxies`, or the check never starts. The decision of a challenge that was served because of the
address carries the category `CrawlerAddress`. When ten requests that say they are such a crawler have come from outside the ranges
and none from inside, the agent logs once for the app that a proxy may hide their address. Bing's advertising crawler
(`adidxbot`) passes by its name.

The ranges come from the control plane (`googlebot_cidrs`, `bingbot_cidrs`) and from the lists the agent fetches every 24 hours.
A crawler whose list does not load (an answer other than 200, or without a range) keeps the ranges it had, and the agent tries
again in 5 minutes, then with twice the pause each time, up to the 24 hours.
With no range of the address's family loaded, the address is not checked and the User-Agent decides; the agent logs that once. Bing
publishes no IPv6 ranges, so an IPv6 client that says it is Bingbot is not checked.

The `on_bot_detect` trigger of the challenge and the client hints check of `bot_protection` take a request with a browser's
User-Agent and neither fetch metadata nor Client Hints for a program. Browsers send neither over plain HTTP, so this does not
count on a visit known to be plain HTTP: a
connection without TLS from a peer that is not a trusted proxy, or a trusted proxy that sends `X-Forwarded-Proto: http`. Have
the proxy in front set `X-Forwarded-Proto` to the visitor's scheme, `http` or `https`, in place of what the client sent; of a
list the first value counts. When a trusted proxy sends no `X-Forwarded-Proto` (`X-Forwarded-Ssl` is not read), the missing
headers count, and the agent logs that once for the app. From any other peer the header counts only when it says `https`.

`challenge.allow_local_ips` (on when absent) challenges no client that connects from a local address. Behind a proxy on this host
or a private network that `trust_forwarded` does not cover, every client is such a client and nobody is challenged. When a request
from a local address carries `X-Forwarded-For` or `X-Real-IP` in that setting, the agent logs it once for the app. Turn on
`trust_forwarded` and list the proxy in `trusted_proxies`.

## The browser check

The challenge types `js_challenge` and `click_puzzle` show one check page: a proof of work and a script of the engine that
looks at the browser. `click_puzzle` asks for the press of a button where it asked for a puzzle before. Turnstile and
hCaptcha work as before. The page loads its worker from `GET /_wafio/challenge/worker.js`, which the agent answers before the
gate. A page of the project's own keeps its `{{WAFIO_INJECT}}` place, and a built-in page of an earlier version that a project
saved unchanged counts as the built-in one. A correct answer gets the cookie `_wafio_ch2`.

Without `proxy_config.bot_block` the check only records: every answer passes, and a browser that says it is driven gets the
button first. With the key, set to either value, the verdict counts:

- A browser that the check takes to be driven by a program, or to be no browser, gets no cookie, and the page says why.
- A browser in doubt is asked to press the button. A press that the check takes for a program's, or cannot tell, leads to
  a wait of 10 seconds or to another try.
- A browser that passes while in doubt gets a cookie of lower worth, good for 100 pages or 15 minutes.

The cookie then belongs to the User-Agent and network that passed, and a visitor who changes either runs the check again
under the same ID. Posts and requests of a page's scripts take the cookie as before, so that nothing a visitor typed is lost.

The bot score decides who is asked. Only a request that can show the check gets it: a `GET` for a page, not for a file, not
from a script of a page, not a WebSocket. A `GET` that did not name `text/html` gets it when the application answers with an
HTML document. Under "only on bot detection", a request that cannot show it passes and is recorded as `check.not_shown`. What
the check saw is recorded as `check.<name>` items of `bot_signs`, with `check.refused` where it refused the visitor, or would
have. Without an engine there is no score, and the page is the plain check.

With `challenge.follow_mode`, an app in monitor mode shows no check: the request is forwarded and its event says
`bot_challenge; monitor_mode`. Without the key the check runs in monitor mode as in block mode.

## Bot score

An engine can give each request a bot score: how much it looks like a program, by what it says of itself and by what the
client did before. The decision event carries it in `bot_score`, with the signs it was made of in `bot_signs`, and `signed_in`
when a cookie has the name of a session cookie. What the score does is up to `proxy_config.bot_block`:

- absent, as in apps stored before this key: the score is only recorded, and the challenge works as before.
- `false`: the score is in use and refuses nobody.
- `true`: a request the score takes for a bot gets the block page with `403`, and the event says `analyze_method` `bot`.
  Such a refusal counts for neither the IP jail nor the host firewall. In monitor mode the score only records.

Addresses in `proxy_config.bot_exempt` are never refused by the score. A `GET` that did not name `text/html` and got an HTML
document is scored again, as a request for a page. When most requests of an app come from local or proxy addresses, what
clients did before cannot be told apart and is not counted, and the agent logs that once an hour for the app.

The score also hears of logins. A `POST` logs somebody in when its path has login protection, or when it has a password field
(`password`, `passwd`, `pwd`, `pass`, `user.password`). Whether it failed or worked is read from the application's
answer, and an answer that does not say counts as unknown. The answer goes to the visitor as it comes.

### Good bots

`bot_protection.good_bots` lists programs an app lets in. An entry has a proof, address ranges or a secret header over
HTTPS, or goes by a User-Agent alone, which anybody can send. Proven, a program gets what the entry names of: no score,
no check, no rate limits, no page limits. By name alone it skips only the check of every visitor, the score's signs of
its name and headers, and the page limits when the entry says so; when the score asks for the check, it gets it. No
entry skips the engines, the upload scan, path blocks, custom rules, body limits, login protection or the IP reputation
list. The secret header and its value appear in no event and no log. The older allowlists count as entries by name.

With `verify_crawler_addresses`, a client with the name of a Google crawler from outside Google's addresses counts against it
only while the agent's bundle comes from the control plane, the link to it was up in the last 48 hours, and no header the agent
does not trust names another address for the client.

## HTTPS from the agent

By default an app listens on plain HTTP, where its bundle says, and a proxy or load balancer in front of the agent ends TLS. An
app can instead be served over HTTPS by the agent itself. The settings come from the bundle: an app whose entry has a `tls`
object (the control plane sends it while the app is in gateway mode) is served over HTTPS, and an app without one behaves
exactly as before.

```json
{"app_id": "<app id>", "tls": {"listen": "0.0.0.0:443",
  "hosts": ["shop.example.com", "www.shop.example.com"], "redirect_listen": "0.0.0.0:80",
  "source": "uploaded", "certificate_id": "<certificate id>", "leaf_sha256": "<hex>"}}
```

- The agent checks the object as the control plane does, and no stricter. `app_id` (and `certificate_id`) must be a lower-case UUID, as
  they name files. `listen` and `redirect_listen` are an IP address with a port from 1 to 65535 (an IPv6 address in square brackets),
  and differ and do not share a port on overlapping addresses (`0.0.0.0` takes every IPv4 address, `::` every address); `listen` is
  `0.0.0.0:443` when it is left out. `hosts` are 1 to 100 plain DNS names, trimmed, lower-cased and each kept once: letters, digits,
  hyphens and dots only, at least one dot, at most 253 bytes, labels of 1 to 63 bytes with no hyphen at either end, and a last label that
  is not all digits (so no port, no wildcard, no IP address, no trailing dot, no underscore). An entry with the source `acme` may carry
  `acme_request_id` of up to 128 printable ASCII characters, and a longer one refuses the bundle. An object that fails a check refuses the whole
  bundle (`invalid TLS site settings`, with the app and the field in the log), as an invalid route does: the previous bundle stays and
  the control plane sends it again. A `source` that is empty or not known, or an uploaded one with no certificate named yet, is no
  refusal: nothing is served for that app, and a certificate it was served before is dropped with its file. A bundle that cannot
  bind an address of its apps (another program still holds port 443, say) is tried again every minute, for as long as it takes.
  That holds for the cached bundle an agent starts from while the control plane is out of reach, until a live bundle arrives.
- A connection that ends without a TLS handshake gets no answer. The agent counts these and logs the counts at most once a minute for
  each listener: closed by the client, not finished in 10 seconds, refused (no TLS, no certificate for the name, no protocol or
  cipher in common) and over the connection limit. Port scans and TCP health checks cause such lines too.
- The certificates are files of the key directory, `/var/lib/wafio-waf-agent/tls/` (the unit's `StateDirectory` is its parent; it does
  not follow `--state-dir`). The agent makes it 0700 if it is missing and uses it only when it is a directory, not a link, owned by
  the user the agent runs as; group and other access is cleared and logged. Otherwise the start logs a warning that names the
  directory and the cause, the `tls` objects are ignored, and each bundle logs that again: an app with a `tls` object is then served in
  plain HTTP at the address its bundle names, as by an agent that does not know the object. The control plane does not turn gateway
  mode on for such an agent. A file holds one private key and the chain, leaf first
  (`<certificate id>.pem` for an uploaded certificate, `acme-<app id>.pem` for an ordered one), and is 0600. A file is read when a
  bundle is applied (the start, a reload, a new bundle), never through a link and up to 128 KiB. An app is served the file its
  bundle names, if it is there and holds the certificate the bundle names by its leaf (an uploaded one; an ordered certificate is
  served from its file when its key and chain match, and names no leaf); until then, the file it was served before,
  which `state.json` in the same directory remembers across a restart (it holds no key material, and drops the apps that are not in
  the bundle), or nothing: an uploaded app that was served no file has no handshake and its redirect listener answers `503` until the
  install lands, and a placeholder it had as an ordered app goes. That holds for a bundle that names a file; one that names none (see
  above) serves nothing. A certificate file of
  the agent (`<certificate id>.pem`, `acme-<app id>.pem`) that no app of the bundle names and none is served from is removed after
  each applied bundle: once the new certificate is served, the old file goes. Any other file in the directory stays. The agent
  sets `PR_SET_DUMPABLE` to 0, so a crash leaves no core dump with the keys in it and no other process of the same user can
  attach to it with ptrace.
- One process writes in the key directory: the one that holds an exclusive `flock` on `tls.lock` there. A reload's successor reads
  what the process it replaces wrote, serves it, and writes nothing; it takes the lock once the process it replaces has stopped
  accepting, and then does what it put off (`state.json`, the removal of unused files, which spares a file the other process
  recorded after this one started). It also takes in the orders the other process ended after this one applied its bundle: it serves the
  certificate that process kept and keeps its record of a failed order, with the time of the next try, so a reload in the middle of an
  order does not make a second order for the same names. Files are written under a temporary name, synced and renamed, so a reader sees
  a file whole or not at all.
- An uploaded certificate arrives in a `CertificateInstall`, which the control plane sends to an agent that reported
  `tls_certificates`, when the agent has told it with a status that the bundle names a certificate it does not hold. The install
  holds the apply lock from its first check to the switch of the certificate, so a bundle is never applied in between. The checks
  run in this order, and the first that fails is the answer (`CommandAck.error` is that code and nothing else): the latest applied
  bundle, cached or live, names this app with the source `uploaded` and this certificate id and leaf (`not_in_bundle`); the
  certificate is held already (`ok`, nothing is written); the chain is over 64 KiB or the key over 16 KiB (`too_large`); a block of
  the chain is not a `CERTIFICATE`, the chain has none, or the key text is not exactly one unencrypted `PRIVATE KEY`, `RSA PRIVATE KEY`
  or `EC PRIVATE KEY` block, an `EC PARAMETERS` block beside it being ignored as the control plane ignores it (`bad_pem`); more than
  10 certificates, or a chain that is over 64 KiB once it is written again with lines of 64 characters (`too_large`); the SHA-256 of the leaf is not `leaf_sha256` (`leaf_mismatch`); the TLS library cannot sign with the
  key, which it reads as RSA, ECDSA P-256 or P-384 or Ed25519 (`unsupported_key`); the key does not belong to the leaf
  (`key_mismatch`); the file cannot be written (`write_failed`, which a process that waits for the directory lock also answers, as it
  writes nothing until it has the lock). Then the file is written, key first and the chain after it, both written again from their
  DER, so what is on disk is one key block and the chain whatever text came in; the next handshake gets the certificate and an open
  connection goes on; the certificate it replaces is removed; and `active` is reported. The key is in no log line, no message
  the agent sends, no bundle cache and no heartbeat. The message that carries it, the DER decoded from it and the text of the file
  are zeroed when the install ends, however it ends, and so are the text and the DER of a key file the agent reads. That is best
  effort: the gRPC library keeps its decode buffer, the PEM reader the base64 of the key in a buffer it grows and frees, and the TLS
  library its copy of the key.
- The agent reports each app whose bundle names an uploaded certificate in a `CertificateStatus`: `active` (the named certificate is
  served; `chain_pem` is the served chain written again from its DER, `leaf_sha256` its leaf), `missing` (it is not held; the
  certificate served meanwhile, if there is one, is described, and the control plane answers with the install) or `failed`. One goes
  out after each live bundle, applied or refused, on the first try and on every retry, and none after the cached bundle of a start;
  then one for each change of state or of the served leaf, and one each minute while the state is `missing`. An app sends at most
  one in ten seconds: a change inside that time goes out when it is over, as the latest state only. An app whose source is empty
  or not known, or that is uploaded with no certificate named, has none. An app with the source `acme` reports through its order, see
  below. A bundle that is refused because a `tls` object fails a check, or because an
  HTTPS or redirect address cannot be bound, gives each uploaded app in it `failed` with a fixed phrase: `the bundle was refused: its
  TLS settings are not valid`, or `cannot listen on 0.0.0.0:443: address in use` (the address and the kind of the error). For an
  address that cannot be bound `next_attempt_unix` is a minute ahead, when the bundle is tried again; for a refused `tls` object it is
  0, as a retry of the same bundle fails the same check. The refusal changes nothing in force, so an app whose bundle in force still names
  a certificate the agent does not hold asks for it again (`missing`) once its `failed` has gone, and then every minute. An app that
  is ordered a certificate gets no `failed` from a refused bundle: it reports through its order, so the status of such an app does not
  say that its bundle cannot bind; it hears the state of its order now, as after any live bundle, if the bundle in force has it. A bundle
  refused for any other reason (a plain app on the address of an HTTPS listener, say) says nothing of the certificates: each app
  reports the state it is in. An error text has its control characters
  removed, is cut to 1 KiB on a character boundary, and becomes `error text withheld` when it holds `-----BEGIN` or `PRIVATE KEY`.
- An app whose source is `acme` has its certificate ordered by the agent from the ACME directory it is configured with, for all its
  `hosts` in one order. Nothing is ordered until the bundle asks for it. The agent has one account for each directory: an ECDSA P-256 key
  with no contact address, the terms of service agreed to (a request to order a certificate is the acceptance), in `acme-account.json` of
  the key directory, 0600, and made again when the directory is not the one the file names. It is in no log line, no status and not
  in `state.json`. One worker orders, in the process that holds the key directory lock, one order at a time, the app that has been
  due the longest first; the process that a reload replaces starts no new order once the successor is being started (the authority's check
  of a name may reach the successor, which has no answer for it), lets one that is running go on, and stops its worker when it lets the lock
  go, keeping an order that ends before that. The requests to the authority go through the agent's own HTTP client, so they use the platform's root certificates and `HTTPS_PROXY`
  like its other downloads, and only to https addresses: the directory is one, and so must be every address it names. An order is due when
  the app has no certificate of its own (`acme-<app id>.pem`), when a host of its entry is not among the names of that certificate, when the
  certificate has a third of its lifetime left (from the not-before and not-after dates of the served leaf: 30 days before the end of one
  that lasts 90 days, 40 seconds before the end of one that lasts 2 minutes, and at once for one that has expired), when it was issued by
  another directory than the one the agent is configured with (the old certificate is served until the new one replaces it), and when
  the entry has an `acme_request_id` that no order has answered, at once and also while the last order waits for its next try, but not
  while the wait the authority set stands (see below). An order that
  failed is tried again at its next try even when the app has a certificate of its own, as a new `acme_request_id` asked for another, unless
  that certificate covers every host the app has now and the failed order was for a host the app has dropped since: nothing is then
  asked for that the certificate does not give, and the app is `active`. An order has 3 minutes. The authority is not trusted with which names to prove: an order whose authorizations are more than its names, or
  for a name that is not one of them, fails before anything is answered. The agent answers the challenge of the authority with its own listeners: TLS-ALPN-01 on the HTTPS listener and HTTP-01 on the
  redirect listener and on the HTTPS listener, and takes the answers down however the order ends. It chooses the challenge that last worked,
  else TLS-ALPN-01 for a `listen` on port 443 and HTTP-01 for a `redirect_listen` on port 80, else TLS-ALPN-01; after a failed order it
  tries the other; a failure says when the app has no listener the challenge needs, and for HTTP-01 on an app with no
  `redirect_listen` on port 80 that adding one is the way out. A name the authority already holds a proof for gets no challenge. The key of a certificate is a new ECDSA P-256 key
  for every order, and the chain that comes back is checked as an uploaded one is, and must cover every host, before it is kept
  (`acme-<app id>.pem`, written as the other certificate files are) and served from the next handshake on. An order that finishes
  after its app left the bundle, left gateway mode, changed its source or its hosts is dropped and nothing of it is kept, except that its
  note of an unfinished attempt is cleared from `state.json`; a new request id with the same hosts and source does not drop it. After a failed order the next one waits 10 minutes, then 1 hour, 4 hours, 12 hours and
  a day for each failure after those, and tries the other challenge; a success or a new request id starts that ladder again, and a change
  to the hosts does not shorten the wait. When the authority answers `rateLimited` the app waits the later of an hour and the `Retry-After`
  of the answer (seconds, or a date in the form `Sun, 06 Nov 1994 08:49:37 GMT`; one that is missing, malformed, in the past or in one
  of the two obsolete date forms asks for nothing) and at most 7 days, so an authority cannot park an app for good. A new request id does
  not lift that wait, and neither does a change of source: the status under the new id is `failed` with its time. An app that leaves
  the bundle or gateway mode loses its record, except that wait, which is kept until it has passed. At each look the agent drops a wait that has passed and cuts
  one that reaches further than it ever sets (the authority's to 7 days, its own to a day), so a clock that was set ahead and back parks
  no app. A renewal that fails keeps serving the certificate the app has, expired or not, and reports `failed` with that chain. A
  certificate that is due for renewal the moment the authority gives it, or within a minute of that (a host clock far ahead, or an
  authority that issues expired certificates or ones that last a minute or so), is kept and served, and the ladder and the status treat it
  as a failed order with the error `the authority issued a certificate that is due for renewal at once` (the metrics count it as
  `issued`), so an app cannot order again and again until the authority's rate limit stops it. One that is due later than a minute after it is kept is ordered when it is due. `state.json` keeps the id the last order answered, the directory that issued the certificate, the challenge that worked,
  the failures and the hosts of the failed order, the time of the next try, the wait of the authority and the text of the last error, so a
  restart does not order sooner. An order notes its start there, synced, before it asks the authority anything: a start that finds an
  order unfinished (the process was killed) orders again at once, and the second one in a row counts as a failure with the backoff, so a
  process that is started over and over cannot spend the authority's limits. An order that a reload cuts short, and one that the
  process before ended, is no crash, and a hand-over keeps the crashes counted before it; an order that ends clears them. A file of an earlier build, without these fields, is read as it is. What `state.json` keeps for an
  app is bounded (at most 100 hosts of a failed order, an error text of 1 KiB), and the agent never writes a file larger than it reads
  (1 MiB): if the whole is too large the hosts of the failed orders go, then the error texts are cut short, and the file is left as it is
  when even that is not enough.
- An ordered certificate reports `pending` (an order is running, or is due because the app has no certificate of its own, one that lacks a
  host, or a request id no order has answered; `chain_pem` is the certificate in use meanwhile, if any), `active` (the ordered certificate is
  served and covers every host; a renewal, or a reissue by another directory, that is due but waits behind the order of another app stays
  `active` until its own order starts) or `failed` (the last order failed, or gave a certificate that is due for renewal at once: `error` is a
  fixed phrase with the problem type and detail the authority gave or the kind of the I/O error, and `next_attempt_unix` the time of the
  next try; also the state of a new request id while the wait the authority set for an earlier order stands, with that time).
  `request_id` is the id of the bundle entry the state answers: an order that ends under an id that is no longer the entry's
  reports nothing for the new one, which stays `pending` until its own order has run.
- The metrics listener (`WAFIO_METRICS_ADDR`) has three series for the certificates: `wafio_waf_acme_orders_total{result}` counts the
  orders that ended, `issued` (a certificate was kept and is served) or `failed` (the authority, the key directory, or an agent that was
  stopped twice in a row while the order ran); `wafio_waf_certificate_installs_total{result}` counts the installs of uploaded
  certificates the key directory answered, `ok` or the code it refused with (an install refused because the agent has no key directory, `not_in_bundle`, and one that
  panics, which the control link acks, are not counted); `wafio_waf_tls_certificate_expiry_seconds{app_id}` is
  the number of seconds until the certificate each app is served ends, negative once it has. An app served no certificate, or only the
  placeholder, has no series of the last kind, and it goes when the app leaves the bundle or stops serving that certificate. The only
  label values are those results and the id of an app.
- Before its first certificate an ordered app is served a placeholder: a self-signed certificate for its hosts, made from one key for the
  process and never written to the key directory, and not made again by a bundle that leaves the hosts as they were. A browser warns instead of the handshake failing, and an authority that reaches the app
  through a CDN that sends port 80 to HTTPS can then get its answer. The app itself is not reached: such a connection gets `503` and the
  answers to a validation, and the redirect listener answers `503` too, not `308`. A client that clicked through the warning has a TLS
  session that a resumption can bring back without a new certificate, and a resumed placeholder session can reach the app. A bundle
  never gives such an app a plain listener, so a login or a cookie never goes over plain HTTP before the certificate is there. (The one
  exception is an agent with no usable key directory, which ignores the `tls` object altogether: see the key directory above.)
- Ports 80 and 443 have to be open to everyone for an order: the authority validates from several networks, and a host firewall or an XDP
  allowlist that lets only some through makes the order fail. Behind a CDN the mode that connects to the origin over HTTPS ("Full")
  works with HTTP-01 and never with TLS-ALPN-01, which a CDN does not pass; the mode that connects over plain HTTP loops.
- Apps that give the same `listen` share the listener and may differ in their `proxy_config`; a host name belongs to one app on a
  listener. Before a request is routed its head is read with the largest read buffer and the largest finite read timeout of those apps, and an answer made
  then uses the largest finite write timeout (60 seconds when no app has one). From the routing on each app's own settings
  apply: a head longer than its read buffer gets `431`, its read timeout counts from the start of the head and covers the body,
  and its body limit and write timeout hold. An unlimited timeout applies after the routing only, so an idle connection on a
  listener where one app is unlimited still ends at the finite timeout of another. A change of these settings takes effect
  with the next bundle, without a restart. An address that changes from a plain listener to a redirect listener, or from HTTPS
  to a plain listener, keeps its socket: no connection is refused and new ones get the new kind. A request in flight on an old
  connection finishes; an old connection that is idle between requests closes at once.
- An app with a `tls` object opens no plain listener of its own: the address its bundle names is not served and not checked (another
  app may use it), and the app answers on its HTTPS listener only. An address of the object that another app of the bundle uses
  fails the apply with `duplicate listener in WAF bundle`. A host that two apps both
  send to one `redirect_listen` refuses the bundle with `invalid TLS site settings`.
- TLS 1.2 and 1.3. The SNI name picks the app and the certificate the agent holds for it, and the `Host` header must name the same host.
  ALPN is `acme-tls/1`, then `http/1.1`: a client that offers `acme-tls/1` is a certificate validation, and gets a handshake only
  for a name with a validation pending, which ends with the handshake; every other client negotiates `http/1.1` or none. A client
  that sends no name, or a name no `hosts` list has, gets no handshake. A `Host` that differs from the SNI name gets `421`
  and the connection closes, so no request reaches another app's upstream over a certificate that was not made for it.
- A new certificate is served from the next handshake on, and open connections go on. A file that cannot be read, or whose key does
  not match its certificate, is not served: the app keeps the certificate it has, and the file name and the kind of failure are
  in the log. Private keys are never logged.
- `redirect_listen` answers every method with `308` to `https://<host>[:port]` and the same path and query, for the hosts of the app, and
  `404` for any other, then closes the connection. It answers `503` with `Retry-After: 60` instead of the `308` for an app that has
  no real certificate yet. A `GET /.well-known/acme-challenge/<token>` for a name with that HTTP-01 validation pending gets `200` and
  the key authorization, here and on the HTTPS listener, before the request is routed.
- The agent computes the JA4 fingerprint from the ClientHello of each TLS connection, and the bot checks use it. For an app
  with a `tls` object, the JA4 and JA3 headers of a proxy in front are read only from a peer that `proxy_config` trusts as a proxy (see "Client headers and the challenge"); `X-Forwarded-Proto`
  is `https` for a TLS connection. A ClientHello that spans two TLS records gets no JA4. JA4 leaves out the random filler
  values (GREASE) a browser puts among its ciphers, extensions and signature algorithms, so a browser has one value for each
  protocol. A list entry copied from a value that changed with each connection of such a client has to be made again.
- Every TLS connection counts against the listener's connection limit, and the handshake has 10 seconds. A failed handshake closes
  without an answer.

## Main host name and path prefix

Two settings of an app change where a request ends up, and both are checked before anything reaches the application.

**Main host name.** The `tls` object of an app may carry `canonical_host`, one of its `hosts`. A request that arrives under another
host name of the app gets `308 Permanent Redirect` to `https://<canonical_host>` with the same path and query, and the redirect
listener of the app (`redirect_listen`) sends every visitor of every host name straight there in one hop. `308` keeps the method, so
a `POST` is repeated as a `POST`. A value that is not one of `hosts` (compared in lower case, trimmed) refuses the bundle like any
other `tls` check; an empty one means no redirect.

- The host of `Location` comes from the bundle only, never from the request, so the redirect cannot be turned into an open
  redirect. The target is the path and query the agent forwards, with every byte that is not visible ASCII (a space, CR, LF, a control
  or high byte) written as `%XX`, so nothing in a request can end the header line. The port is the one of the HTTPS listener,
  left out for 443.
- The redirect comes after the verdict and after the WebSocket handshake takeover: a request that is blocked is never redirected, a
  WebSocket handshake is handled by its own takeover, and a request that asks for an upgrade (`Upgrade:`) is sent to the application
  under the host name it came with, without a redirect. A path outside the app's path prefix (below) is `404` under every host name and is not redirected. The decision event of a redirect carries the verdict action and the status `308`, like the event of a request that was
  forwarded.
- Browsers keep a `308`. A main host that is changed later may keep sending returning visitors to the old name for a while.
- It works for an app the agent serves over HTTPS. For an app behind a proxy the server in front of the agent does it.

**Path prefix.** `proxy_config.strip_path_prefix` is the path the application lives under, such as `/shop`. A path that equals the
prefix, or continues after it with `/`, reaches the application without it (`/shop/cart` is `/cart`, `/shop` and `/shop/` are `/`;
the query is kept as sent). Any other path is not the application's: the agent answers it `404`, a WebSocket handshake included,
and the request never reaches the application (`/shopping` and `/admin` are `404` under `/shop`), unless the path has a backend of its
own (see "Backends by path"). A prefix is `/` and one or more
segments, with no empty segment, no `.` or `..` segment and no trailing `/`, in printable ASCII without a space, `?`, `#`, `%` or
`\`, at most 256 bytes. An invalid one refuses the bundle (`invalid app route in WAF bundle`), and an empty one means none.

- The prefix is matched on the path after the agent has decoded it and resolved its dot segments, so `/shop/../admin` is `/admin`
  and is `404`. Only what goes to the application sees the short path: the HTTP request, and `REQUEST_URI`, `SCRIPT_NAME` and
  `SCRIPT_FILENAME` of a FastCGI application. Inspection, path rules, decision events and the cache key keep the public path.
- The `404` is the reason rules written for the public path (`/shop/admin`, `/shop/login`) cannot be walked around: a request for
  `/admin` is not forwarded to the page that is public at `/shop/admin`. It comes after the verdict, so a request that a rule blocks
  is still blocked and counted, and its decision event carries the status `404`. The challenge verify endpoint and the answers
  of the plain HTTP listener (certificate validation, the redirect to HTTPS) do not depend on the prefix.
- Every request that goes to the application loses the prefix, a request with an `Upgrade` line included: a WebSocket handshake
  under `/shop` dials `/ws` for `/shop/ws`, and a request with `Upgrade: h2c` is sent as any other. The client never decides which
  path the application sees.
- `Location` headers and links that the application writes are not rewritten. They must include the prefix.

## Backends by path

`proxy_config.path_upstreams` sends some paths of an app to another backend than the app's own upstream: a WebSocket server beside a PHP
site, an API in another language, a second FastCGI pool.

```json
"path_upstreams": [
  {"path": "/app", "upstream_url": "http://127.0.0.1:8080"},
  {"path": "/api", "upstream_url": "unix:/run/api.sock", "strip_path": true},
  {"path": "/blog", "upstream_url": "fcgi:unix:/run/php/blog.sock", "fcgi_doc_root": "/srv/blog", "fcgi_index": "index.php", "fcgi_keep_conn": false}
]
```

- `/app` covers `/app` and everything below it, not `/apple`. The longest path that matches decides, whatever the order of the list. The path
  is compared after the agent has decoded it and resolved its dot segments. A path follows the rules of `strip_path_prefix` and is not empty;
  the list has at most 32.
- `upstream_url` takes every form the app's own upstream takes: `http://`, `https://`, `unix:`, `fcgi://` and `fcgi:unix:`. The `fcgi_` keys are read only for
  a FastCGI backend. An entry that is not valid refuses the bundle.
- The request is inspected first, under its public path, with the rules of the app. A blocked request reaches no backend.
- The backend gets the public path. With `strip_path` it gets the path without the entry's own: `/users` for `/api/users`. `strip_path_prefix` is for
  the app's own upstream only, and a path of the list may lie outside it.
- A WebSocket handshake works on a path whose backend is HTTP, also in an app whose own upstream is FastCGI. Write the address with `http://` or
  `https://`.
- The static folder does not answer for a path of the list. Cache, compression, header rules, timeouts and `host_header` are those of the app.
  `max_conns` counts for each backend by itself, so one that hangs does not take the connections of another.
- Copies in the cache stay until they expire or are purged. After a path moves to another backend, purge it.

## Compression

An app with `compression` in its bundle entry, `{"enabled": true, "min_bytes": 1024}`, gets its answers compressed with gzip or
brotli, whichever the visitor's `Accept-Encoding` takes. `min_bytes` is 1024 when it is left out and may be 0 to 1048576; a value
outside that refuses the bundle. An absent or empty object turns compression off, and so does `enabled: false`. Compression applies
to the answers the agent reads whole from an HTTP or FastCGI application.

- The encoding: brotli (quality 4) when its weight is the highest and above 0, a tie going to brotli; else gzip (level 5, written
  by `miniz_oxide`) when its weight is above 0; else none. `*` gives its weight to a coding the list does not name. The agent reads
  the first 1 KiB of the header and its first 16 tokens, and a weight that does not parse counts as 0. The compressed form is kept
  only when it is smaller.
- What is compressed: `text/*` except `text/event-stream`, JSON, JavaScript, XML, WebAssembly, any `+json` or `+xml` type,
  `image/svg+xml` and the fonts `font/ttf`, `font/otf` and `application/vnd.ms-fontobject`, when the answer has a body of at least
  `min_bytes` and at most 8 MiB. Not compressed: a streamed answer (over HTTP, one with no length up front or a length over 8 MiB
  that the app's cache would not keep; over FastCGI, a body over that size; only counted), the agent's own pages, answers
  to `HEAD`, `1xx`, `204`, `206`, `304`, an answer with `Content-Range`, `Cache-Control: no-transform` or a `Content-Encoding` other
  than `identity`, and any other type (images, video, archives, PDF).
- A compressed answer has its `Content-Length` computed again, a strong `ETag` made weak (`W/`), `Accept-Ranges` dropped and
  `Content-Encoding` set. Every answer of a listed type at or over `min_bytes`, compressed or not, gets `Vary: Accept-Encoding`
  merged into its `Vary` (not into `*`), for a cache or CDN in front of the agent.
- An answer over 64 KiB is compressed on a blocking thread, one for each core at a time. With none free it is sent as it is.
- **BREACH.** Compressing a page that holds a secret next to text the visitor can reflect lets an attacker guess the secret from the
  size of the answer. So for a signed-in request, `text/html` and JSON are not compressed; other types, such as styles and scripts,
  are. A request is signed in when it carries `Authorization` or a cookie that is a session
  cookie (the list is under "Response cache", the same one decides what the cache keeps) or one the app names itself in
  `session_cookies` of its bundle entry, which is sent whether or not the cache is on. The test is by name, so an application that
  keeps its session under another cookie name is not covered unless the name is given.
- Metrics: `wafio_waf_compression_responses{encoding}`, `wafio_waf_compression_bytes{dir}` (before and after) and
  `wafio_waf_compression_skipped{reason}` (`streamed`, `too_large`, `busy`, `grew`).

## Static files

An app with `static_files` in its bundle entry answers `GET` and `HEAD` for the files of one folder itself, after the verdict and
without a request to the application: `{"enabled": true, "root": "/var/www/shop/public", "missing": "app", "max_age_s": 3600}`.
`root` is an absolute folder of at most 1,024 bytes with no empty, `.` or `..` segment, no control character and no replacement
character. `missing` is `app` (the default; a request whose file is not in the folder goes to the application as it would without
the folder) or `not_found` (the folder is the whole site: a miss is `404`, and a method other than `GET` and `HEAD` is `405` with
`Allow: GET, HEAD`). `max_age_s` is 0 to 31,536,000; above 0 it sets `Cache-Control: max-age=`. The control plane sends the part only
while it is on, and only `enabled: true` turns it on here.

**The folder is checked when a bundle is applied**, and a folder that does not pass does not refuse the bundle: the app keeps the
folder an earlier bundle gave it (none if it had none), the rest of the bundle applies, and `EdgeStatus` says `static_files`
`refused` with a code, the folder in `detail` and `running_previous`. The codes: `invalid` (a value out of range or not valid text),
`root_missing`, `root_not_directory`, `root_unreadable` (the folder cannot be opened, or is under `/home`, `/root` or `/run/user`,
which the unit hides with `ProtectHome=yes`; the agent refuses such a folder for what it is and writes no drop-in), and
`root_forbidden` (the root folder `/`, a folder that is, is below or is above `/etc`, `/root`, `/proc`, `/sys`, `/dev`, `/run`,
`/boot`, `/usr`, `/var/lib/wafio-waf-agent` or `/var/cache/wafio-waf`, and a folder with a segment on the list of names that are never
served, see below: `/srv/private/site` and `/var/www/profile` are refused, in any case). The forbidden checks are run on the text and
again on the folder the path opens (`/proc/self/fd/<fd>` says where). The agent runs as a user that must be able to read the folder, and
needs `/proc`. The checks of one bundle run on their own threads under one deadline of 3 seconds: a folder on a disk that does not answer
(a network mount whose server is down) is refused as `root_unreadable` with the detail `<folder> (no answer from the disk)`, and the
rest of the bundle applies without it.

- **No link below the root is followed.** The folder is opened by its path on every request, so the path itself may hold links (a
  deploy's `current` link is followed when it moves). From there each segment is opened with `openat(O_NOFOLLOW)`, a directory
  with `O_DIRECTORY`, and the last name with `O_NOFOLLOW | O_NONBLOCK`, then looked at with `fstat`: only a regular file is served.
  A link, FIFO, device, socket, or any error of an open is a miss. Laravel's `storage:link` points outside `public`, so the files
  behind it are not served from the folder: such a request goes to the application. A hard link looks like the file it is, so keep
  `fs.protected_hardlinks=1` (the default of current distributions) and do not let untrusted users write below the folder.
- **The folder is checked again on every request.** The `(st_dev, st_ino)` of the directory the root path opens is compared with the
  pair that passed. When it differs, `/proc/self/fd/<fd>` is read and the forbidden checks are run on where the directory is before
  anything is served; the new pair is kept when it passes. A `current` link that is moved to `/etc`, to the key directory or to a
  folder under a name that is never served serves nothing (a miss) until it is moved back.
- **Never served**, decided on the text before any system call: a segment that starts with a dot (a first `.well-known` is allowed),
  a last name that ends in `.php`, `.php3` to `.php8`, `.phtml`, `.phar` or `.phps`, in any case, also with the endings of a copy
  after it (`~`, `#`, `.bak`, `.old`, `.orig`, `.save`, `.swp`, `.dist` or a number, as in `db.php~` and `config.php.bak`; other
  names such as `index.php.html` and `x.phar.asc` are served), a segment holding a control byte, a
  backslash or NUL, a path of more than 4 KiB or 64 segments, and a segment whose lower-case name is on a copy of the names the host
  agent never sheds from its trace ring (`private`, `shadow`, `cron`, `passwd`, `security`, `profile`, `network`, and the rest of
  `crates/proxy/tests/data/trace-keep-names.json`, which a test compares with the copy). An open of such a name is always reported by
  the host agent and raises credential alerts against this process, so the folder never opens one. These are misses too, so
  `/profile/avatar.png` is a miss. The folder's own path may not hold one either: the root is opened by its path on every request,
  and the host agent would see an open that it never sheds at the rate of the requests, so the agent refuses such a folder as
  `root_forbidden` (at the apply, and again for where a moved link leads).
- **The disk cannot hold the agent up.** Every look and every read of a file runs on a blocking thread of the runtime, and the folders
  share a few slots of that pool (twice the workers, at least 8). A request that finds every slot taken waits up to 100 ms for one (a
  burst on a healthy disk is served), then goes to the application, or is answered `503` when `missing` is `not_found`, and is
  counted. A look or a read that has not returned in 5 seconds is given up the same way, and its slot stays taken until the call
  returns, so a disk that does not answer parks at most the slots and never the rest of the pool (the control link, compression and
  the key work). A download that cannot get a slot for the next read within 5 seconds ends the connection.
- The path looked up is the one the application would see: decoded, dot segments resolved, and with the path prefix taken off. A
  path outside the prefix is `404` before it gets here. A request with an `Upgrade` header is the application's.
- A directory: its `index.html` for a path that ends in `/` (the root included), else `308` to the path with a `/` when it has one,
  and a miss when it does not. There is no listing.
- The answer: the type from a table of extensions (`application/octet-stream` for the rest; text types carry `charset=utf-8`),
  `X-Content-Type-Options: nosniff`, `Last-Modified`, `ETag` (`"<modification time in hex>-<size in hex>"`), `Accept-Ranges: bytes`
  and the cache time. `304` for `If-None-Match` (weak comparison, `*` and lists) and, without it, `If-Modified-Since`. A `Range` of one
  span is `206` with `Content-Range`; several spans, another unit, a form that does not parse or an end before its start get the
  whole file; a span outside the file is `416` with `Content-Range: bytes */<size>`; `If-Range` keeps the range only for the file's
  strong tag or exact modification date. `If-Match` and `If-Unmodified-Since` are not evaluated.
- A body of 1 MiB or less is read whole and compressed like an upstream answer when the app has compression on (`200` only: a part
  and a `304` are not). Over 64 KiB the read runs on the disk slot of the lookup that found the file and fills memory made by the
  thread that sends the answer, so that the memory goes back to the system after it. A bigger one is sent from its open descriptor
  in 256 KiB reads, each written within the write timeout, and never past the size `fstat` gave: a file that grew is cut there,
  and one that is cut short ends the connection, which is how the client learns the body is incomplete. The memory held for a
  download is one read buffer, so it does not follow the size of the file.
  A `HEAD` answer reads nothing, and says nothing of an encoding (a `GET` for the same file may be compressed).
- The response header rules of the app (`resp_headers`) apply to every answer the folder gives: the file, a part of it, `304`, `308`,
  `404`, `405`, `416` and `503`, and the files kept in memory (those are made without the rules, so a change to them is in the next
  answer).
- A decision event for the answer carries the verdict action and the status of the answer. A request that is blocked, or that a
  per-path rule blocks, is never answered from the folder.
- Metrics: `wafio_waf_static_responses{status}` (`200`, `206`, `304`, `308`, `404`, `405`, `416`, `503`; a `404`, `405` or `503` is
  counted when the folder answers it, not when the request goes on to the application), `wafio_waf_static_bytes` and
  `wafio_waf_static_unavailable` (looks and reads that got no slot or no answer from the disk, those for the index files of FastCGI
  folders included).

## Response cache

An app with `cache` in its bundle entry keeps the answers of its application and sends them again without asking it. The control
plane sends the object only while it is on, with every number filled in; a number that is left out takes the default here too.

```json
"cache": {"enabled": true, "default_ttl_s": 3600, "stale_if_error_s": 600, "disk_bytes": 1073741824, "memory_bytes": 33554432,
          "max_object_bytes": 8388608, "session_cookies": ["MyAuth"],
          "rules": [{"prefix": "/blog/", "action": "cache", "ttl_s": 600, "signed_in": false}, {"prefix": "/admin/", "action": "bypass"}]}
```

`default_ttl_s` (0 to 365 days) is how long a file of a type that carries no secrets is kept when the application says nothing: `image/*`,
`font/*`, `video/*`, `audio/*`, `text/css`, `text/javascript`, `application/javascript` and `application/wasm`; 0 turns it off.
`stale_if_error_s` (0 to a day) is how long past its life a copy is still sent when the application is down, for an answer that names no
window of its own. `disk_bytes` is 16 MiB to 1 TiB, `memory_bytes` 0 to 4 GiB,
`max_object_bytes` 1 KiB to 64 MiB and no more than `disk_bytes`. `session_cookies` has up to 20 names of up to 64 characters
without spaces, commas, semicolons or `=`. `rules` has up to 50 rules; a prefix starts with `/`, has at most 256 bytes and no space, `?`
or `#`, and the longest prefix that matches the path decides. A `cache` rule keeps for `ttl_s` (1 second to 365 days) an answer that
does not give its own lifetime. With `signed_in` it also reads and fills copies for a signed-in visitor, and keeps the answer to a request
with a cookie that is not on the session list although the answer does not say it is for everyone: a rule shares what it keeps between all
visitors of its paths, so only a path that shows the same page to everyone should have it. A `bypass` rule sends the path to the
application unread and unstored. The top-level `session_cookies` of the app entry holds more names of session cookies; it joins the list of
`cache` and is read for compression too, with the cache off. A setting out of its range is refused with the code `invalid` and the name of
the setting; the app keeps the settings it ran with.

**Where.** Copies are kept in `/var/cache/wafio-waf` (the unit's `CacheDirectory`, mode 0700), in `<app id>/<2 hex>/<64 hex>`, with
the files being written in `<app id>/tmp/`. The directory must be a canonical absolute path outside `/var/lib/wafio-waf-agent` (the host
agent sheds the opens of a path like that only when it is canonical and keeps every open in the state folder), a directory (not a
link) owned by the user of the agent; group and other access is cleared. Otherwise the cache stays off, the start logs a warning that
names the directory and the cause, and `EdgeStatus` says `cache_dir_unusable` for every app. An app id that is not 1 to 64 letters,
digits, `-` and `_` has no cache (`invalid`, `app_id`). The feature `test-response-cache` reads the directory from
`WAFIO_TEST_CACHE_DIR`.

**One writer.** The process that holds `flock` of `cache.lock` in that directory stores, evicts and deletes; a reload's successor
that does not hold it serves what it reads and changes nothing, and takes the lock when the old process lets go. Every process builds
an index of the files from their headers when it starts, in the background; nothing is stored until it is built. The process that takes the
lock reads the directory again first (files the old process stored after the successor began count), then cleans: `tmp/`, names that are
not the agent's, the directories of apps that do not have the cache on in the newest bundle, copies past their life and the window they
allow after it, and what is over the quota. Switching the cache off, or taking the app out of the bundle, deletes its directory.

**Host.** When settings change, the sum of `disk_bytes` over the apps must be at most the free space plus what the cache holds minus 5 %
of the file system (`disk_too_small`, detail `<bytes allowed> <bytes asked>`), and the sum of `memory_bytes` at most a quarter of the
memory of the host or its cgroup (`memory_too_small`, detail the memory in bytes). The check runs when an app asks for more disk or
memory than it runs with (a new app asks for more than it has). If the sums do not fit, every app that asks for more is refused and
the others go on: settings are never reduced to fit, and an app that ran with other settings keeps them (`running_previous`). An app
that asks for the same or less, or only changes a rule, a lifetime or a cookie name, is always applied, so an operator can shrink a quota
on a full disk. An apply whose cache holds an index that is not built within three seconds does not check the disk.

**What is looked up.** Only a request the verdict allows reads or fills the cache, after the main host redirect and before the folder of
static files and the application. A request with a `log` or `monitor` verdict, an `Upgrade`, a method other than `GET` and `HEAD`, a body, a
length above 0 or `Transfer-Encoding` on a `GET`, `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override` (also with `_` for `-`, which
a CGI parameter makes the same header), a path under a
`bypass` rule, a path with `;` under any rule (`..;` is `..` to some servers), a path that the app's `response_decrypt_aes` or
`response_field_rules` rewrite, a `Connection` that names a header (anything but `close`, `keep-alive`, `upgrade` and `TE`), a key over
4 KiB (see "Key"), or a visitor who is signed in (see "Signed in") goes to the application as it is,
unread and unstored. Every
answer of that path carries `X-Cache`: `HIT` (from a fresh copy), `STALE` (from a copy past its life, see below), `MISS` (asked the
application, whether or not the answer was kept; a copy that the application confirmed with `304` is a `MISS` too, because it was asked),
`BYPASS`. A file of the static folder carries `BYPASS` too, but no counter has it: it is neither answered from the cache nor passed on. An
answer from the block page, the main host redirect, the path-prefix 404 and a challenge has none.

**Key.** The scheme (HTTPS when the agent ended TLS, else when the first value of the `X-Forwarded-Proto` of the peer is `https`, else HTTP), the host in lower case
without the scheme's own port, the request target the application gets, byte for byte (`?a=1&b=2` and `?b=2&a=1` are two keys), and the encoding
bucket (`br`, `gzip` or identity, from `Accept-Encoding` by the weights of "Compression"; `br` only with compression on). The copy's own `Vary` names, up to four of at most 256
bytes, add the values of those request headers (`Accept-Encoding` is the bucket); an answer that varies by `*`, `Cookie` or `Authorization`,
or by more than that, is not kept. The SHA-256 of the whole key names the file and the file holds the key, which is compared when it is read.
A request whose key without the `Vary` values is over 4 KiB (host and request target, with about a dozen bytes of the agent's own and the
headers of a trusted proxy) is not kept, as the agent holds host and target of every copy in memory. A search with many filters or a signed URL
stays well below that; a query of several thousand characters, such as a whole GraphQL document in a `GET`, does not.

**Headers a front-end writes.** With the cache on, what a peer says in `X-Forwarded-*` other than the three the agent writes itself
(`-For`, `-Host`, `-Proto`), `X-Original-*`, `X-Host`, `X-Rewrite-URL`, `Forwarded`, `Front-End-Https`, `X-Url-Scheme`, `X-Scheme`,
`X-Script-Name`, `X-Backend-Host`, `X-Real-Host`, `X-Request-Uri`, `X-Proxy-Url` and `X-HTTP-Host-Override` is not sent to the application
(HTTP and FastCGI), unless the peer is a proxy the route trusts (`trust_forwarded` and `trusted_proxies`): then they are sent and are part
of the key, and a request with more than 256 bytes of them is not cached. The agent's own lines replace the client's in every spelling (see
"Request headers to the upstream"). With the cache on the host is the agent's word, never the client's or a proxy's, because the key does
not hold what a proxy says there. The scheme is the word of any peer, trusted or not, so that an application behind a proxy that ends TLS keeps
being told so when the cache is turned on and no proxy is trusted. A proxy the route trusts is passed on as it wrote it (its first
line, unless the agent ended TLS), with the cache on or off, and with the cache on that value is part of the key. From any other peer the
value is sent as the key reads it, with the cache on or off: `https` over TLS or for a first value of `https`, otherwise `http`
(nothing, for FastCGI). A value of any other form cannot make a third kind of answer, and a spoofed `https` only chooses the key that real
ones choose.

**Signed in.** A request is signed in when it carries `Authorization` or a cookie whose name,
in any case, holds `sess` (`PHPSESSID`, `laravel_session`, `ASP.NET_SessionId`), starts with `wordpress_logged_in_`, `wp-postpass_`,
`remember_web_`, `remember-me` or `.AspNetCore.`, is `JSESSIONID` or `connect.sid`, or is one of the names the app gave. Compression uses
the same test. A signed-in request is never answered from a copy and never makes one: it goes to the application with `X-Cache: BYPASS`, and
counts as `bypass`. Only a `cache` rule with `signed_in` covers it: the request then reads and fills copies under that rule, as any
visitor's does. A file of the static folder is the same for every visitor and is sent to a signed-in one as to any other.

**What is kept.** An answer to a `GET` with no `Range`, with a status of 200, 203, 300, 301, 308, 404 or 410 and a lifetime: `s-maxage`, else
`max-age`, else `Expires` minus `Date`, else the `ttl_s` of the rule, else `default_ttl_s` for a file type, at most 365 days (a 404 or 410 needs
one of the first four, never the default). The request's own `Cache-Control` is ignored. The age of the answer counts against the lifetime: the larger of the
`Age` the application gave and the time since its `Date`, so an answer past its `Expires` is not kept, and an application whose clock is
behind by the lifetime or more has no copies. Never kept: `Set-Cookie`, `private`, `no-store` and `no-cache` (with or without a field list), a `Cache-Control` that does not
parse (a quoted string that is never closed too), more than 64 directives or a line over 4 KiB, a `Vary` as above, a body over
`max_object_bytes`, a head over 64 KiB, an answer in an encoding other than the request's bucket (see below), an answer sent in pieces
without a length, and an answer to a request with a cookie that is not on the session list unless the answer says `public` or has `s-maxage` or is of a file type while `default_ttl_s` is not 0; a rule alone does not allow it, as the cookie may
hold a login the agent cannot see, and only a rule with `signed_in` does. A request that may fill goes to the application with `Accept-Encoding` set to
the one coding of its bucket (`br` or `gzip`), or `identity`, in place of the visitor's list, so an application that compresses by itself answers in it.
With compression on, the bucket of a visitor who takes brotli is `br` (`gzip, deflate, br, zstd` is that bucket) and the agent makes `br` or `gzip`
of an answer that comes plain. With compression off the agent makes nothing, and `br` is no bucket, as many applications that compress by themselves
have gzip and no brotli: a visitor who takes gzip is in the `gzip` bucket, whatever else its list names, one who takes only brotli in the identity
bucket, and the application's own gzip answer is the copy. An application that answers in another coding anyway is passed on and not kept (it has no counter). The stored head is
what the application said without the headers of the connection (`Connection` and what it names, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`,
`Upgrade`), `Date`, `Age` and `X-Cache`, with compression's changes: compression runs before the copy is made, so each bucket has its own copy.
The response header rules (`resp_headers`) run on every answer as it is sent, FastCGI pages and copies included, so a change to them reaches stored
copies at once. A path's `response_decrypt_aes` and `response_field_rules` run on HTTP and FastCGI answers alike; such a path is never cached, and an HTTP answer it rewrites is read whole up to 64 MiB (a longer one is a `502`); a FastCGI one is read whole at any length. The copy is written behind the answer: the visitor does not wait for the disk.

**A copy that is fresh** is sent with `Age` (its age when it came plus the time here). `HEAD` is answered from the copy of a `GET`.
`If-None-Match` (weak comparison, `*`), else `If-Modified-Since` against the copy's `Last-Modified`, gives `304` with the headers a `304`
carries; one `Range` of a copy that is an identity `200` gives `206` (an unsatisfiable one `416`; several ranges, another unit or a form that
does not parse give the whole copy), and `If-Range` keeps the range only for the copy's strong tag or exact `Last-Modified`. A request
with a `Range` is looked up and never makes a copy. A 2xx or 3xx answer to `POST`, `PUT`, `PATCH` or `DELETE` ends the copies of the same
URL, in every encoding and variant, before the answer goes on.

**One fetch at a time.** A request that may fill (a `GET` with no `Range`) and finds no copy takes the lock of its key; every other request for that key waits for it up to 5 seconds and looks again, so
100 requests for a page that has no copy make one request to the application. The key is the primary key (scheme, host, target, bucket), as the
`Vary` names are not known before an answer. A request waits too when it cannot fill itself (a `HEAD` or a `Range`), and is
answered from the copy that comes in. A visitor who is signed in does not wait: the application is theirs. The lock is taken once the folder of static files has not answered the request, so files do not queue.
When the fetch ends with no copy made, every waiter is woken at once and the key is marked as not kept
for 30 seconds (the `max-age` of an answer that is `private` or `no-store`, at most 10 minutes), so the next requests take no lock, and the
waiters go to the application in parallel. The marks
are for an answer with no lifetime, a `Set-Cookie`, `private`, `no-store` or `no-cache`, a `Vary` that cannot be kept, an unparsed
`Cache-Control`, a status that is not kept (not a 5xx, which may pass, and not a `304` or `412`, which answer a condition and say nothing of the
page), an answer over `max_object_bytes`, an encoding the bucket does not name, and one sent in pieces. A refusal that depends on the visitor (a
request with a cookie that gets an answer that is not marked public) does not mark: it says nothing of the page, which another visitor may
get a copy of. The waiters of such a fetch are woken, one of them without a cookie takes the lock in its place and the others without a
cookie wait for it once more (up to 5 seconds again), so one visitor with a cookie that leads does not release the queue. A waiter with a
cookie goes on to the application after its first wait, as its answer may be refused the same way. If that second fetch ends with no copy
too, the rest go on in parallel. A wait that ran out is not repeated. A process that cannot store (a
reload's successor) takes no lock. A purge clears the marks.

**A copy that is past its life** is read and used in this order. Within the `stale-while-revalidate` of its answer it is sent at once as `STALE`
and one request in the background (the lock again, so one at a time) fetches the page and makes the copy fresh (an app runs at most 16 of
these at once, or an eighth of `max_conns` when that is less; past it the copy is sent and a later request tries again); only a request that may fill
starts it. Past that, a request that may fill and finds a copy with an `ETag` or a `Last-Modified` asks the application: the request goes on
with `If-None-Match` and `If-Modified-Since` of the copy in place of the visitor's own conditions, and a `304` renews the copy with the headers
it carries (not `Content-Type`, `Content-Encoding`, `Content-Length`, `Content-Range`, `Transfer-Encoding` or `Vary`) and its new lifetime; it is the
answer, as `MISS`. A `200` is a new answer and replaces the copy as any other. A `304` that sets a cookie, or whose new headers say the answer is
not to be kept, removes the copy; the visitor still gets the answer with the cookie. A `304` that is refused only for the cookie of the request
(not on the session list, and the answer is not marked public) leaves the copy as it is, neither renewed nor removed: the cookie says nothing
of the page, and the next visitor without it confirms the copy. A request that may fill goes to the application with none of the
visitor's own `If-None-Match`, `If-Modified-Since`, `If-Match`, `If-Unmodified-Since` and `If-Range`: the application is asked for the page to keep,
and a `304` or `412` for the visitor's condition would be no page. The answer is then held against the visitor's `If-None-Match` and
`If-Modified-Since` as a copy's is: `304` when the visitor holds that page, else the whole page. A request that cannot fill goes on as it is, with no question of the cache's and with its own conditions. When the
application cannot answer (it is down, times out, or says 500, 502, 503 or 504, with a length or in pieces), a copy within the `stale-if-error` of its
answer, else `stale_if_error_s`, is sent as `STALE`, with the decision event of a request answered with it. An answer with `must-revalidate`,
`proxy-revalidate` or `s-maxage` is never sent stale unless it names its own `stale-while-revalidate` or `stale-if-error`, and then only for the
window it names. A copy that can neither be confirmed nor stand in for the application (no `ETag` and no `Last-Modified`, no window left) is read
once, by the first request that finds it, and removed: that request is a miss, and no later one reads it. The refresh in the background ends at the
upstream timeout of the app, or after 60 seconds when the app has none, and gives up the lock then.

**Purge.** `CachePurge` removes copies from both tiers: `url` the copies of one address (every bucket and `Vary` variant), `prefix` those whose
path starts with the text, `app` everything. An address that starts with `/` names every host of the app, an absolute `http://` or `https://` URL
that host only (either scheme; the host is lower case). The agent reads the address as it reads the request target of a request before it keys a
copy: the path is decoded, `.` and `..` segments are resolved and the path is escaped again with upper-case hex, so `/wiki/Foo_(bar)`,
`/wiki/Foo_%28bar%29` and `/wiki/./Foo_%28bar%29` name one copy, and so do `/a%2db`, `/a%2Db` and `/a-b`. The query is kept byte for byte, except that `"`,
`<` and `>` are written `%22`, `%3C` and `%3E`; it is not sorted and its escapes are not changed, so `?a=1&b=2` and `?b=2&a=1` are two copies. `url`
is then compared byte for byte with the stored request target, query included, and `prefix` with its path alone. Every purge raises the app's purge count, and an answer whose fetch began before the raise is not stored, so a page
that was being fetched while the purge ran cannot bring the old copy back. The purge is acked once the index holds none of the copies and their files are
deleted (`not_in_bundle` for an app the bundle does not name, `cache_off` for one whose cache does not run, `invalid` for a scope or address that is not
accepted: not a path or an `http(s)` URL, a `%` in the path with no two hex digits after it, or a space or control byte). A process that does not hold the lock of the cache directory (a reload's successor) acks `busy`: it cannot delete files, and the control
plane asks again.

**Disk and memory.** A file holds a 64-byte header (magic, version, lengths, CRC-32, times), the key, the head and the body. It is
created with mode 0600 and `O_NOFOLLOW` in `tmp/` and renamed, without `fsync`; a file that a crash tore fails its length or its CRC. It is
read whole with `O_NOFOLLOW`, within 128 MiB of reads and writes in flight, where a copy counts until its client has it (a request that finds no room within half a second goes to the application); a copy that is kept
for a request that is waiting for the application holds its share of that budget until the request ends. A size, a CRC or a
key that differs deletes the file and is a miss, and so is a link or anything that is not a plain file. All disk work runs on blocking
threads, within the slots the static folders share. The index holds at most 200,000 entries for each app, and at most 192 MiB, counted as 700 bytes
for each entry plus the host, the request target and the `Vary` names of each key; this is memory besides `memory_bytes`. The indexes of all apps
together take what `memory_bytes` leaves of a quarter of the memory of the host or its cgroup, and an eighth of that memory at least. Each app with
the cache on has an equal part of this and takes more while the others leave it unused, up to 192 MiB; what the others then need it gives back at its
next store. With 192 MiB, addresses of 300 bytes on average still give 200,000 entries, longer ones give fewer. Past either limit the oldest copies
go, with their files, as past `disk_bytes`, and count as `evictions`; the same holds when the files are read again at a start. Both tiers evict by a
segmented LRU: new copies enter probation, a second hit moves a copy to the protected segment (four fifths of the quota, and of each limit of the
index), so a crawl only cycles probation. The disk holds `disk_bytes` and at most one more object while a store is being made. The memory tier holds
copies of up to 256 KiB from their second hit, up to `memory_bytes`
(0 keeps every copy on disk only). It also holds the answers of the static folder: a file of 1 MiB or less, as it was sent (compressed for the
bucket of the visitor, or not), is kept from its first read under a key of its path, device, inode, size, modification time, encoding bucket, whether the visitor is signed in, the browser cache time and the smallest compressed size. The folder
still looks the file up on every request, so a file that changed is another key; an answer for a range, a `304` and a `HEAD` are not kept. These answers share
`memory_bytes` and the LRU with the copies, and an app with no cache keeps none.

**A full file system.** Every minute the agent reads the free space of the file system under the cache directory. Under 5 % of it, no copy is stored
(`skipped_disk_full`), and the process that holds the lock pushes out the copies the apps use least, one app after another, until that much is free again
(`evictions`); a later look that finds room lets the stores go on. A write that fails with `ENOSPC` or `EDQUOT` is the same skip, never an error and never
visible to the visitor.

**Counters.** `EdgeStatus` carries the counters of an app whose cache runs (see below), and the metrics `wafio_waf_cache_requests{app,result}` (`hit_memory`,
`hit_disk`, `stale`, `miss`, `bypass`: since the agent started), `wafio_waf_cache_bytes{app,tier}` (`disk`, `memory`: now), `wafio_waf_cache_objects{app}` (now),
`wafio_waf_cache_evictions{app}` and `wafio_waf_cache_corrupt_files`.

Known limits. A write that a process without the lock answers (a reload's successor) drops the copies from its index and is remembered with its
second, up to 4096 URLs; the process that takes the lock deletes the files of copies stored in that second or before when it reads the directory
again. Past 4096 URLs it deletes every copy stored up to the last write. A `GET` whose answer was fetched before a `POST` to the same URL can still
be stored after the `POST` ended the copies of it. An answer from a request that waited for another's fetch and went on after a purge is not stored (its
purge count is older). The refresh in the background and the question of the cache are made as the request that started them, with its headers.

## Edge status and cache purge

An agent that applies the parts above sends `EdgeStatus` for the apps of the bundle in force. After a bundle is applied and when a
stream comes up it sends one for every app, so the control plane learns the generation each app runs: an app that has a part on (a
main host name, a path prefix, compression, static files or a cache) names the parts that run (`redirects`, `compression`, `static_files`,
`cache`, each `applied`, or `static_files` and `cache` `refused` with a code and a detail, see "Static files" and "Response cache") and, for
compression, what the app did in the last hour (answers sent compressed, answers that came in pieces and were not, and the bytes
saved); an app with no part on gets a status with no features and no counters. That is also how a save that switches the last part
of an app off is answered: the status at the new generation, with nothing running. Every minute while a stream is up the agent sends
the apps that have a part on again, with fresh counters; it does not repeat the others. The counters are kept in one-minute buckets
and the agent sends the sum of the buckets still inside the hour, not a total since start. An app that leaves the bundle gets no
status.

The cache of an app that runs (`applied`, or `refused` with `running_previous`) also carries `EdgeCacheCounters`: `requests` (every answer of the cache or the
application that carried an `X-Cache`, not a file of the static folder), `hits_memory`, `hits_disk`, `misses`, `bypass` (a request that was not looked up: a body, another
method, a `log` or `monitor` verdict, a path under a `bypass` rule, a key over 4 KiB or a signed-in visitor), `stale`, `stored`, `skipped_no_lifetime`, `skipped_private` (an answer that was
private, or that went to a visitor with a cookie and was not marked public), `skipped_too_large`, `skipped_streamed`, `skipped_disk_full`, `evictions` and `corrupt`, all over the last hour, and the
gauges `disk_bytes`, `memory_bytes` and `objects`. When the cache directory cannot be used every app gets `cache` `refused` `cache_dir_unusable`,
whether its cache is on or off; the agent sends the Hello feature `edge_cache` all the same.

A `CachePurge` (see "Response cache") is answered `invalid` for a scope or address the agent does not accept, `not_in_bundle` for an app the
bundle does not name, `cache_off` for an app whose cache does not run, `busy` for a process that does not hold the lock of the cache directory, else
done once the copies are gone.

## Switching inspection off

`semantic_policies.inspection_off` switches inspection off for the project, and a path exception's `inspection_off` does it
for that path: the request is allowed after the checks that never depend on the engines (body size limit, path
block, rate limits, flood, geo, bot, custom rules), with the message `inspection off: project setting` or
`inspection off: path exception`. Documents of version 1 name the switch `disable_semantic` (together with
`disable_rule_based`); `inspection_off` and `disable_semantic` mean the same here, and `disable_rule_based` alone
means nothing. `skip_coraza_when_clean`, the category entries `RFI`, `Method`, `Generic`, `Scanner`, `Protocol`,
`Multipart` and `SessionFixation`, a tuning rule's `skip_crs` and the body buffer limits
(`request_body_in_memory_limit`, `response_body_limit`) of version 1 documents are read and ignored. A tuning
`scan_mode` is `default`, `both` or `disabled`; `crs_only` and `semantic_only` read as `default`.

## Detector switches

Every detector has a key that the control plane can switch off. The key is read in three places, with the same
shape in each: the project's `semantic_policies.<key>.disabled`, a path exception's
`semantic_override.<key>.disabled` (which also switches the key back on for that path), and the names in a tuning
effect's `skip_semantic` (`"*"` names every key). A key a rules document does not mention is on. A key this agent
does not know is ignored and logged when it sits in a path `semantic_override` or a path tuning `skip_semantic`, and
ignored silently in `semantic_policies`; it never makes the agent refuse the document.

| Key | Category it reports | Detectors under it |
|---|---|---|
| `sql` `xss` `cmd` `php` `python` `lfi` `ssrf` `java` | SQLi, XSS, RCE, PHP, Python, LFI, SSRF, Java | The engine of the same name, with the fast paths and the probes that report as that category: server-side include directives (`xss`, `cmd`), script and upload names, system file paths and `WEB-INF` (`lfi`), out-of-band hosts (`ssrf`), PHP open tags in uploads (`php`) |
| `nosql` `ssti` `xxe` `deser` `ldap` `proto_pollution` | NoSQLi, SSTI, XXE, Deserialization, LDAP, PrototypePollution | The engine of the same name; XML and XPath probes and schema locations are `xxe`, serialized objects are `deser` and `php` |
| `jwt` `graphql` | JWT, GraphQL | Header attacks on a JWT; introspection and the batch limit (`graphql`) |
| `header_injection` | HeaderInjection | A line break behind a header, mail or cache command, in a value, a header, the path (decoded, escaped or hidden under base64) |
| `open_redirect` | OpenRedirect | A redirect parameter that names another origin |
| `prompt_injection` | PromptInjection | Instructions aimed at a language model; a hit in the address of a chat path blocks |
| `anomaly` | Anomaly | The User-Agent of a scanner, control characters and entropy in a long value, a query parameter the project has not seen before |

Every key that is switched off for a request (by the project, by the path or by a tuning rule; `"*"` is all twenty)
is listed as `engine_disabled:<key>` in the `coverage` text of the decision event. The mark is informational. It is not
a coverage gap, never raises a clean allow to a log line, is not counted in the partial-coverage metric and is not part
of `match_detail`.
Request smuggling, the route's invalid percent-encoding check and the features with their own settings (bot, geo,
flood, content scanning, custom rules) have no key.

## Log-only engines

A key also takes `action`: `semantic_policies.<key>.action` for the project and `semantic_override.<key>.action` for
a path. `"block"` and an absent key block, as always. `"log"` keeps the detection and drops the block: what the key
would have blocked becomes a LOG decision with the category, match detail and match source of the block (and the score of a strong detection of that category), the
request goes on to the upstream, and the key is listed as `engine_log_only:<key>` in the `coverage` text of the event.
An override that sets no action inherits the project's; `disabled` wins over `log`. Any other value is dropped at
load and logged, and the key keeps the action it inherits (block when none is set). Every key accepts it; `open_redirect`, `prompt_injection` and `graphql`
introspection only log in the scan, so `log` changes nothing for those.

A request is held only when every engine that still blocks finds nothing: the scan runs again as if the log-only keys
were off, and a block of another key stands. The held decision is not a block for the block policy or the IP jail, and
monitor mode records it as `log`. The blocks that belong to a key follow it: a prompt injection in the address of a
chat path (`prompt_injection`), a GraphQL batch over the limit (`graphql`), the User-Agent of a scanner (`anomaly`), an
out-of-band host (`ssrf`) and a WebSocket frame that an engine blocks. A tuning `skip_semantic` applies first.
Request smuggling, the invalid percent-encoding check, body limits, rate limits, geo, bot, content scan,
custom rules and the uninspected-content floor stay as they are.

A tuning rule (a custom tuning rule, or the `tuning` of a path exception) with `effect.action: "log"` holds every key the same
way for the requests it matches: the strong detection becomes a LOG decision that lists the key as `engine_log_only:<key>`.
The `weaken` effect of earlier versions is read as that action when it lowered scores (`score_multiplier` above 0 and below 1) or
raised the block threshold (a positive `threshold_delta.block`); any other `weaken` is ignored. There is no coverage mark for
a weakened engine any more.

## Weak detections

A weak detection is a LOG decision and the request goes on. `semantic_policies.record_weak_detections` (absent means true)
set to false lets it through with no decision. A strong detection that a log-only engine holds back is still a LOG, whatever
this key says.

## Documents of version 1

A rules document of version 1 still loads, and what it said about scores reads as follows. `thresholds.block` and
`thresholds.log` are ignored, except that a document whose `log` is not below its `block` (an absent or zero value reads as
the default, 80 and 150) and that has no `record_weak_detections` reads as `record_weak_detections: false`. A
`base_score` is ignored, in `semantic_policies.<key>`, in a path `semantic_override.<key>` and in `categories.<name>`, except
that a `base_score` of 0 on an engine reads as that engine disabled (not on `header_injection`, `open_redirect`,
`prompt_injection` and `anomaly`, which only switch), and a category of 0 as disabled on the engines that
fall back to it (`sql`, `xss`, `cmd`, `php`, `python`, `lfi`, `ssrf`, `java`) and name no base score of their own. A path
`rule_override` is ignored. `bot_protection.score_threshold` (default 150) is what the bot score is compared with in Score
mode; it replaces the block threshold. The per-engine `block_threshold` and `soft_threshold` are evidence thresholds and stay.

## Request body decoding

The engines do not read the `Authorization` and `Proxy-Authorization` headers, which hold passwords and tokens. An
application that uses a user name or a claim from them checks it itself.

The content of a file in an upload field is not checked for SQL injection or scripts. It is checked for web shells and,
with [content_scan](#upload-hash-scan) on, against known malware. An application that imports a file checks its values
itself.

The engines inspect a decoded copy of a request body; the application behind the agent gets the bytes the client sent.
An application may read one body in more than one way, so each further reading below is inspected on its own, with the
custom rules and login protection, and the strictest verdict wins. A request is counted once by rate limits, flood and
login protection.
`Content-Encoding` values `gzip`, `x-gzip`, `deflate` (zlib-wrapped or raw) and `br` are decoded, up to three stacked
codings. All of it is Rust: `miniz_oxide` inflates the deflate data, the `brotli` crate decodes brotli, and the gzip and
zlib framing (headers, member trailers, checksums) is checked in `crates/bodyinspect/src/decode.rs`. Coding names are
compared without ASCII letter case, without quotes around them and without parameters, and `x-deflate` is `deflate`.
A body that starts as gzip is unpacked as gzip and one that starts as zlib is unpacked as zlib, whichever of the two
names it carries. Any other coding (`zstd`, `compress`, a name the agent does not know) is not decoded: the body is
inspected as it arrived and the decision carries `body_content_encoding:<name>`.

Limits: the decoded copy is at most 8 MiB or the route's body limit, whichever is smaller, and at most the larger of
256 KiB and 100 times the size on the wire; a body that would grow past that is cut there (`body_decompress_limit`). A
body that does not decode, including a gzip or zlib stream with a bad checksum or bytes after its end, is inspected as
received (`body_decompress_error`), and what it unpacked to before the failure is a further reading.
`WAFIO_BODY_DECODE_BUDGET_BYTES` (default 64 MiB, 0 disables) caps the memory of decodes and their copies in flight. A
request that finds it taken waits until there is room, before it takes a detection slot; those that wait take their turns
in the order in which they came. A body that does not fit is inspected as received (`body_decompress_budget`).

A request whose client closes the connection while it waits (for that room, for room to read a body back from its file, or for a
detection slot) leaves the queue. It is not inspected and not forwarded, it gets no answer and no decision event, and it counts
once toward `l7_flood`. A client that closes only its sending side while its request waits counts as gone, as in nginx by
default. One whose next request already fills the read buffer counts as still there. The connection of a body that is
refused for its length is not watched. A request that need not wait is inspected and forwarded
whether or not its client is still there. The metric `wafio_waf_requests_left_waiting_total{app}` counts the requests that left,
and the log has a warning with the number since the last one, at most one a minute for each app.

The further readings are below. When one of them decides, the preview of the decision event shows that reading and the
match detail says which it was (`body_as_sent:<coding>`, `body_unpacked_start:<coding>`, `body_read_as_text`).

- The text in the bytes of a compressed body as they were sent, for an application that does not read
  `Content-Encoding`: the pieces of UTF-8, split at invalid bytes, that hold at least 12 characters in a row with no
  control character among them. For a body over 32 KiB as sent the number is larger, one more for each doubling (19 at
  5 MiB), since a longer stretch of compressed data holds longer runs by chance. NUL, vertical tab, form feed and the no-break space are read as spaces. Where something
  is left out, two bytes that are no text stand for it. The rest is compressed data, which would match patterns by chance. What is left may still be only noise, so a custom rule condition that
  asks what a body lacks or how short it is, script rules, and the coverage marks for binary bytes do not apply to it.
- The text of a document that starts as UTF-16 or UTF-32, of a urlencoded form written so, or of an XML document in
  EBCDIC (code pages 037, 500, 1047) or one whose XML declaration is followed by such an encoding. A document in a code page the agent has no table for carries
  `body_xml_encoding:<name>`.
- The UTF-7 decoding of a body whose `Content-Type`, or the `Content-Type` of one of its multipart parts, names UTF-7.
- In a body declared as a file (`image/*` except `image/svg+xml`, `video/*`, `audio/*`, `font/*`,
  `application/octet-stream`, zip, PDF, tar, gzip), text that begins as a document: JSON, an HTML page, an SVG image, a
  multipart body, or text in base64. A hit there is logged with `body_declared_binary`, and refuses the request only under
  `on_uninspected: block`. A file whose start reads as JSON or form text, or as XML data, is inspected in full.

The C code in the binary is the TLS provider (`ring`) and the allocator (`mimalloc`). Gzip answers are encoded in Rust, by
`miniz_oxide` with the CRC-32 of `crc32fast` (see "Compression"). `pingora-core` still switches the zlib-ng backend of `flate2`
on, so `libz-ng-sys` is in `cargo tree`, but nothing in the agent calls it and the linker drops it: on a binary of the
conformance profile, `nm wafio-waf-agent-open | grep zng_` prints nothing. `cargo tree` also lists `zstd-sys` under
`pingora-core`; nothing calls it either, and `nm wafio-waf-agent-open | grep ZSTD_` prints nothing.

## Protocol file

`proto/agent/v1/agent_control.proto` is a copy of wafio-cp-backend's `shared/proto/agent/v1/agent_control.proto`;
`proto/SOURCE` names the tag it was copied at and its sha256. `crates/proto/build.rs` compiles it with `protox` and
`tonic-prost-build`, so no `protoc` is needed. A protocol change starts in wafio-cp-backend; then run
`scripts/sync-proto.sh <tag>` here. `scripts/sync-proto.sh --check` is part of the gate.

`crates/proxy/tests/data/` holds copies of the files of wafio-cp-backend `test/frontend-fixtures` that the tests read, and
`proto/SOURCE` records the sha256 of each. `delivery-checks.json` is the table of the checks of the main host name, the path prefix,
the backends by path and the compression size: `crates/waf-agent/src/agent/tests/edge.rs` and, for the backends,
`crates/proxy/tests/path_upstreams.rs` run every case of it, because the agent is never stricter
than the control plane (a case that passes there must pass here, or a bundle it sends would be refused whole). `--check` compares the sha256 values always, and the files with those of the checkout
when one sits next to this repository (`WAFIO_CP_BACKEND` names another place); the gate host has no checkout, so run it once in a
shell next to the checkouts too. `scripts/sync-proto.sh <tag>` copies them again. `scripts/test-sync-proto.sh` tests the script.

`CertificateInstall` carries a private key, and prost ignores the proto's `debug_redact`. So `build.rs` leaves out the
derived `Debug` of that message and `crates/proto/src/lib.rs` writes one that prints the ids, the leaf digest and the
two byte lengths, which makes the `Debug` of `ServerMessage` safe too. The same file gives the message a `Drop` that
zeroes `key_pem`, so a key does not stay in freed memory however the message ends: installed, refused, drained from a
closing stream or dropped by a panic. This is best effort: tonic keeps its own decode buffer.

## Release

The release bundle is made by wafio-release `scripts/release.sh <version> --waf-agent <binary>`, which takes the
baseline binary and the notice files that `scripts/build-dist.sh --container` of wafio-semantic-engine writes into one directory;
the script checks the binary against `VERSION` and `SHA256SUMS` there and refuses the x86-64-v3 build, a binary that does not
carry the engine (the agent of this repository alone), and a binary that names a glibc above 2.28 (`WAFIO_MAX_GLIBC`). The bundle layout (`wafio-waf-agent`, `systemd/wafio-waf-agent.service`, installer,
notices) is defined in wafio-release `deploy/BUNDLE.md`. The gnu binary links the glibc of the build host, and the
highest `GLIBC_` version it names is the oldest glibc it starts on; the build prints that version and the bundle
installers refuse an older host.

Supported distributions are the ones the release binary was started on (container images, 2026-11-16): AlmaLinux 8.10,
Rocky Linux 8.9, Debian 11, Ubuntu 20.04, Rocky Linux 9.3, Ubuntu 22.04, Debian 12, Ubuntu 24.04 and Debian 13. Ubuntu
18.04 (glibc 2.27) and CentOS 7 (glibc 2.17) are refused. Others with glibc 2.28 or newer should work and have not been
started. Only the Ubuntu 24.04 build host ran the agent under systemd, as a transient user service; the other
distributions ran it in a container (`deploy/BUNDLE.md` has the table). A customer server that still runs version 1 has
the Go agent until it takes a release made this way.

## Layout

```
Cargo.toml  Cargo.lock       workspace of 18 crates
crates/
  waf-agent                  the library and the binary wafio-waf-agent-open: flags, run loop, bundle apply, key directory, uploaded and ordered certificates, reload
  control                    gRPC link to the control plane, bundle cache, telemetry
  proxy                      per-application reverse proxy and WebSocket handling, HTTPS listeners and certificates, main host redirect, path prefix, compression, static files, response cache
  application                request analysis pipeline, in-memory block and rate-limit stores
  engine-api                 the engine boundary: scan configuration, finding names, coverage marks, the Engine trait
  engine-abi                 the C interface to an engine in a shared library: structs, symbols, header, encodings
  engine-loader              loads and checks the library and presents it as an Engine; the only crate with unsafe for it
  engine-fake                a fake engine for the tests of the other crates
  engine-rules               rules JSON, path exceptions, custom rules, bot checks, script rule budget
  agent-io, agent-pages      FastCGI, client IP trust, IP jail, WebSocket scan, challenge pages
  bodyinspect, domain, geo, lru, malware, bytetext   request bodies, shared types, GeoIP,
                             bounded LRU, malware hashes, byte-level text helpers (UTF-8, URL, HTML, patterns, transforms)
  proto                      generated gRPC client and server
proto/                       vendored protocol file and its SOURCE
scripts/                     ci-local.sh  build-dist.sh  gen-test-certs.sh  gen-notices.py  sync-proto.sh  check-ai.sh  advisories.py  advisories.allow  test_advisories.py  test_gen_notices.py  pebble.sh  acme-gate.sh  test-acme-gate.sh  test-sync-proto.sh
scripts/notices/             notices.json and the licence texts that gen-notices.py puts into NOTICES.txt
tools/core-gen               Go generators for the bytetext Unicode and HTML entity tables
```

## License

Copyright (C) 2026 Wafio. This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License, version 3 only, as published by the Free Software Foundation. It comes without any warranty. The full text is in `LICENSE` (SPDX: `GPL-3.0-only`). The notices of third-party code, including code adapted from other projects, are in `NOTICES.txt`, which `scripts/gen-notices.py` generates and every bundle carries.
