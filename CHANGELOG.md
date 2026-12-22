# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.15.0] - 2026-12-22

### Added

- **Coop-threaded guests** — the runtime enables cooperative thread
  switching for `wasm32-wasip3` components and maps the component file
  once for both `info` and compilation, so heavy components start faster.
- **SEP-2640 Skills over MCP** — a component embedding an `act:skill`
  package now serves `skills/list`, `skills/get`, `resources/read` and
  `resources/directory/read` over stdio and Streamable HTTP, with
  SEP-2549 cache hints on every list.

### Changed

- **wasmtime 50 → 52, stock again** — the temporary pin to a PR #15200
  backport fork is gone: wasmtime 52 cures the concurrent-engine
  scheduler bug that wedged coop-threaded guests, and a scrape smoke
  (render of example.com) passes on the unpatched runtime.
- **rmcp 3.10 → 3.17** — MCP clients on protocol revision 2026-07-28 are
  served stateless (protocol version in per-request `_meta`, per
  SEP-2567); peers on older revisions keep the `initialize` handshake.
  wasmparser and toon-format bumped along.

## [0.14.6] - 2026-10-08

### Fixed

- **Token expiry mid-upload** — a registry bearer token is a short lease
  (zot's is five minutes), and a layer large enough to outlive it — servo's
  120 MB is ~5 min from a CI runner — died with a `401` partway through the
  chunked upload. Every request of a push now re-mints the token once on a
  `401` and retries, and the refreshed lease covers the manifest PUT and
  the extra tags that follow.

### Added

- **Plain-HTTP loopback registries** — pushes and pulls against `localhost`,
  `127.*.*.*` and `[::1]` now speak `http://` (oras' rule, not Docker's
  flag), which also makes the push path testable against a plain stub; a
  wiremock regression test reproduces the expiry-mid-upload failure end to
  end.

## [0.14.5] - 2026-10-07

### Added

- **Chunked blob uploads** — `act-build push` now sends layers over 8 MB as
  4 MiB OCI chunked sessions instead of one monolithic request, so large
  components (python-env at 47 MB) no longer die with a Cloudflare 524
  behind proxies that time out long uploads. Registries without chunked
  support fall back to the monolithic upload automatically.
- **Wasmtime compilation cache** — compiled components are cached on disk
  (`ACT_WASMTIME_CACHE_DIR`, default `~/.cache/act/wasmtime`), so a
  component is compiled once per machine rather than once per process.
  The cache is on by default; a failed cache only costs compile time and
  degrades to a warning.

### Changed

- The whole hclient family bumped together (0.1.0-alpha.18 line) — brings
  the `ErrorKind::Uri` / `ErrorKind::Body` classification the registry
  push path relies on
- rmcp 3.4.0 → 3.5.0; act-types 0.14.1 → 0.14.2

### Fixed

- Consent prompt no longer repeats the credential key when the summary
  already names it

## [0.14.4] - 2026-10-03

**Upgrade: the sandbox engine in 0.14.3 has twelve known vulnerabilities.**
This release closes them all by moving to wasmtime 49.0.2. Two raise the
declared minimum Rust to **1.99** (from 1.98); consumers pinning `rust-version`
below that should stay on 0.14.3 until they can move.

### Security
- **wasmtime 49.0.0 → 49.0.2, closing RUSTSEC-2026-0313…0316 and 0320…0327** —
  twelve advisories against the engine 0.14.3 shipped. The sharpest:
  a native stack buffer overflow from an unvalidated async-lifted callback
  result count (0327) — the component-model-async path every ACT tool runs on
  — plus GC heap corruption via mis-typed tag imports and missing rooting
  across `try_call` (0325/0326), a wasi:http panic on a zero timeout,
  `poll_oneoff` fuel circumvention, host memory blowup when a guest has no
  stdio, `fd_readdir` leaking uninitialised padding into guest memory, and a
  host panic on wasip3 timestamps before the epoch.

### Added
- `act_store::Store::forget` — removes a component, its referrers and their
  blobs from the local store.

### Fixed
- Consent asks answered by a standing grant are now attributed to `policy`,
  not to the user — the audit trail no longer claims a person decided when a
  standing grant did.

### Changed
- **Minimum Rust is now 1.99** (was 1.98). Nothing in CI verifies the floor;
  it is the declared promise only.
- Lint suppressions migrated from `#[allow]` to `#[expect]` across the
  workspace — 28 stale suppressions surfaced and were removed instead.
- README opens with what ACT is, the live in-browser demo and a terminal GIF.

## [0.14.3] - 2026-09-26

A security fix for the capability policy: upgrade if you grant or deny
network access by host.

### Security
- **A host rule can no longer be sidestepped by respelling the host.** Hosts
  were compared as strings, so a deny on `127.0.0.1` let `127.1`,
  `2130706433`, `0x7f.0.0.1` and `0177.0.0.1` through (the system resolver
  reads all of them as `127.0.0.1`), a deny on `evil.com` let `evil.com.`
  through, and `[0:0::1]` slipped past `[::1]`. Both sides of every host
  comparison — `wasi:http` and `wasi:sockets`, allow and deny, and the IP
  literal a CIDR rule is checked against — are now canonicalised first:
  names lowercased without a trailing dot, IPv4 in any `inet_aton` form
  written as a dotted quad, IPv6 in its canonical text.

## [0.14.2] - 2026-09-26

**Upgrade from 0.14.1: it ships a DNS parser with a known vulnerability.**
This patch release also adds one variant to a public enum in `act-policy`
(`PolicyError::Shorthand`): code that `match`es `PolicyError` exhaustively
stops compiling on `cargo update`; pin `=0.14.1` of the library crates to stay
where you are. The `act` and `act-build` binaries are unaffected.

### Security
- **`domain` 0.12.3 (RUSTSEC-2026-0310).** `act` parses the SVCB/HTTPS DNS
  answers it looks up before connecting with the `domain` crate; 0.12.2 could
  panic or exhaust CPU and memory on a malicious DNS response. Every 0.14.1
  binary is affected.

### Added
- **`--allow` / `--deny` take a short rule**: `--allow 'fs=/data/**'`,
  `--allow 'http=https://api.example.com'`, `--allow 'sockets=db.local:5432/tcp'`,
  `--deny 'fs=/data/secret/**'`. Each is exactly one `--grant` rule, parsed by
  the capability's provider; filesystem rules are read-write unless `:ro` is
  given, and never exceed what the component declared. A constrained `--deny`
  narrows whatever the other layers granted and never grants; a constrained
  `--allow` keeps the deny rules the profile or config set for that class.
  `--deny 'http=169.254.0.0/16'` blocks a range; `--allow` on http takes hosts
  only, since a range there would grant nothing. A rule on a pattern id
  (`db:*=…`), a mistyped fs mode (`:RO`, `:r`) and stray whitespace are errors
  rather than rules that never match.
- **Class aliases** `fs`, `http`, `sockets`, `creds`, accepted in flags, in
  `--grant` keys and in `[policy]`. Output always shows the full id.
- `run`/`call`/`info --help` list the capability classes and their shorthand.
- The audit's "declared but not granted" warning is followed by the flag that
  would grant the class.

### Changed (library API)
- `act-policy`: `PolicyError` gains a `Shorthand` variant, and
  `CapabilityProvider` gains `shorthand_help`, `parse_shorthand` and
  `parse_shorthand_rule` (all with defaults). `act-runtime`: `AuditLayer`
  gains `with_grant_hint`.

## [0.14.1] - 2026-09-25

**This patch release changes the public API of two library crates.**
`act-policy`'s `PendingConsent` gains a field (`asked_by`), `act-runtime`'s
`ConsentRequest` gains one (`ask`), and `act-runtime`'s
`PolicyFilesystemCtxView` loses one (`mode`). Code that builds either of the
first two with a struct literal, or reads the third, stops compiling on
`cargo update`; pin `=0.14.0` to stay where you are. The `act` and
`act-build` binaries are unaffected.

### Added
- **wasip3 components get a filesystem, held to the grant.** In 0.14.0 a
  component built for `wasm32-wasip3` got no filesystem under any grant — not
  even `--allow wasi:filesystem`. Now every p3 path operation (`open-at`,
  `stat-at`, `rename-at`, `link-at`, …) is checked exactly as for wasip2: the
  grant's allow rules and `ro`/`rw` modes, `ask` prompting, and a decision in
  the audit trail for each. Reads and writes stream through
  `read-via-stream` / `write-via-stream` as usual.
- **Consent for hosts serving many agents** (`act-policy`, `act-runtime`).
  `ConsentQueue::changes()` announces when the set of waiting questions
  changes, so a window can redraw instead of polling. A question can name the
  agent that asked (`ConsentQueue::ask_for`, `PendingConsent::asked_by`), shown
  to the person deciding and never used for the decision.
  `DecisionCache::per_call()` keeps an "allow once" answer for one call rather
  than the whole run. `act` itself keeps the run-scoped cache and its prompts
  are unchanged.

### Changed (library API)
- `ConsentRequest` carries the structured `ask` beside the rendered line, and
  the `*_servicing_consent` answer callback receives it.
- `PolicyFilesystemCtxView` no longer has a `mode` field; it only drove the
  removed p3 preopen kill-switch.

## [0.14.0] - 2026-09-23

One HTTP stack instead of two. `act` and `act-build` now talk to OCI
registries over the same hclient transport that already carried everything
else, and the second client stack is gone from both binaries. Nothing about
how you call them changes; the registry path underneath is new, which is why
this is a minor release rather than a patch.

### Changed

- **Registry pull and push run on a new OCI client built over hclient,
  replacing `oci-client`.** `act pull`, `act run`/`call`/`info` on OCI refs,
  and `act-build push` all go through it: the bearer-token exchange (with
  credentials when a registry asks for them), manifests, blobs, and the
  referrers that carry sigstore signatures. What goes on the wire is unchanged:
  pushing the same component yields byte-identical manifest, config and layer
  digests before and after the switch.
- **Smaller binaries.** Dropping `oci-client` removed `reqwest`, `hyper-rustls`
  and `aws-lc-rs` from the dependency tree. Measured on the CI-built
  `linux-x86_64-gnu` binaries: `act` 48.4 → 44.3 MiB, `act-build`
  14.3 → 9.7 MiB, down by about a third for a tool that only ever needed a
  client to reach a registry.
- **wasmtime 49** (from 48). No behaviour change for components; the
  filesystem, HTTP and sockets capability suites pass unchanged.
- **Dependencies refreshed**, including `oci-spec` 0.10, `wasm-tools` 0.259,
  `getrandom` 0.4, `dirs` 7 and `base64` 0.23. `dirs` decides where the config
  and credential store live; the functions `act` uses return the same paths in
  7 as in 6 on Linux, macOS and Windows, so existing config and stored
  credentials stay where they were.

## [0.13.2] - 2026-09-18

### Fixed

- **Outbound HTTP/2 requests no longer carry a `Host` header.** HTTP/2 conveys
  the destination in `:authority`; `Host` alongside it states the same fact
  twice, and front-end proxies disagree about that pair. Measured upstream
  against an nginx-fronted origin, the identical request succeeded 10/10
  without the header and 3/8 with it — the failures arriving as a generic 400
  the origin application never saw. A component using `wasi:http` was the
  sharpest case: the host synthesises `Host` from the component's authority and
  has no say in the protocol, since ALPN negotiates h2 on its own. The symptom
  was an intermittent 400 from a server that was working, with nothing in the
  audit trail to explain it.

### Note on 0.13.1

0.13.1's entry claimed release binaries were "about 30% smaller". That was
wrong: the released 0.13.0 binaries were already stripped by the release
pipeline, and measuring a local `cargo build --release` instead is what
produced the 69 MB figure. `act-linux-x86_64-gnu` was 48.2 MB in 0.13.0 and
48.4 MB in 0.13.1. The `strip` setting added then aligns local builds with
released ones; it changed nothing for anyone downloading a binary.

## [0.13.1] - 2026-09-18

A patch release: three fixes, each for something that failed outright, plus a
download a third smaller.

### Fixed

- **Tool lists are accepted by strict MCP clients again.** A `tools/list`
  response omitted the SEP-2549 cache hints (`ttlMs`, `cacheScope`), and a
  client that validates them as required rejected the entire list with
  `Invalid result for tools/list` — the server looked broken while being
  perfectly reachable. Claude Code validates them, so this was the difference
  between every ACT component working over MCP and none of them.
- **`act pull` no longer fails on large components.** Blobs over roughly a
  megabyte aborted with `tls: received plaintext buffer full`, a backpressure
  bug in the TLS layer where rustls' "drain the plaintext first" signal was
  treated as a hard failure. It needed HTTP/2 *and* TLS together to appear,
  which is why it hit exactly the components worth caching and nothing smaller.
- **RUSTSEC-2026-0285 (rustls).** TLS 1.3 handshake messages were accepted at
  the wrong encryption level when they followed a key change in the same
  record, against RFC 8446 §5.1. A network attacker could not alter or complete
  a handshake — the transcript stays authenticated — but a peer could send in
  plaintext what should have been encrypted without the connection being
  refused. Closed in both copies of rustls this binary carries.

### Changed

- **Release binaries are about 30% smaller** — `act` 69 MB → 49 MB,
  `act-build` 18.7 MB → 14.3 MB. The symbol table is now stripped, and nearly
  all of it was mangled names from the embedded WebAssembly compiler. A panic
  backtrace from a release build now prints `<unknown>` for each frame; the
  error message itself is unchanged, and the audit trail is unaffected.

## [0.13.0] - 2026-09-15

Argument validation moves into the host, and the HTTP stack moves to hclient.
Both change observable behaviour: read the first entry under **Changed** before
upgrading a component that was passing arguments its schema did not describe.

### Added

- `act completions <bash|zsh|fish>` writes a shell completion script to stdout,
  generated from the same definition the binary parses with.
- `act man -o <dir>` writes man pages for `act` and every subcommand.

### Changed

- **The host now validates tool arguments and session args against the
  component's own JSON Schema, before the component is reached** — required by
  `ACT-SPEC` §6.4 and `ACT-SESSIONS` §2.1, and previously not done. A call
  whose arguments do not match the declared schema is refused with
  `std:invalid-args`, shaped exactly like the error the component would have
  returned. **This can reject calls that worked in 0.12.0**, if a component's
  schema and its real arguments had drifted apart. A schema that fails to
  compile disables checking for that tool with a warning rather than failing
  every call, and a `$ref` in a guest schema is never fetched over the network.
- All outbound HTTP — the OAuth flow, OCI registry access, `act-build`'s WIT
  fetch, and the `wasi:http` host — now goes through `hclient`. The capability
  ceiling is enforced on every redirect hop, not just the first request.
- **Released glibc binaries and wheels now require glibc 2.34 or newer**
  (Debian 12, Ubuntu 22.04, RHEL 9); the riscv64 wheel requires 2.39. npm
  packages are unaffected — they ship musl binaries and carry no floor. This is
  now a documented product requirement, asserted in CI. Older distributions are
  covered by the musl builds.
- `act-policy`: a consent question carries a `subject_id` alongside its display
  name, and `resolve` returns the question it answered instead of a bare bool —
  so an embedder can store a decision against something more durable than a
  renameable label. Source-breaking for anything embedding `act-policy`.

### Fixed

- `act secret set` and `act login` no longer echo the credential on Windows,
  where the prompt used to announce that it was about to display the secret and
  then display it. Terminal echo is now restored on every exit path, including
  a panic — previously an interrupted prompt could leave the terminal mute.

## [0.12.0] - 2026-08-27

Two breaking changes and a new subsystem. `act` gains credentials: a host-side
store components read from, so a secret reaches a component without passing
through the agent's context.

### Removed

- **ACT-HTTP, the REST binding.** `act run --http` and a bare `--listen` no
  longer serve `/info`, `/tools` and `/sessions`. MCP is ACT's transport: use
  `--mcp` for stdio, or `--mcp --http` for Streamable HTTP at `/mcp`. `--http`
  alone now fails naming the replacement rather than serving a different
  protocol on the same flag. All 22 components and both templates had already
  migrated. The SSE streaming path and the `Transport::Http` audit variant went
  with it.

### Added

- **The credential store (`act:credentials@0.1.0`).** A component declares the
  capability, imports the store and asks for a key inside its own profile; the
  agent learns which credentials exist and never their values. An undeclared
  class is denied and no grant widens it.
- **`act secret set/list/rm`** — out-of-band provisioning. A credential is a set
  of named fields, named by whoever stores it. There is deliberately no
  `act secret get`: nothing prints a stored value.
- **`act login`** — provisions from a component's own `[[std.credentials]]`
  declaration, so the user need not know what it wants. Prompts hide what they
  read, mark a component's own wording as foreign, and skip optional fields on
  an empty answer.
- **OAuth 2.1, acquisition and refresh.** RFC 9728/8414 discovery from the
  resource identifier, RFC 7591 dynamic client registration per issuer, PKCE
  S256, RFC 8707 `resource`, and a loopback callback that validates `Host`.
  `state` and the RFC 9207 `iss` check both run before the code reaches any
  token endpoint. Expiring tokens are renewed silently, host-side, under a
  per-key lock and an advisory file lock; a refresh token never reaches a
  component.
- **`act:consent/consent-authority`**, semantic capability classes gated on
  declaration before mode, and an out-of-band consent queue.
- **Three crates published for the first time:** `act-runtime` (the embeddable
  wasmtime host), `act-mcp` (the ACT-to-MCP projection) and `act-credentials`.

### Changed

- **The wasmtime host and the MCP projection moved into their own crates.**
  Anything that reached into `act`'s internals for them now depends on
  `act-runtime` or `act-mcp`.
- wasmtime 48; the workspace declares `rust-version = "1.98"`.

### Fixed

- A component that never returns from `open-session` no longer hangs the host.
- Transport metadata now reaches `list-tools`.
- A store that fails to decode reports a host-authored string instead of one
  quoting the stored value back to the component.
- Provenance records a component's name and version.

## [0.11.1] - 2026-08-12

### Changed

- The audit trail moved out of the separate `act-audit` crate into `act-cli`
  itself, as the `audit` module. It had one consumer and no external one; this
  workspace keeps a crate separate when a second consumer exists — `act-policy`
  has one in the browser runtime, `act-store` has one in act-toolserver — and
  uses a module otherwise. Behaviour is unchanged.
- `act-policy-wasm` is no longer published to crates.io. It is the wasm-bindgen
  wrapper compiled into the browser runtime bundle, not a library anyone
  depends on from the registry.

### Fixed

- **0.11.0 never reached crates.io.** Its publish step failed: trusted
  publishing cannot create crates that do not yet exist, and both `act-audit`
  and `act-policy-wasm` were new. `cargo install act-cli` consequently still
  served 0.10.1. Folding one crate away and unpublishing the other removes both
  from the registry path, so 0.11.1 is what delivers everything 0.11.0
  announced to crates.io users. The npm package and the Docker images published
  normally at 0.11.0 and are unaffected.

## [0.11.0] - 2026-08-11

### Added

- **Structured audit trail.** A new `act-audit` crate records what a component
  actually did: every tool call opens an envelope span, every capability
  decision (`wasi:filesystem`, `wasi:http`, `wasi:sockets`) is logged with the
  rule that matched, and the ceiling resolved at instantiation is recorded up
  front. It is on by default and writes to stderr, filtered independently of
  `RUST_LOG` — only `--no-audit` or `[audit] enabled = false` turns it off.
  `--audit-args` records full tool arguments instead of a digest; session
  arguments are never recorded. Audit lines escape control characters, Unicode
  bidi controls and every interpolated value, so a component cannot forge one.
- **W3C trace context propagation** from MCP `_meta` into audit records, with
  key-forgery protection on the argument metadata channel.
- **Compressed OCI blob pulls** — `Accept` negotiation, gzip/brotli/zstd
  decompression, digest verification, and connection reuse over HTTP/2.
- **Browser policy engine** — `act-policy` is wrapped as a policy decision
  point for the web runtime.

### Changed

- **The ACT → MCP projection is now lossless.** `error.kind` and error metadata
  survive both error paths under `dev.actcore/error-kind` — in `ErrorData.data`
  for an early error and in the result's `_meta` for a mid-stream one — so a
  client can finally tell a denied capability from an internal fault. A single
  structured content part decoding to a JSON object also populates
  `structuredContent`, and each content block carries its part's mime type and
  metadata in its own `_meta`. Metadata keys in the `std:` namespace are
  respelled to the `dev.actcore/` prefix when they cross into MCP's `_meta`
  field, whose grammar does not admit `:`; the argument metadata channel is
  exempt and keeps `std:` spellings, and the legacy `std:session-id` spelling
  is still accepted inbound.
- **Wire change:** the synthesized `open_session` / `close_session` tools now
  publish `_meta.dev.actcore/session-op` instead of `std:session-op`. The old
  spelling was not a valid MCP `_meta` key name. No consumer of the old key is
  known, but a client reading it will notice.
- Upgraded wasmtime to 47 (`wasmtime`, `wasmtime-wasi`, `wasmtime-wasi-http`),
  rmcp to 3.1, and wasmparser/wasm-encoder to 0.252. No host API changes were
  required; MSRV stays at Rust 1.94.

### Fixed

- Ask-mode consent works again under MCP revision `2026-07-28`.
- `act inspect tools` respects `--no-audit` and `--config`.
- `act-build init` scaffolds Rust components against act-sdk 0.14 and no longer
  adds a direct `wit-bindgen` dependency, which the SDK's `#[act_component]`
  macro has emitted itself since 0.14.

## [0.10.1] - 2026-06-29

### Added

- **Experimental WebAssembly GC support** — the runtime now enables the
  function-references and GC proposals, so GC-backed guest languages
  (Kotlin/Wasm, and future JVM/Dart targets) can load. Experimental spike;
  additive for existing components.
- **WebAssembly exception-handling support** — components carrying
  C++-exception extensions (e.g. numpy 2.x's pocketfft) now run. Additive:
  components without the exceptions proposal are unaffected.

### Fixed

- Fresh checkouts and git worktrees now build without manually copying WIT
  dependencies — `act-cli`'s `wit/deps` are vendored into the repo.

## [0.10.0] - 2026-06-26

### Added

- **New `act-policy` crate** — the capability decision core (PDP) extracted into
  a standalone, wasm-portable library: a pluggable `CapabilityProvider`
  framework with built-in `wasi:filesystem` / `wasi:http` / `wasi:sockets`
  providers plus a generic glob provider for semantic capability classes (e.g.
  `db:*`). `act-cli` now makes all of its capability decisions through it.
- `wasi:sockets` capability grants may now omit `ports` to allow any port
  (previously a non-empty port list was required).

### Changed

- **Migrated the host to `act:tools@0.2.0` / `act:sessions@0.2.0`** (`act:core`
  unchanged at `0.4.0`). Both packages split their function-free data model into
  a dedicated `types` interface: `tool-definition`, `content-part`, `tool-event`
  and `list-tools-response` now live in `act:tools/types`, and the `session`
  record in `act:sessions/types`, while `tool-result` (the only `stream<>`-bearing
  type) and the async provider functions stay in their provider interfaces. This
  lets sync-shim adapters `use` the data types without pulling in the async
  signatures. The 0.1.0 surface is dropped entirely — there is no dual-version
  support. Components must export the `@0.2.0` interfaces to load.
- `act-build init` templates (Rust, Python, JS) now scaffold against
  `act:tools/tool-provider@0.2.0`.
- **Filesystem read-only access is now enforced.** A component that declares a
  path as `ro` can no longer write to it — previously the `ro`/`rw` mode was
  declared but not enforced. Components declaring `rw` are unaffected.
- Upgraded wasmtime to 46 and wired the final WASI 0.3.0 interfaces.
- WIT dependencies are now fetched with `wkg` instead of `wit-deps`.

## [0.9.0] - 2026-06-22

This release reworks the capability/sandbox surface into one uniform grant model
and switches to ask-by-default. It is a breaking release — the flag, metadata,
and default-policy changes are called out below.

### Added

- **`act inspect` subcommands.** `act inspect component-manifest --format json`
  dumps the raw `act:component` manifest (used by actpkg.dev for capability
  extraction); `act inspect tools` dumps the raw `list-tools` output.
- **TOON output format** (`--format toon`) for `info`, `store list`, and
  `inspect` — a compact, LLM-friendly encoding (~40% fewer tokens than JSON).
- **Declarative filesystem mounts.** Typed `bind`/`root` mounts declared by a
  component are resolved into wasmtime preopens, converging the legacy
  `mount-root` onto the same path-rewriting model. `act-build` validates declared
  mounts and warns on drift/redundant sugar.

### Changed

- **Uniform capability grant model (breaking).** The per-class
  `--fs-*/--http-*/--sockets-*` flags are replaced by generic, id-keyed grants:
  `--grant '<json>'`, `--allow <id>`, `--deny <id>`. Grants key on a capability
  id (`wasi:filesystem`, `wasi:http`, `wasi:sockets`, or a semantic class) with
  provider-defined constraints, resolving exact > longest `*`-prefix > default
  across the global/profile/CLI layers (default inherits across layers). HTTP
  CIDRs and socket port/protocol scoping are preserved. Built on the uniform
  `act-types` 0.11 capability model.
- **Ask-by-default (breaking).** With no grant, a capability now resolves to
  `ask` (prompt-on-access, remembered per session) instead of a hard deny.
  Interactive runs prompt on the TTY; `--mcp` runs prompt the client over an MCP
  elicitation channel; headless runs with no prompt channel degrade to deny.
  Prompts are bounded by the component's declared ceiling — out-of-ceiling access
  is denied without prompting.
- **`--metadata` split (breaking).** Repeatable `-m key=value` passes string
  metadata; `--metadata-json '<obj>'` passes a typed JSON object.

### Removed

- Per-class capability flags (`--fs-policy/--fs-allow/--fs-deny` and the `http`/
  `sockets` equivalents) and the `ACT_FS_ALLOW`/`ACT_HTTP_ALLOW`/
  `ACT_SOCKETS_ALLOW` env vars — superseded by the uniform grant flags and the
  `[policy]` config section.

## [0.8.4] - 2026-06-17

### Changed

- **`act-store` now follows the unified workspace version.** It was versioned
  independently (last published as `0.1.1`) and is now released in lockstep with
  `act` and `act-build` at `0.8.4`. This unblocks `cargo publish --workspace`,
  which had been aborting because `act-store@0.1.1` already existed on crates.io.

## [0.8.3] - 2026-06-16

### Added

- **`act-build pack --set <key>=<value>`** — override resolved component-metadata
  fields at pack time (e.g. `--set std.name=sqlite-vec`), for feature-conditional builds.

### Changed

- **`act-build init rust`** scaffolds components on **act-sdk 0.9** (lean
  `#[act_component]`, metadata embedded by `act-build pack`) with wit-bindgen 0.58.
- Bundled **`act-types` updated to 0.9** — the shared CBOR↔JSON `$bytes` envelope
  codec is now in the host (`info` / `call` output paths).

## [0.8.2] - 2026-06-11

### Added

- **`--max-memory`** flag (on `run` / `call` / `info`) caps a component's
  WebAssembly linear memory. Accepts a byte count or a size with a unit —
  binary (`512MiB`) or decimal (`512MB`). When a component tries to grow memory
  past the cap, the growth fails inside the sandbox instead of ballooning the
  host process — useful when running untrusted components (e.g. metadata/tool
  extraction with `act info --tools`).

## [0.8.1] - 2026-06-09

### Changed

- `act-build` now lowercases OCI repository names before pushing (tags are
  preserved), so pushes to registries that reject uppercase repositories
  succeed.
- Updated dependencies, including swapping the unmaintained `fs2` file-lock
  crate for `fs4` in `act-store`.

### Fixed

- `act-build validate` no longer rejects valid components. The tool-provider
  interface moved from `act:core` to the `act:tools` package; validate now
  recognizes `act:tools/tool-provider` instead of the obsolete
  `act:core/tool-provider`.
- `act-build` now reports the same manifest digest the registry stores. It
  previously hashed a non-canonical serialization while pushing canonical
  JSON, so digest-pinned pulls 404'd; it now hashes and pushes the identical
  canonical bytes, with a warn-only cross-check against the registry's
  returned digest.

## [0.8.0] - 2026-06-02

### Added

- **`act-store` workspace crate** — a content-addressed OCI image-layout
  component store shared between act-cli and act-toolserver. Resolves remote
  refs read-through, preserves upstream OCI manifests verbatim (so signatures
  remain meaningful), and collects connected artifacts on pull (sigstore
  bundle, SBOM, SLSA provenance, ...) via the OCI 1.1 referrers API. Lives
  at `<XDG_DATA_HOME>/act/store` (`~/.local/share/act/store` on Linux).
  Published to crates.io as a standalone library for downstream consumers.
- **`act store` subcommand group** for managing the local component store:
  - `act store list [--format text|json]` — list every stored component.
  - `act store update [<ref>]` — re-resolve stored refs and re-pull any
    whose upstream digest moved. Without an argument, updates every
    component; mutable tags (`:latest`, `:0.1`) advance, `@sha256:` pins
    never do.
  - `act store gc` — delete store blobs no longer referenced by any
    component.

### Changed

- **Remote refs resolve through the shared store** instead of the bespoke
  `~/.cache/act/components/<sha256(ref)>.wasm` cache. `act run`/`call`/`info`
  read-through the store (pulling on first use, then serving from disk).
  Local files still run in place; the store is populated for them only when
  you explicitly `act pull <file>`.
- **`act pull` now populates the shared store** (with referrer collection
  for OCI sources). `-o`/`-O` still optionally export a copy.
- **Component reference parsing is centralized in `act-store::Ref`** so
  act-cli and act-toolserver agree on how `oci://`, `https://`, `file://`,
  and bare refs are normalized.
- **Release workflow publishes the entire workspace to crates.io**
  (`cargo publish --workspace`), so new crates added anywhere in the
  workspace ship on the next tagged release without a workflow edit.

### Removed

- The legacy `~/.cache/act/components/<sha256(ref)>.wasm` cache is no longer
  written or consulted. Existing cache files are harmless leftovers you can
  delete by hand; act-store starts fresh in its own data dir.

## [0.7.7] - 2026-05-26

### Fixed

- MCP bridge now renders `application/json` and `application/*+json` tool
  output as readable text instead of base64. Components returning `Json<T>`
  previously surfaced unreadable base64 over MCP; JSON content now decodes
  verbatim, matching the ACT-HTTP transport.

## [0.7.6] - 2026-05-26

### Added

- `act run --session-args '<json>'`: pre-open a single session at startup and
  serve the component as "session-of-1". Every call transparently uses the
  pre-opened session, the session machinery is hidden from clients (no MCP
  virtual `open_session`/`close_session` tools, no `/sessions` HTTP endpoints),
  and any client-supplied `std:session-id` is overridden. Requires a component
  that exports `act:sessions/session-provider`. (Previously `--session-args`
  was available only on `act call` for a single invocation.)

## [0.7.5] - 2026-05-25

### Fixed

- `cargo install act-cli` now works without setting
  `RUSTFLAGS='--cfg reqwest_unstable'`. The unused reqwest `http3` feature has
  been dropped (HTTP/2 support is unaffected).

## [0.7.4] - 2026-05-24

### Added

- **`wasi:sockets` sandboxing** — restrict a component's outbound socket
  access with `--sockets-policy`, `--sockets-allow`, and `--sockets-deny`
  (host/CIDR + ports/protocols, e.g. `db:5432/tcp`), configurable via flags,
  the `ACT_SOCKETS_ALLOW` env var, or config profiles. Enforced as a
  capability ceiling in the wasmtime store.
- **`act-build init <lang>`** — scaffold a new component for Rust, Python, or
  JavaScript in one command, with `--output` to choose the target directory
  and ready-to-run test targets.
- **MCP over Streamable HTTP** — serve the MCP adapter over Streamable HTTP
  with `act run <component> --mcp --http`.
- **`file://` component references** — `act run file:///abs/path.wasm` now
  resolves to a local file. An explicit URI scheme (`file://`, `oci://`,
  `http(s)://`) is now authoritative and selects the reference kind directly
  instead of going through path/OCI guessing.

### Changed

- Upgraded dependencies, most notably wasmtime 43 -> 45.
- The MCP bridge now injects a `_meta` argument channel into tool schemas so
  LLM-driven MCP clients can pass `std:session-id` to session-provider
  components.

## [0.7.3] - 2026-05-09

### Added
- `act-build push <wasm> <ref>` — publish a WASM component as a CNCF
  Wasm OCI Artifact. The manifest carries an
  `application/vnd.wasm.config.v0+json` config blob (with
  `architecture`, `os`, `layerDigests`, and `component.{exports,
  imports}` derived from the component's exports/imports) per the
  [CNCF TAG-Runtime Wasm OCI Artifact spec](https://tag-runtime.cncf.io/wgs/wasm/deliverables/wasm-oci-artifact/),
  and the layer is `application/wasm`. Replaces inline `oras push`
  shell blocks in component justfiles.

  Flags: `--also-tag`, `--annotation key=value`, `--source`,
  `--description`, `--skip-if-identical` (matching-content skip /
  drift error), `--skip-if-exists` (unconditional skip for
  non-reproducible builds), `--dry-run`. Output ends with an
  oras-compatible `Digest: sha256:...` line so existing scripts that
  grep for it keep working.

  Auth resolution: `OCI_USERNAME`/`OCI_PASSWORD` env →
  `GITHUB_TOKEN` for ghcr.io → `~/.docker/config.json`
  (`DOCKER_CONFIG` honored) → anonymous.

### Changed
- `act` (host): `resolve_oci` now validates that the OCI layer media
  type is `application/wasm`. Empty/legacy media types log a
  warning; anything else is rejected.

## [0.7.2] - 2026-05-07

### Added
- `act call --session-args '{...}'`. When set, the host opens a
  session against the component before the call (`open-session(args,
  metadata)`), injects the returned id as `std:session-id` metadata
  for the tool call, prints the result, and closes the session
  before exit. The whole open / call / close cycle runs in one
  process, so the wasm instance stays alive for the full sequence.
  This makes session-aware components (bridges, stateful components)
  usable as ordinary one-shot CLI invocations:

  ```bash
  act call ghcr.io/actpkg/openapi-bridge:0.2.0 find_pets_by_status \
    --args '{"status":"sold"}' \
    --session-args '{"spec_url":"https://petstore3.swagger.io/api/v3/openapi.json"}' \
    --http-policy open
  ```

  If the component doesn't export `act:sessions/session-provider`,
  using `--session-args` is a clear error rather than a silent no-op.

## [0.7.1] - 2026-05-07

### Removed
- `act session open` and `act session close` CLI subcommands. They
  inherently can't deliver the primary use case for sessions
  (component-side ephemeral state) — each invocation is a one-shot
  process whose wasm instance dies on exit, so a session opened in
  one `act session open` is unusable from a subsequent `act call`.
  For real session work, use `act run --http` or `act run --mcp`,
  where the host process holds the wasm instance and the session
  lives as long as the host. `act session open-args-schema` stays
  — it's a useful smoke test that doesn't depend on persistent state.

## [0.7.0] - 2026-05-07

Adds first-class support for `act:sessions/session-provider`. Stateful
components (database connections, browser automation, REPLs, the new
`act-http-bridge` / `mcp-bridge` / `openapi-bridge`) can now expose
typed open-session args, and agents address per-session state via
`std:session-id` metadata.

### Added

- `act session open-args-schema | open | close` CLI subcommands.
- ACT-HTTP `/sessions/open-args-schema`, `POST /sessions`, and
  `DELETE /sessions/{id}` endpoints (per ACT-SESSIONS §6.2). Mapped
  to `std:session-not-found → 404` via the bumped act-types.
- MCP transport: synthetic `open_session` / `close_session` tools
  in `tools/list` for components that export session-provider, with
  `_meta.std:session-op` annotations (per ACT-SESSIONS §6.1).
- MCP `_meta.std:session-id` (and any other request-level meta keys)
  is now forwarded into the WIT call metadata so components see the
  agent's session-id.
- Host runtime tracks open session-ids per actor and auto-closes
  them on shutdown (ACT-SESSIONS §2.5).
- `tests/fixtures/sessions-canary.wasm` — hand-rolled canary
  exercising session-provider for host-side integration tests.

### Changed

- Bumped `act-types` 0.5 → 0.7. Drops the inline session HTTP wire
  types from `src/http.rs` in favour of the canonical
  `act_types::http::OpenSessionRequest` / `OpenSessionResponse`.

## [0.6.0] - 2026-04-29

### Breaking — WIT package layout
- World now imports `act:tools/tool-provider@0.1.0` instead of
  `act:core/tool-provider@0.3.0`. Components built against the old WIT
  will not load — rebuild with `act-sdk` 0.6.x (Rust) or `act-sdk-py`
  0.2.x.
- `call-tool` takes flat `(name, arguments, metadata)` instead of a
  `tool-call` record.
- `Error` replaces `ToolError` (the type lives in `act:core/types` now
  and is shared by non-tool providers).

### Added
- `-v` / `-vv` verbosity flag — opt-in plumbing logs (default level
  demoted to `info`).

### Changed
- **MCP transport rewritten on rmcp 1.5**: hand-rolled `src/mcp.rs`
  replaced with a thin `ActRmcpBridge` over the official Anthropic
  crate. Tool discovery, calls, content mapping, and error mapping
  go through `rmcp::model` types. Includes a stdio round-trip
  integration test.
- **`act info` text output restyled** with terminal colors (yellow
  component name, dimmed version, cyan tool names, green annotations).
  Output evaporates to plain text when stdout isn't a TTY or
  `NO_COLOR` is set. Tool parameters show `(optional)` markers; the
  `Option<T>` wrapper is stripped from rendered types.

### Removed
- The `--schema` flag on `act info`, the `/metadata-schema` HTTP
  route, the `metadata_schema` field on `act info` JSON output, and
  the rmcp bridge's metadata-schema fetch/inject path. The WIT
  function is gone in `act:tools@0.1.0`; a discovery mechanism is
  planned for a future minor version.

### Fixed
- `act info --tools --format text` now extracts the real inner type
  from schemars' `Option<T>` JSON Schema instead of rendering the
  union.

## [0.5.2] - 2026-04-22

### Changed

- **Stdio MCP server now uses the official [`rmcp`](https://docs.rs/rmcp) crate.** `act run <component> --mcp` is a thin bridge over `rmcp::ServerHandler` instead of the previous hand-rolled JSON-RPC dispatcher. No user-visible wire change — Claude Desktop, Cline, and Cursor continue to work unchanged. Enables future MCP features (new content types, streaming-HTTP transport, resources/prompts/sampling) by tracking rmcp upstream.

### Removed

- `act-cli/src/mcp.rs` (384-line hand-rolled JSON-RPC dispatcher). Functionality moved to `src/rmcp_bridge.rs`.

## [0.5.1] - 2026-04-22

### Fixed

- **`--fs-allow` now implicitly grants traversal of ancestor directories**
  on the path to any allowed target. WASI's path-resolver stats every
  intermediate directory when opening nested files; without this, users
  had to list each parent explicitly (`--fs-allow /tmp --fs-allow
  "$DB/**"` just to reach a file under `$DB`). An allow entry for
  `/tmp/work/db.sqlite` now implicitly permits `/tmp/work` and `/tmp`
  for directory traversal — sibling files in those directories remain
  denied.

## [0.5.0] - 2026-04-21

### Added

- **Runtime policy (Layer 1) for outgoing HTTP and filesystem access.** Declarative `allow` / `deny` / `open` modes, configured via `~/.config/act/config.toml` or CLI flags (`--fs-allow`, `--fs-deny`, `--http-allow`, `--http-deny`, `--fs-policy`, `--http-policy`). Filesystem gates every path op through a glob matcher with a virtual-root preopen (Unix: `/`; Windows: one `/c`, `/d`, … per accessible drive). HTTP gates each request by host / scheme / method / port / CIDR and filters DNS-resolved IPs against both deny- and allow-CIDR rules via a reqwest DNS resolver hook. Per-hop redirect policy re-checks each target URL.
- **Enforcing capability declarations.** Components' `[std.capabilities.*]` entries in `act.toml` are now a **ceiling** the host applies to the user's policy — missing declaration or declared-but-empty `allow` is a hard deny regardless of user config. `[std.capabilities."wasi:filesystem"].allow` takes `{path, mode}` entries with `mode = "ro"` / `"rw"`. `[std.capabilities."wasi:http"].allow` takes `{host, scheme?, methods?, ports?}`. Wildcards: `host = "*"` (any host), `path = "**"` (any path). `act-build pack` validates declarations at pack time.
- **reqwest-backed HTTP client** replacing wasmtime-wasi-http's `default_send_request`. Outgoing `wasi:http` requests route through a per-component `ActHttpClient`. Negotiates HTTP/2 via ALPN; HTTP/3 compiles in (`--cfg reqwest_unstable`) but stays dormant pending alt-svc cache warmup. SSE-friendly defaults: HTTP/2 keep-alive pings every 30s, TCP keep-alive, 10-minute idle-pool timeout.
- **Windows long-path support** via an embedded application manifest.
- **READMEs** ship with the `act` and `act-build` release packages.

### Changed

- **Metadata key renamed `[act-component]` → `[act]`** across `Cargo.toml` / `pyproject.toml` / `package.json`. Components must update the one-line key.
- **`act-types` bumped to 0.5** — required for the new `FilesystemAllow` / `HttpAllow` / `FsMode` types.
- **Deny-CIDR denials surface as `DnsError`** instead of `ConnectionRefused` by walking the reqwest error chain. Policy-denied requests are attributable to DNS rather than a refused socket.
- **p3 `wasi:filesystem/preopens` is shadowed** when fs policy is anything other than `open`. Returns zero preopens; p3 guests can't obtain a `Descriptor::Dir` and every path op fails at the default impl. Per-op gating for p3 filesystem awaits upstream wasmtime-wasi API changes.

### Removed

- **Advisory `warn_missing_capabilities` helper** — undeclared capability classes now hard-deny at policy check time, which is a stronger signal than a startup warning.

### Fixed

- `fs.deny` entries no longer silently ignored — unused rules now emit a warning at startup.

## [0.4.0] - 2026-04-18

### Changed

- Upgrade to `act:core@0.3.0`. Host runtime dispatches on the new `tool-result` variant: `streaming(stream<tool-event>)` uses the existing pipe-to-consumer path; `immediate(list<tool-event>)` pushes events directly into the consumer without stream machinery.
- Rename `StreamEvent` → `ToolEvent` throughout the runtime, HTTP, MCP, and CLI code paths.
- Remove the hardcoded 30s stream-consumption timeout; cancellation is now driven by the protocol (dropping the stream reader) or runtime-level interruption (epoch/fuel).
- Bump `act-types` to 0.4 and `wasmparser` / `wasm-encoder` to 0.247.

### Added

- `--version` flag on `act` and `act-build` binaries.

### Fixed

- `publish` CI steps are now idempotent and safe to re-run.

## [0.3.10] - 2026-04-15

### Fixed

- npm packages now preserve executable permissions on binaries (fixes silent failure when running `npx @actcore/act` on CI)
- npm shims (`bin/act`, `bin/act-build`) ensure executable permission before spawning the binary as a fallback

### Changed

- npm release pipeline packs `.tgz` archives before upload to preserve file permissions across artifact transfer
- Per-crate SBOM attestation in release workflow

## [0.3.8] - 2026-04-08

### Changed

- CI/release pipeline refactored into reusable workflows (`build-sbom.yml`, `build-docker.yml`, consolidated `build-pypi.yml` matrix), with stricter job dependencies so a partial build failure can no longer publish a split release across crates.io and PyPI.
- GitHub Release notes now come from `CHANGELOG.md` instead of auto-generated PR lists, so users see the humanized entry.
- Docker and SBOM builds now run on PRs (dry-run) to catch regressions before tag push.
- Explicit `timeout-minutes` added across all CI jobs to surface hangs instead of burning the 6h default.
- `ci.yml` now cancels stacked runs on fast re-pushes via a concurrency group.

### Fixed

- PyPI sdist upload rejection caused by a `License-File` path mismatch in maturin-generated metadata (license files are still shipped inside the sdist).
- SBOM artifact attestation path now matches the per-crate directory layout (`act-build/*.cdx.json`, `act-cli/*.cdx.json`).
- `build-docker.yml` no longer requests permissions its caller can't grant, which was preventing CI jobs from starting.

## [0.3.7] - 2026-04-08

### Fixed

- Release workflow now correctly bundles per-crate CycloneDX SBOMs generated by `cargo cyclonedx`, which previously produced an empty `sbom` artifact and broke the attest job.
- PyPI publish step is now idempotent across release re-runs (`skip-existing: true`) and emits verbose errors on upload failure.

## [0.3.6] - 2026-04-06

### Fixed

- Fix npm CI build failing with `EBADPLATFORM` by replacing `npm version --workspaces` with direct version substitution
- Fix pypi sdist build failing due to `../README.md` path in `pyproject.toml`

## [0.3.4] - 2026-04-03

### Added

- `act-build` crate — build tool for ACT WASM components, sharing the workspace with `act-cli`
- README files for both `act-cli` and `act-build`

### Changed

- MIME-aware display for `act call` output — content parts now rendered according to their MIME type
- Support for nested `ComponentInfo.std` structure
- Workspace metadata (version, license, repository, etc.) unified via `[workspace.package]` inheritance
- All dependencies updated to latest versions; `act-types` switched to 0.3 registry release

### Removed

- Redundant `cargo check` step from CI workflow

## [0.3.2] - 2026-03-29

### Added

- `--http` flag for `act run` — explicit HTTP transport selection, `--listen` now accepts port number or full address
- Universal agent skill (`skills/act/SKILL.md`) — works with Claude Code, Cursor, OpenCode, Codex, OpenClaw via `npx skills add actcore/act-cli`
- SECURITY.md with trusted publishing, SBOM, and sandbox policies
- Snap packaging (experimental)

### Changed

- npm root package moved to `@actcore/act`
- README rewritten with current CLI commands and platform support matrix

### Fixed

- OCI refs with numeric tags (e.g. `ghcr.io/actpkg/sqlite:0.1.0`) now resolved correctly
- Tracing filter uses `act=info` instead of `act_cli=info` to match binary name

## [0.3.1] - 2026-03-26

### Changed

- Publish workflow uses crates.io trusted publishing (OIDC) instead of long-lived API token

### Fixed

- SBOM artifact path in release workflow
- npm publish no longer misinterprets tarball paths as git URLs

## [0.3.0] - 2026-03-26

### Added

- Component references: all commands now accept HTTP/S URLs, OCI registry refs, and local paths (not just file paths). Remote components are cached in `~/.cache/act/components/`
- `act pull` command to download components from OCI registries or HTTP URLs with `-o`/`-O` flags
- `act info --tools --format text|json` for rich component introspection showing `std:skill`, metadata schema, tool annotations, usage hints, and tags
- Progress bars (indicatif) for HTTP and OCI downloads
- CycloneDX SBOM generation and attestation in release workflow

### Changed

- **Breaking:** CLI commands restructured — `serve` → `run -l`, `mcp` → `run --mcp`, `tools` → `info --tools`. Old commands removed.
- `act info` now shows `--format text` (markdown-like, default) or `--format json` (machine-readable)

### Fixed

- macOS setup action now uses separate x86_64/aarch64 binaries instead of removed universal binary

## [0.2.0] - 2026-03-18

### Added

- **Filesystem capabilities**: grant WASM components filesystem access via `--allow-dir guest:host` (directory mode) or `--allow-fs` (full access). Components declare `wasi:filesystem` capability; host warns if not granted.
- **Config file support**: load settings from `~/.config/act/config.toml` with named profiles (`--profile`), filesystem policies, and metadata injection. Override config path with `--config`.
- **`std:fs:mount-root` support**: components declare their preferred guest mount point; host adjusts directory mappings accordingly.
- **Profile metadata merging**: profile metadata merges with per-request metadata (CLI > profile > defaults).

### Changed

- `create_store()` now accepts filesystem configuration for WASI preopened directories.
- HTTP handlers merge base metadata (from profile/CLI) with per-request metadata.
- Switched `act-types` to path dependency for development.

[0.2.0]: https://github.com/actcore/act-cli/compare/0.1.0..0.2.0

## [0.1.0] - 2026-03-15

Initial release of the ACT CLI host — loads WebAssembly components and exposes them via HTTP, MCP, and CLI.

### Added

- `act serve` — serve a component as an ACT-HTTP server
- `act mcp` — serve a component over MCP stdio
- `act call` — invoke a tool directly from the command line
- `act info` — show component metadata (read from `act:component` custom section without instantiation)
- `act tools` — list tools exposed by a component
- HTTP transport with SSE streaming support
- MCP transport with tool annotations mapping
- Component metadata via `--metadata` / `--metadata-file` CLI flags
- CI pipeline with multi-platform builds (Linux, macOS, Windows, RISC-V)
- GitHub Release workflow with artifacts
- Setup action for component e2e testing (`actcore/act-cli/setup@v0`)

[0.1.0]: https://github.com/actcore/act-cli/tree/0.1.0
[0.11.0]: https://github.com/actcore/act-cli/compare/0.10.1..0.11.0
[0.11.1]: https://github.com/actcore/act-cli/compare/0.11.0..0.11.1
[0.12.0]: https://github.com/actcore/act-cli/compare/0.11.1..0.12.0
