# Architecture decision records

Format: lightweight ADRs (Context / Decision / Consequences). Status: Accepted unless noted.

---

## ADR-0001: Single Go module, single binary, stdlib-first

Date: 2026-08-22

**Context.** Deception tooling must be easy to install and audit. Multi-binary/multi-module layouts raise
build complexity; heavy CLI frameworks add supply-chain surface.

**Decision.** One Go module (`github.com/metaforismo/aegismesh`), one binary, conventional `cmd/` +
`internal/` layout. CLI implemented on a small internal dispatcher over stdlib `flag`. At v0.1.0 the only
third-party dependency in the core is `gopkg.in/yaml.v3` (config parsing); later dependencies require a
separate ADR and license review.

**Consequences.** Slightly more hand-written code (subcommand dispatch, metrics exposition) in exchange for
a tiny auditable dependency tree and reproducible builds. If a future need justifies it (e.g., OTLP
exporter), dependencies are added per ADR-0007's policy.

---

## ADR-0002: In-process sensors; out-of-process only for untrusted extensions (superseded)

Date: 2026-08-22

Status: Superseded by [ADR-0015](#adr-0015-optional-per-sensor-process-isolation-for-fault-containment).

**Context.** Two structurally distinct designs were considered: (A) one process hosting all sensors behind
an internal interface with strict capability boundaries; (B) a supervisor spawning each sensor as a separate
OS process for fault isolation.

**Historical decision.** A. First-party sensors were compiled into the trusted core — they contain no
untrusted logic; all inbound data is treated as data. OS-level isolation was reserved for *untrusted* code:
third-party extensions ran as separate processes under the extension host (ADR-0006), never compiled into the
binary.

**Consequences.** Simplest possible ops story (one binary, one config); a parser crash can take down all
sensors simultaneously (accepted residual risk, documented in THREAT-MODEL.md; revisiting per-sensor
isolation was roadmap item R8). The later opt-in worker mode and its narrower fault-containment claim are
defined by ADR-0015. The important security boundary (untrusted code/data vs. operator assets) remains
preserved.

---

## ADR-0003: Schema-versioned YAML/JSON configuration with strict validation

Date: 2026-08-22

**Context.** Configs will be shared, migrated from other tools, and stored in VCS. Silent default changes
and unknown fields are classic footguns.

**Decision.** Single-file config with an explicit `api_version` field (currently `aegismesh.io/v1alpha1`).
Loading uses strict decoding (unknown/duplicated fields rejected), then a validation pass that fails closed
with actionable messages including file/field context. Environment overrides follow documented precedence:
flags > `AEGISMESH_*` env > config file > built-in defaults. Migration hooks are version-keyed functions.

**Consequences.** Every config shape change bumps the API version or ships a migration; slightly verbose
error handling; users get deterministic behavior across versions.

---

## ADR-0004: JSONL evidence store with integrity hashing and bounded retention

Date: 2026-08-22

**Context.** Options: embedded database (SQLite/Bolt), full event indexer, or newline-delimited JSON.

**Decision.** Durable JSONL files under the data dir: append-only, size-rotated, count/age-bounded by
retention policy. Each event envelope carries `schema`, random non-enumerable ID, RFC3339Nano timestamp,
monotonic sequence number, source identity, redaction record, and a SHA-256 hash over the canonical
observation payload. `inspect` reads them back; export emits NDJSON.

**Consequences.** Zero new dependencies, human-readable evidence, trivially greppable/streamable to SIEM.
No indexed queries at scale (fine for MVP volumes; an embedded store remains a future option if justified).
Tamper-evidence via hashing is per-event, not chain-of-custody attestation — stated honestly.

---

## ADR-0005: LLM output is untrusted data; deterministic local provider first

Date: 2026-08-22

**Context.** LLM-driven decoys are valuable but provider output is attacker-influenceable (prompt injection
via captured input) and cloud APIs break offline use.

**Decision.** Define a minimal `llm.Provider` interface. Ship a fully local deterministic provider that
derives persona-consistent canned responses without any model call (default; zero network). Remote providers
are opt-in adapters behind config, with fixed URLs, timeouts, scheme allowlisting, response size caps.
Provider output passes through the same redaction + size-cap pipeline as attacker input and can only become
decoy response text — never commands, paths, config values, or enforcement triggers.

**Consequences.** Demos/tests are reproducible offline; realism against humans depends on real providers
(roadmap); the untrusted-output pipeline is exercised by every test regardless of provider.

---

## ADR-0006: Explicit verified manifests for out-of-process observers

Date: 2026-08-22

**Context.** Beelzebub-style in-process plugin compilation makes every plugin a full-privilege part of the
honeypot binary. WASM runtimes would be nice but pull large dependencies this early.

**Decision.** Extensions declare strict manifests (`ext.aegismesh.io/v1alpha1`) with
name/version/permissions/transport; a lock record carries the sha256 artifact
digest (required) and optional ed25519 signature (verified when a public key is
configured). The runtime performs no discovery. When an operator explicitly
enables extensions and lists manifests, it verifies and starts exactly that set
from config-relative, symlink-contained paths as separate processes speaking
newline-delimited JSON on stdin/stdout. The host
uses a version-and-identity-bound handshake, hard deadlines, per-frame output
caps, a minimal environment and process revocation on violation.

**Consequences.** No untrusted code in-process. The runtime wiring now exists for the **data-only observer
path**: verified extensions declaring exactly the `observe` permission receive
bounded observation projections through a supervised delivery queue. Their only
successful output is a canonical acknowledgement bound to the source event ID;
the host returns no extension-produced value to the runtime. Response-influencing
permissions are rejected by the schema. See ADR-0014 for the final live-policy
boundary. WASM remains an option only if a small audited runtime is justified.

---

## ADR-0007: Apache-2.0 licensing, GPL-free dependency policy

Date: 2026-08-22

**Context.** The primary comparable project is GPL-3.0; some embedders cannot consume GPL runtimes. We want
maximum legitimate reuse of AegisMesh while keeping the whole stack open.

**Decision.** Apache-2.0 for all project code. Dependencies must be permissively licensed (MIT/BSD/Apache);
GPL/AGPL dependencies are rejected at review time; a license check step runs in CI over the resolved module
graph; NOTICE carries attribution. Any dependency that would force a license change requires a new ADR.

**Consequences.** Clean compatibility story for individuals and vendors alike; we forgo direct code reuse
from GPL honeypot projects — enforced anyway by our clean-room rule.

---

## ADR-0008: Hand-rolled Prometheus text exposition; OTel adapter seam deferred

Date: 2026-08-22

**Context.** Observability matters, but `prometheus/client_golang` + OpenTelemetry SDKs would multiply the
dependency tree before the product shape has settled.

**Decision.** Implement a minimal counter/gauge registry emitting valid Prometheus text format (v0.0.4
subset: HELP/TYPE/COUNTER/GAUGE lines) on the loopback admin listener. Structured logs use stdlib `log/slog`
(JSON handler) with stable keys so they remain ingestible by OTel collectors later. A tiny `observe.Meter`
interface is the seam where a real client library can land without touching sensor code.

**Conclusions.** Honest scoping: we claim "Prometheus-text-compatible metrics endpoint", not "full OTel
SDK". Swapping in client_golang later is localized to `internal/admin`.

---

## ADR-0009: ECS-compatible projection at the read boundary

Date: 2026-08-23

**Context.** Operators need SIEM-friendly evidence without changing the native
store or adding an outbound connector. Observation payloads differ by sensor and
are not a versioned cross-package mapping contract.

**Usage.** The existing native command remains unchanged. Operators opt into the
projection with `inspect export --profile ecs`; every projected row still
contains the complete native envelope.

**Decision.** `internal/ecsexport.Marshal` is one pure, I/O-free mapping boundary.
It validates the native envelope, maps only stable envelope-level facts, targets
a documented ECS version, and owns deterministic serialization. The CLI owns
streaming, staging and destination replacement. The native storage schema and
live runtime are untouched.

Two shapes were considered. A mapper inside `internal/event` would couple the
native evidence model to a downstream vendor schema. A generic exporter registry
inside `internal/cli` would expose a shallow abstraction for one real profile.
The dedicated package hides mapping/version policy behind one function and can
be removed or replaced without changing event or storage ownership.

**Consequences.** The first mapping is intentionally conservative and does not
interpret sensor-private observation JSON. We accept fewer normalized fields in
exchange for a stable contract and honest semantics. This adds no external
egress; a future connector or automatic upload is a separate architecture and
approval decision.

---

## ADR-0010: SSH sensor is an authentication-only synthetic decoy

Date: 2026-08-24

Status: Accepted and shipped.

**Context.** SSH is a useful protocol surface for observing scanner and credential-guessing behavior, but
an SSH server that accepts a channel can accidentally become a shell, filesystem, forwarding, or execution
boundary. A persistent host-key file would also add secret lifecycle, path, backup, and permission concerns
that are not required for an observation-only sensor.

**Decision.** Add an in-process `sshsensor` behind the existing `Sensor` interface. It uses
the pinned `golang.org/x/crypto/ssh` version `v0.59.0`; the resolved module
graph and licenses are verified by the repository gates. The sensor creates
one Ed25519 host key per sensor instance and keeps it in memory only. It has no configured host-key path or
persistent key material, so reconstructing the sensor rotates the advertised host key by design.

The SSH protocol boundary is deliberately narrow:

- password and public-key callbacks complete synthetic authentication only; no real credential is
  validated, reused, compared, hashed, logged, or retained;
- usernames and credential contents are omitted from evidence entirely, not hashed;
- handshake and session deadlines, authentication attempts, concurrent connections, and protocol metadata
  are bounded by validated configuration and fixed implementation caps;
- every channel and global request is rejected; no session, shell, PTY, subsystem, SFTP, forwarding,
  filesystem, or command-execution capability exists;
- the listener follows the common loopback and unprivileged-port defaults; it creates no outbound target.

The sensor emits bounded observation evidence for protocol outcomes only. Authentication is an observation
boundary, not proof of a real account or incident, and it cannot influence policy, configuration, execution,
or enforcement.

**Alternatives rejected.** A fake shell or PTY-backed host shell was rejected because it would create an
execution and filesystem escape surface. A configured or persisted host-key path was rejected because it
would create a new secret/path lifecycle without improving the sensor's observation contract. Rejecting all
authentication before protocol completion was also rejected: synthetic completion gives a more useful,
bounded protocol observation while still exposing no post-auth capability.

**Consequences.** Operators should expect host-key changes after each process restart and should not use the
sensor as a compatibility test for a stable SSH identity. The dependency is larger than a stdlib-only
listener, but implementing SSH transport and cryptographic verification from scratch would be less
auditable and less safe. No external egress is added.

**Verification.** The introducing change includes real loopback authentication
and rejection tests, invalid-proof and input/deadline/concurrency cases,
redaction assertions, deterministic startup/shutdown race tests, race and fuzz
coverage, `make lint test`, `go mod verify`, license and secret checks, and a
pinned vulnerability scan. The 2026-11-14 security refresh uses Go 1.27.4
and x/crypto v0.59.0; current results are recorded in `docs/verification.md`.

---

## ADR-0011: Release evidence is subject-scoped and privileged signing is isolated

Date: 2026-08-24

Status: Accepted.

**Context.** The initial release workflow named four platform SBOM files but
allowed the generator to scan the repository workspace. It also granted OIDC
and attestation authority to a job that executed a third-party SBOM action.
Checksums, inventories, provenance statements, and signatures answer different
questions and cannot safely be presented as interchangeable evidence.

**Decision.** Pin every GitHub Action to a full commit SHA, every build tool to
an exact version, and both container bases to verified multi-platform image
digests. A static CI gate rejects mutable replacements. Generate CycloneDX 1.6
application SBOMs with the target binary's build constraints, omit random
serial/timestamp fields, keep detected licenses as evidence, and validate the
typed reference graph with a bounded repository-owned stdlib tool.

Release authority is separated by job. Build and SBOM jobs are read-only. The
attestation job receives OIDC and attestation permissions, downloads one named
binary, and executes only pinned GitHub-owned actions. The publish job retains
the existing tag-only `contents: write` boundary, downloads only the eight
expected artifact names, and accepts exactly four nonempty binaries plus four
nonempty SBOMs. This prevents an unrelated artifact from being merged over an
attested filename. Pull requests never execute the tag-triggered attestation or
publication path.

**Consequences.** A checksum can detect changed bytes but has no signer. An SBOM
describes components but does not authenticate its subject. GitHub provenance
binds its named binary subject to the workflow identity but does not sign the
binary in the cosign/GPG sense, attest the SBOM/checksum, or establish a project
SLSA level. Tool and module acquisition remains explicit build-time egress;
compilation itself is offline and readonly. Actual provenance verification and
release publication remain NOT RUN until an operator separately approves and
executes a tag release.

---

## ADR-0012: Deterministic evidence-linked recommendations are a read-only dry-run boundary

Date: 2026-08-24

Status: Accepted.

**Context.** Operators need inspectable follow-up guidance without turning a
decoy observation into an incident claim or giving event, model, extension, or
configuration data authority over real assets. Existing `policy.Enforcer`
selects decoy responses and is therefore the wrong ownership boundary.

**Decision.** `internal/recommend` is a pure, deterministic package with event
and rule-catalog dependencies but no I/O or runtime dependency. The CLI reads a
bounded local evidence set, and the engine validates every envelope, supported
observation shape, and observation-payload hash before applying exact filters
and the final limit. Output is labeled `recommendation`, `dry_run`, `proposed`,
and `signal_not_incident`; all prose comes from static repository-owned catalog
text. A canary invocation remains reviewable without a detection block.

Correlation contributor IDs become evidence links only when the complete input
contains matching verified non-correlation envelopes. Unknown contributor IDs
are counted but never echoed. The package has no path to `Bus.Submit`, policy,
LLMs, extensions, webhooks, command execution, filesystem selection,
configuration mutation, or enforcement. Any future action connector or new
egress is a separate architecture and approval decision.

**Integrity boundary.** Evidence links carry the exact event ID and stored
payload hash after verifying `observation_payload_only` as
`payload_hash_consistent`. This is not a signature, writer authentication,
provenance proof, or chain-of-custody anchor. Envelope ID, timestamp, sequence,
sensor metadata, and classification are outside the payload hash even when used
for deterministic ordering, filters, or display.

**Consequences.** Invalid input fails the complete report with no stdout. Static
guidance cannot quote attacker-controlled paths, hosts, tools, payloads,
summaries, or reasons. Operators still decide whether a signal is benign,
conflicting, or worth action; AegisMesh does not make that decision for them.

---

## ADR-0013: The product demo is an owned loopback composition, not a configurable runner

Date: 2026-08-24

Status: Accepted.

**Context.** The shell walkthrough used fixed ports and external tools, omitted
SSH, and could not run concurrently. Accepting arbitrary config, paths, ports or
destinations in a replacement would turn onboarding into a new orchestration and
egress surface.

**Decision.** `internal/demo` owns one repository-defined synthetic scenario.
It uses `127.0.0.1:0`, the local provider, no webhook/extensions/correlation,
fixed bounded clients and a private temporary directory. Runtime exposes fresh
typed endpoint values through `System.Endpoints` without widening the sensor
interface; the demo independently rejects non-loopback, unassigned and
privileged results before connecting. HTTP redirects are refused. Success output
is buffered until Stop returns, every listener is unreachable, evidence/hash
verification and dry-run recommendation generation complete, and directory
cleanup finishes.

**Consequences.** Human and JSON summaries are deterministic because they omit
ports, paths, IDs, times and evidence content. The command has intentionally few
options: only `--json`. Custom deployments continue to use `init`, `validate`,
`run`, `inspect` and `recommend`; the demo is not a generic configuration runner
or production-readiness proof.

---

## ADR-0014: Observer acknowledgements close the extension live-policy boundary

Date: 2026-08-24

Status: Accepted.

**Context.** The v1alpha1 manifest reserved a `respond` permission and the host
exported a generic raw-message call. Runtime policy did not consume the result,
but those surfaces made a future accidental authority escalation too easy. A
compromised extension is untrusted code with no business deciding decoy output,
evidence meaning, configuration or actions against real assets.

**Decision.** v1alpha1 is observe-only. Manifests must declare exactly
`["observe"]`; unknown fields, duplicate JSON keys, extra documents and
response-influencing permissions fail closed. `Host` exposes `Observe`, not a
generic method call. It sends one bounded typed projection and accepts only the
canonical acknowledgement `{event_id, accepted:true}` for the same event.
Mismatched IDs, stray frames, extra fields, malformed or oversized output,
extension errors and deadlines revoke the process. Extension-produced bytes are
discarded at the host boundary and never become policy, evidence or CLI prose.

The authoritative primary append must succeed before an observation is offered
to any best-effort consumer. Correlation signals remain store-only; they are not
re-submitted through the bus or sent to extensions/webhooks. `ext run` is a
synthetic local protocol probe and reports only core-owned `accepted:true` and
`applied:false` metadata.

**Consequences.** There is no extension live-policy path in v0.2. Adding one
requires a new manifest/protocol version, ADR, explicit operator opt-in and a
separate approval for any new egress. Digest/signature checks identify an
artifact but do not make its behavior trusted. Direct-child process revocation
is not a resource or network sandbox; stronger OS isolation remains separate
work and cannot justify granting extension output runtime authority.

---

## ADR-0015: Optional per-sensor process isolation for fault containment

Date: 2026-08-24

Status: Accepted.

**Context.** A parser or protocol defect in one first-party sensor can
currently terminate the shared runtime or make all listeners unavailable.
The existing `Sensor` lifecycle seam is sufficient to supervise a worker, but
turning sensor configuration into a general process launcher would create a
new path from semi-trusted configuration to `os/exec`, filesystem selection,
or inherited credentials. A worker also must not be mistaken for a complete
security sandbox.

**Decision.** Add the common boolean `process_isolation` to every sensor kind.
Omitted and explicit `false` retain the exact in-process path. When `true`,
the runtime launches the same AegisMesh executable through a fixed hidden
worker argument, a minimal fixed environment, a private temporary working
directory, and a bounded canonical versioned stdio protocol. No command,
executable path, environment entry, provider credential, extension setting, or
filesystem path is selected by configuration or worker data.

The parent resolves and materializes `body_file` content before launch. The
worker receives only the bounded sensor specification and detection settings;
it does not read host files or resolve credentials. The sensor specification
may contain the bounded static prompt used by local fallback, but never a
provider destination, model, or credential reference. An isolated HTTP sensor
with enabled remote LLM fallback is rejected during configuration validation,
because the worker has no provider credential or remote-provider authority.
The worker must echo a per-launch random challenge received in the start frame
and bind before startup is reported. It may send only bounded redaction-safe
observations classified as `interaction` or `canary_invocation`. Metrics use a
fixed first-party name set, a declaration cap, and declaration-before-use. The
parent discards worker identity/time/sequence/integrity claims and constructs
the authoritative event envelope and storage submission.

All four sensor kinds are supported. An unexpected worker exit marks that
sensor unhealthy and degrades readiness while siblings continue. v0.2 does
not automatically restart workers. Shutdown closes workers concurrently under
one bounded deadline and reaps each direct process. Unix escalation signals
the worker's current process group. A descendant can survive if the leader
exits before escalation or the descendant creates a new session; built-in
workers do not intentionally spawn descendants, and stronger descendant
containment remains outside this claim.

This is fault/process containment only. It is not a network, filesystem, CPU,
memory, syscall, or malware sandbox: the worker retains the same UID,
container/host namespace, filesystem view, and network policy. Container or
Kubernetes resource limits remain aggregate limits for the runtime and its
workers. The mode adds no outbound destination or other external egress.

Startup failure and cancellation wait through the fixed termination grace to
reap the direct child. This can extend the caller's startup deadline by that
bounded cleanup interval; returning earlier would leave process ownership
ambiguous.

**Consequences.** An isolated sensor can fail without directly taking down
sibling listeners, at the cost of one bounded child process and IPC lifecycle
to supervise per enabled sensor. A worker crash is visible through readiness,
health/metrics, and runtime shutdown semantics rather than silently recovered.
Operators requiring stronger resource or namespace isolation must supply it at
the container/host layer; enabling this setting alone is not a malware
execution boundary. Protocol changes require a new protocol version and ADR.

The parent stamps an observation's time when it receives it, because a worker is
the process most exposed to a visitor and its clock is not accepted. The time is
therefore late by the delivery delay. Under heavy load, contacts with two sensors
within milliseconds of each other can be recorded in the wrong order, and COR-008
is then not raised; the observations and HT-001 are still stored.

## ADR-0016: Evidence encryption is optional native age/X25519 with an irreversible per-directory mode guard

**Status:** Accepted; implemented and merged (#73), with the v3 live-read
amendment merged in #77. Verification is recorded in `docs/verification.md`;
no release claim.

**Context.** The native JSONL store is intentionally local-first, but plaintext
evidence can contain sensitive attacker-controlled context. AegisMesh needs an
optional confidentiality layer without inventing cryptography, adding a key
service, changing the default offline posture, or allowing a configuration
mistake to silently resume plaintext writes after encryption was enabled.

**Decision (amended 2026-11-15, encrypted live reads).** The runtime holds only
one native public age/X25519 recipient. New `.jsonl.age` writes use
`aegismesh.ageframes/v3\n`; historical sealed v2 remains readable, unsealed v2
fails closed with v3 guidance, and v1/unknown versions are rejected. No in-place
migration or automatic rewrite occurs. See `docs/evidence-encryption.md` for
the exact binary layout: unchanged event frames, distinct checkpoint/seal markers,
and encrypted 42-byte controls binding version, kind, event count and running
SHA-256 over ordered event length/ciphertext records. Marker and encrypted kind
must agree. Age owns encryption and authentication; no new cipher is designed.

Every flush following new frames writes a checkpoint, unless age/space requires
a seal. Idle flushes write no checkpoints. Controls are bounded by 1 KiB including
framing, count toward `max_file_bytes`, and measure 250 bytes with pinned native
X25519 (about 4.12 MiB/day at five-second busy flush cadence). Size rotation,
close, a five-minute age from the first event checked at flush, or insufficient
checkpoint-plus-seal space seals the file. Empty files do not age out; only a
subsequent append opens a successor. There is no directory scan in append/flush,
and flush publishes to the OS without `fsync` or power-loss durability.

The read boundary accepts explicit bounded owner-only native X25519 identity
files only. It authenticates a file-size snapshot, then replays through the last
valid checkpoint/seal with bounded per-frame memory and revalidation. A successful
permissive read returns only that prefix and explicit typed open-segment status;
complete corrupt records and mismatched checkpoints fail closed even after a
valid checkpoint. Incomplete tails are excluded. CLI list/show/recommend JSON
carries `open_segments`; every accepted open file gets one stderr notice, while
exports preserve their NDJSON format. CLI output remains buffered/staged until
all reads succeed. `--require-sealed` restores strict exit-1 completeness checks;
legacy `Reader.ForEach` stays strict, while `ForEachVerified` returns notices.

An older open file in the existing mtime/name discovery order is an **interrupted
segment**, reported loudly by reads and as a doctor warning. Newest-only openness
is normal; it cannot alone prove whether a runtime is alive. Doctor and retention
scan structural framing/marker kinds without identities or authenticity claims.
Retention counts interrupted prefixes through their last structurally complete
checkpoint and may expire the whole file, but never deletes the active file.
Malformed framing or v2 incompleteness still blocks count retention. Retention
runs on the separate ten-minute cadence and can delay writes while holding the
store mutex; it is not a hard disk quota.

The plaintext path remains unchanged in new directories without encryption.
The owner-only persistent mode guard and existence of encrypted history refuse
later plaintext writes. Existing plaintext stays plaintext. Restart always opens
a new file and preserves prior files; key rotation changes the public recipient
while operators retain old read identities. Runtime/console never load private
identities. The console's encrypted-history-unavailable behavior is unchanged.

**Security consequences and decision flaw.** Checkpoints authenticate prefixes.
A storage-medium writer can roll an open file back to an earlier checkpoint
without detection, in addition to deleting/replacing whole files. The requested
claim that all sealed files retain full truncation detection under permissive
reads is impossible: removing the seal back to a prior checkpoint produces an
indistinguishable open v3 file. The read reports incompleteness; **strict
`--require-sealed` is needed to detect that loss of completion**. A trusted
external monotonic completion ledger could distinguish these cases, but is not
part of this change. A present/required seal binds the full event count/order;
records after it fail. Sealed v2 has no checkpoint fallback.

Anyone possessing the public recipient can still forge whole segments: this is
consistency, not writer provenance or chain of custody. Metadata and plaintext
exports remain visible. Compromised runtime hosts and stolen identities defeat
confidentiality; identity loss is unrecoverable. The mode guard is not host
attestation or isolation. This feature adds no egress, subprocess, command,
extension authority or enforcement action.

**Alternatives and synthesis.** Buffering a full pending flush in memory would
simplify callbacks but make memory depend on traffic/segment size. Staging to a
temporary file would add plaintext lifecycle and disk pressure. A two-pass read
through a fixed-size descriptor is selected: it costs a second decryption of the
verified prefix but bounds memory and keeps incomplete events out of callbacks.
A single age stream would still require private keys for structural event counts;
independent frames retain public-recipient-only writes and keyless retention.

**Amendment (2026-12-25): post-quantum recipients.** age 1.4.0 makes
ML-KEM-768 with X25519 the default key of `age-keygen`, deprecates X25519 keys
for new files and says future versions will refuse to encrypt to them. Evidence
is kept for months or years, so it is exposed to the case age describes: copied
now, decrypted later. The runtime therefore also accepts one native `age1pq1...`
recipient, and readers accept the matching identity.

- *Still one recipient.* Several would let the weakest key decide, and age itself
  refuses to mix post-quantum and other recipients. Plugins, tagged and SSH
  recipients and passphrases stay refused.
- *Readers already took up to eight identities*, tried on every frame, so mixed
  directories need no format change: this was verified, not added. No segment is
  re-encrypted; that would need private keys near the runtime, or a tool that
  rewrites evidence.
- *Container v3 is kept.* Layout is unchanged; only the bound on control records
  rises from 1016 to 2040 bytes, because a post-quantum control is 1701 bytes. A
  new version number would change nothing for older builds, which cannot decrypt
  these segments in either case and fail closed. The seal reserve depends on the
  recipient, so X25519 segments rotate exactly where they did.
- *X25519 is accepted, and reported as information* by `doctor` and POS-018,
  not refused or raised as a problem: refusing it would stop existing nodes at
  upgrade. The check reads the configuration only and does not look for old
  segments.
- *Cost.* 1459 more bytes per event, checkpoint and seal; no measurable slowdown
  of writes. Numbers are in `docs/evidence-encryption.md`. Sharing one header
  across several events would reduce this, but gives up independently
  authenticated frames, and is left out.

When a future age release removes X25519 encryption, moving to it will need a
decision on configurations that still use it; see `docs/ROADMAP.md`.

## ADR-0017 — single-node read-mostly operator console

**Status:** implemented and merged: #74 (API) and #75 (embedded UI), with UI
polish in #78 and #81. Hosted CI passed on every PR head; no deployment or
production-readiness claim.

**Context and alternatives.** Operators need bounded interactive evidence queries
without changing sensor behavior or granting remote control. Two designs were
considered: a callback inside storage coupled to console projection, or a runtime
`indexedSink` wrapping the existing storage seam. The wrapper is selected because
it leaves storage independent and shares one serialized append/index ordering
between bus input and direct correlation persistence. The original fan-out still
receives raw successful appends only. No new signal egress is introduced.

**Decision.** `evidenceindex.Index` owns immutable envelope copies, deterministic
bounded projections, filtering with HMAC cursors, overview/source aggregation,
related-event lookup and bounded subscriber channels. `console.Server` takes
`Options{Config, Security, StateDir, Index, Runtime, Rules, Meter, UI}`. The narrow
`Runtime` interface returns `Node` and `Sensor` value snapshots only, reporting
node storage metadata errors as unavailable. Physical directory metadata reads
are capped at 65536 entries, without reading evidence payloads. It exposes
no control operation. `console/auth.Manager`, `console/audit.Log` and
`console/investigations.Store` independently own authentication/session state,
append-only hash chaining, and atomic operator annotation snapshots. Shared
`console/stateio` confines fixed state names to an `os.Root`.

The runtime constructs and backfills the index, builds a dedicated listener,
starts it next to admin/sensors, then closes HTTP/SSE before tearing down sensors
and draining the bus. Plaintext history uses the existing on-disk reader.
Encryption supplies only the public recipient, so history is `unavailable` and
the console indexes live successful appends. Corrupt skipped plaintext history
also reports `unavailable`; terminal backfill errors abort startup.

In-memory indexing avoids a second database, migration protocol and dependency;
it is intentionally disposable, capped by event count and a 64 MiB accounted
envelope budget. The latter safety extension can evict before the configured
count. API lists use bounded HMAC cursors; recommendations pass at most the latest
4096 indexed envelopes to the unchanged recommendation engine. The operator token
registry stores SHA-256 digests, sessions/CSRF secrets use 32 random bytes, and
all comparisons scan the complete registry. These are high-entropy tokens, not
human password hashes. Named viewer/analyst/admin roles avoid an unreviewed
identity provider. All new implementation uses the standard library; no module
or license surface was added.

**Consequences.** Login, authorization failures, investigation changes and audit
access are recorded without secrets or note bodies. Audit rotations preserve
continuity; quotas fail closed. Per-file fsync does not make investigation and
audit a single cross-file transaction. State may already be saved if audit append
fails; the response is explicit. Chain verification establishes internal
consistency only, not writer authenticity. Audit/notes remain plaintext.

**Embedded UI.** `internal/consoleui` embeds the operator UI with `go:embed`;
the runtime passes it through `Options.UI` (nil still serves a notice). It is
plain HTML, CSS and ES modules: no build step, so `go install` keeps working, and
no third-party code, so the dependency set is unchanged. It runs under the strict
CSP and renders evidence only as text. It is served only when `console.enabled`
is true.

**Deliberately omitted.** No SSO,
fleet, tenant boundary, remote sensor/policy/config control, evidence mutation,
autonomous enforcement, history decryption, external audit anchoring, exports,
search engine/database, distributed sessions or new outbound connection ships.
Last-write-wins investigation edits have no optimistic version check, as fixed
by the v1 contract. This decision does not claim production readiness.

## ADR-0018 — outbound-only experimental fleet identity and inventory

Date: 2026-11-15. Inventory merged in #76; experimental evidence forwarding
merged in #79. Both are experimental; see verification.md for what was run.

**Context and ownership.** The console's `Runtime` seam exposes value snapshots;
its evidence index is disposable and must not become an agent transport. The
runtime already owns authoritative store/bus ordering. A separate fleet service
with a second executable/database was considered, alongside same-binary role
composition with standard-library private snapshots. The latter keeps the
existing deployment model, dependency set and credential handling while making
machine and operator listeners independent. `fleet.hub.enabled` and
`fleet.agent.enabled` default off. Operator configs reject simultaneous roles;
tests may compose both packages in one process. A hub-only runtime may have
zero sensors, keeping the control plane separate from decoys. This is experimental fleet
inventory with authenticated enrollment and heartbeats. It is not multi-tenant,
is not a managed service. Evidence disclosure now requires separate consent on both sides.

**Permanent invariant.** Agents dial the hub. The hub never dials agents and has
no channel to send commands, configuration, files or code to a node. This is a
permanent trust invariant, not an unimplemented command stub. A compromised hub
can falsify its inventory, deny enrollment/acknowledgements and expose received
metadata and redacted evidence of every forwarding node; it cannot command nodes. Responses are strictly typed acknowledgements
and never enter sensors, paths, configuration mutation or execution.

**Shape and alternatives.** `identity.Load` owns the fixed private seed;
`protocol.Sign/Parse/Decode` own the wire schema and domain-separated canonical
bytes; `hub.Hub` owns atomic token consumption, registry, revocation and replay
state; `hub.Server` owns the dedicated bounded listener; `agent.Agent` owns its
fixed destination and asynchronous delivery loop. `runtime` injects trusted
state directories, status snapshots, metrics and audit; console handlers only
administer inventory. A storage callback coupled to the fleet transport would
make evidence latency depend on networking and is rejected. A runtime append
wrapper instead counts successful local appends, including direct correlation
signals, without serializing evidence into heartbeat data.

**Authentication and transport.** Each node generates Ed25519 locally; no shared
post-enrollment bearer secret exists. Enrollment signs the exact request-bound
challenge including token, name, key and reporting interval. Node ID is a
128-bit SHA-256 prefix; the full SHA-256 key fingerprint is displayed. Tokens
are one-use 256-bit random values, hash-only at rest, expire within 24 hours,
and are exposed once. Known keys retry idempotently; revoked keys retain a
permanent tombstone. Authentication includes exact body hash, method/path,
node ID, timestamp and nonce, with 120-second skew and isolated 64-entry
replay windows per node. Heartbeats and enrollment retries each enforce minimum
spacing from the registered interval before any replay mutation. Unchanged
re-enrollment retries cannot force a durable rewrite. Revoked or throttled nodes
perform constant work and no request-driven disk IO. Stateless validation and
signature verification occur outside the registry mutex; heartbeat verification
briefly copies the stored immutable public key under the mutex.

**Abuse resistance and persistence revision.** A fleet-wide nonce cap and
synchronous full snapshot per heartbeat allowed one enrolled rogue to deny
service to other nodes. Per-node replay budgets isolate that pressure. Durable
node/key/interval/revocation and token changes remain synchronous. Liveness,
reported counters/sensors/health and replay windows coalesce into a dirty snapshot
on a five-second background cadence using the injected clock, plus orderly
shutdown. This deliberately trades crash durability of the latest interval for
bounded write frequency. After restart inventory reflects the last flushed
snapshot until the next heartbeat. A crash may reopen unflushed nonces within
the remaining ±120-second signed-timestamp window (up to 240 seconds from
receipt for a future-dated request); flushed replay entries, consumed tokens and
revocation survive. Scheduler/IO stalls can extend the nominal five-second crash
loss interval. This is explicitly not crash-proof replay prevention.

Unauthenticated clients cannot trigger synchronous rejection audits: all rejects
increment fixed-label metrics, but at most five anonymous samples and one
suppression summary per minute are written by maintenance outside the hub mutex.
Shutdown drains pending audit counts; abrupt crashes can lose them. A separate
bounded 4096-entry source-IP limiter allows 8192 requests per minute per address
and returns 429 with `Retry-After`; it ignores ports and forwarding headers.
Fixed limits avoid new configuration and accommodate 1000 ten-second nodes on a
shared NAT. A full table fails closed for new addresses until periodic pruning.
These controls pace disk/CPU pressure, with no DDoS isolation promise.

TLS is mandatory outside loopback, with system roots or an additional PEM CA;
there is no insecure verification option. Agent traffic uses the webhook's
shared egress classification at config and socket time. A dedicated
`allow_private_egress` avoids widening LLM/webhook permissions. Metadata and
link-local remain denied, redirects/proxies are refused and time/bytes are
bounded. Sensor addresses and evidence content are omitted. Hub failures affect
inventory freshness, never sensor/store availability. Audit/state have separate
fsync transactions; disk/audit failures may leave a saved state with a failed
response and require inspection. Limits and exact encoding are in
[fleet-protocol.md](fleet-protocol.md).

**Residual risks.** Node status is a signed self-report, not attestation. A stolen
unused token can enroll an attacker's key first. A stolen node private key can
impersonate that node until revocation; TLS protects payload confidentiality,
not a compromised endpoint. A compromised host/hub writer can roll back or
rewrite local plaintext state and audit. A fully reconstructed valid snapshot
cannot be detected without external anchoring. Fleet inventory reveals host
names, versions, activity and topology hints. A shared NAT can be throttled and
a full remote table can temporarily deny new addresses. Bounded work and audit quotas
limit allocation but do not provide DDoS or host resource isolation. Permanent
tombstones count toward the node cap; there is no deletion/rotation escape hatch.

**Implemented and merged (#79) — experimental evidence forwarding.** Best-effort forwarding with counted loss;
local store authoritative. Agent and hub evidence consent default off. The post-successful-append
tap feeds a bounded memory ring, including direct correlation signals; a separate signed-batch
worker and HTTP transport isolate retry latency from storage and heartbeats. The alternatives
were synchronous storage-to-network callbacks (rejected for latency coupling) and an independent
queue with encrypted disk spooling (deferred: no runtime read identity and a plaintext spool would
defeat node encryption). This slice chooses a process-only ring and explicit crash/offline loss.
Disabled enqueue does no allocation; enabled enqueue serializes only stored redacted envelopes.

Canonical `/fleet/v1/evidence` signatures use the existing replay/revocation rules, with a separate
4 MiB/1,000-event batch cap. A random process stream ID scopes monotonic forwarding ranges.
The hub rejects malformed framing, skips/counts invalid envelopes, recomputes payload hashes,
and deduplicates each node's last 4,096 event IDs. Individual 16 MiB/minute and 1,000-event/second
budgets, five-second spacing and 16 MiB retention prevent one key exhausting the 256 MiB aggregate
segment cap. Per-node locks keep evidence IO outside the registry lock; conservative atomic byte
reservations bound concurrent appends. Full limits, retry behavior and crash/dedup caveats are in
[fleet-protocol.md](fleet-protocol.md). Storage copies inherit hub encryption and count/age retention;
origin metadata never alters native envelope bytes. Live index entries carry authenticated node ID,
with current registry names resolved at read time. Hash verification means consistency on the hub,
not provenance, attestation or trustworthy telemetry. Redaction is the confidentiality control;
a compromised hub now learns redacted evidence from all consenting nodes.

**Not implemented — cross-node correlation.** Forwarded data bypasses the local correlation and
recommendation inputs. Existing correlation links resolve only within one origin.
**Not implemented — historical forwarding.** Only live successful appends enter the queue.
**Not implemented — deletion propagation.** Node and hub retention remain independent.
**Not implemented — durable spool/offline guarantee.** Overflow drops oldest, counted; crashes and
stopping with queued events leave them only on the node. An in-flight eviction can still arrive.
**Not implemented — hub-to-node traffic.** Permanently forbidden; no dialer or command channel.
**Not implemented — multi-tenant evidence.** One operator trust domain only.

**Proposed, not implemented — key rotation.** A separately reviewed protocol must
bind old/new possession and preserve revocation/audit lineage, with offline
recovery policy. **Proposed, not implemented — mTLS/attestation.** Certificates
or platform measurements would require issuer, expiry and recovery ownership;
Ed25519 request authentication currently proves key possession only.

**Proposed, not implemented — remote configuration.** Any future configuration
workflow must be a separately operated, human-reviewed local import boundary.
It cannot use the hub-to-agent response channel, which is permanently forbidden.
**Proposed, not implemented — upgrades.** Local operator acquisition and signature
verification remain a separate supply-chain process; this hub cannot distribute
or initiate upgrades.

**Proposed, not implemented — multi-tenancy.** Tenant-scoped identities, storage,
quotas, authorization, residency and retention need separate isolation design;
current state has one operator trust domain. **Proposed, not implemented — SSO.**
OIDC/session and role binding need independent review; current console token
roles remain authoritative. Hosted service ownership, billing metering, regional
placement and service-level/offline guarantees are also proposed, not implemented.
The Apache-2.0 core and this self-hosted inventory slice do not establish any of
those managed-service properties.

## ADR-0019 — SSO via OIDC (experimental)

Date: 2026-11-15. Implemented and merged in #80. Supersedes ADR-0017's original no-SSO/no-
egress limitation for this explicitly enabled authentication edge only.

**Decision.** Opt-in Authorization Code with S256 PKCE, server-side state/nonce
and independent browser-binding cookie. Public clients use PKCE; confidential
clients resolve a bounded mode-0600 config-relative file or named environment
variable and use HTTP Basic at the token endpoint. No inline secret is accepted.
Existing high-entropy token operators remain break-glass authentication;
`token_login: false` disables bearer and token-session authentication only when
OIDC is configured. Both methods create the same ephemeral session/CSRF format.
Session expiry never exceeds ID-token expiry or configured TTL. Logout is local.

**Library decision.** A stdlib JOSE implementation would add security-critical
signature, key and claim parsing without an existing standard library OIDC
implementation. We select coreos/go-oidc v3.21.0, oauth2 v0.38.0 and go-jose/v4
v4.1.4. Application code owns only policy, bounded key acquisition, claim
mapping and browser/session lifecycle. go-oidc verifies signatures/issuer/audience
with an explicit RS256/ES256/EdDSA allowlist and a go-oidc StaticKeySet populated
from vetted go-jose JWK parsing. The wrapper additionally requires exact issuer
(including for Google), sub, nonce, exp, iat, nbf and azp for multiple audiences.
Thirty-second leeway applies to future iat/nbf; expiry is strict so sessions
cannot outlive credentials. RSA keys require 2048..8192 bits; ES256 uses P-256.
No signature skip, HMAC, none algorithm, distributed claim fetch or UserInfo call.

Discovery, authorization, token and JWKS endpoints must share the exact issuer
scheme and authority. This deliberately excludes providers with cross-authority
endpoints in this slice. All redirects and environment proxies are refused.
The shared egress classifier rejects metadata/link-local even with private
opt-in; private ranges require `console.oidc.allow_private_egress`. HTTP is only
accepted for loopback development. DNS is checked again at socket connection.
Responses are bounded to 256 KiB, headers to 16 KiB, network work to five seconds;
ID tokens to 24 KiB, claim objects to 64 fields, role/tenant values to 64 strings
of 128 bytes. JWKS has at most 32 public keys, five-minute maximum reuse and at
most one fetch attempt every five seconds on a snapshot, including unknown kids.
Unknown rotated kids may therefore be refused briefly rather than cause a storm.
Discovery runs only after console Start, retries 1s..60s with exponential backoff
and refreshes every fifteen minutes after success. Failures affect SSO, not
sensor startup or token authentication. Pending state stores at most 128 attempts
for two minutes and is consumed on any callback attempt for that state.

Authorization is explicit and default-deny: role_mapping maps exact values to
viewer/analyst/admin, highest role wins; tenant membership resolves only already-
declared partitions. Names default to email, fall back to sub, are bounded and
sanitized to 64 printable ASCII bytes. Audit retains the verified issuer/subject
pair independently of that mutable name. Unmapped identities are denied/audited.
The fixed error redirect never reflects provider prose. No return-to URL,
refresh token persistence, provider logout or dynamic client registration ships.

**Risks.** A compromised IdP or wrong operator group mapping can authorize an
attacker inside mapped tenants. Existing sessions do not poll for membership
changes; TTL or restart bounds revocation latency. The IdP learns console login
activity. The OIDC path has no authority over sensors, config or enforcement.

## ADR-0020 — logical tenant isolation (experimental)

Date: 2026-11-15. Implemented and merged in #80.

**Alternatives and ownership.** Adding tenant filters independently to handlers
would leave aggregate counters, SSE, ID references and quotas easy to miss. A
single shared store with filtered views also couples eviction and quota pressure.
We instead construct separate index, investigation, audit and hub-registry
partitions at startup, and select their view once in route dispatch. Handlers
receive that view through unbound route methods. No request or claim constructs
a path: membership can only select an existing configuration-validated view.
Machine routing selects a known node's immutable registry or an outstanding
minted token's registry; full signature/token validation still occurs inside it.
Unknown-key enrollment is serialized across partitions to prevent a concurrent
A/B enrollment from binding the same key twice. Hub registries never dial nodes.

**Decision.** At most 32 canonical 3..64-byte lowercase letter/digit/hyphen
slugs are declared in `console.tenants`. Omission means exactly `default`;
`local_tenant` defaults to `default`. Token operators default to `default` or
explicitly list memberships. OIDC requires a matching tenant_claim (default
`tenants`), optionally translated through tenant_mapping; no mapped membership
means denial. A session acts in one tenant; no admin override/all view exists.
Tenant switching rotates session ID and CSRF without extending expiry, records
only the departing tenant's action and invalidates the old stream credentials.

Local evidence, sensors, rules, node metadata and agent telemetry belong to
local_tenant. Fleet enrollment credentials, nodes, forwarded evidence, indexes,
investigations and audit chains belong to their registry tenant. Separate stores
mean foreign and absent IDs use identical normal lookup/error paths, without a
global existence query. Cursors have independent partition keys. SSE subscribes
only to the selected index, and checks invalidation before each event/heartbeat.
Authentication failures without a resolved tenant use an operator-inspected
`authentication/` audit chain when multiple tenants are declared.

Existing roots migrate through an atomic rename to the fixed sibling
`.tenant-migration`, recreation of the private root/tenants directories, then an
atomic rename to `tenants/default`. Directory fsyncs order these changes; startup
resumes after interruption and refuses conflicting destinations without deleting
data. Existing audit bytes and hashes are untouched. Console and hub migrations
are independent, not one cross-directory transaction. New state is under
`<console-or-hub-state>/tenants/<declared-slug>/`; forwarded copies are in that
hub partition's `evidence/<validated-node-id>/`. Local authoritative evidence and
agent private identity layout are unchanged. State roots cannot contain local
evidence/configuration/agent identity or overlap one another. Unexpected legacy
entries are refused before any rename to preserve an accidentally selected directory. Run one process per state root; concurrent
migration/writers are unsupported. Removing a tenant declaration does not delete
its retained directory or make its data visible elsewhere.

Quotas are independent per tenant: 1000 investigations (32 MiB snapshot),
100 outstanding credentials, 1000 nodes including tombstones, 256 MiB forwarded
retention and 64 MiB accounted index. Existing per-node budgets stay unchanged.
The validated 32-partition cap provides aggregate upper bounds of 32000 nodes/
investigations, 3200 tokens, 8 GiB forwarded retention and 2 GiB accounted index.
Session eviction is tenant-scoped (1024 per tenant, 32768 globally); request/stream admission remains process-bounded. These are upper
bounds rather than disk reservations; a full disk or process overload affects
all partitions. No new external database or module is needed for tenancy.

**Honest scope.** Logical isolation inside one process, one OS user and one data
directory. Tenants share the hub's evidence encryption recipient and signing/
egress configuration. A host or process compromise crosses tenants. This is not
a hard hosted isolation boundary. There are no per-tenant keys, billing, rate
plans, independent deployments or self-service tenant creation. Timing classes
for foreign IDs and absent IDs match, but constant-time HTTP response latency and
absence of shared-resource inference are not claimed. Old bare-ID investigation
references remain local-only; cross-node annotation semantics are deferred.
## ADR-0021 — synthetic AI service decoys, honeytokens and editorial mappings

**Status:** implemented in the uncommitted AI observation pack; verification is
recorded in `docs/verification.md`. **Date:** 2026-11-22.

**Context.** AI endpoint enumeration, small validation-shaped requests and
instruction-following interactions are useful defensive observations. Request
patterns alone cannot establish client identity, intent, stolen credentials or
compromise. Existing sensors already own byte limits, static responses and
redaction before the event bus; optional process workers preserve those seams.

**Decision.** Reuse static HTTP rules for an `ai-decoy` scaffold. Generate only
synthetic bodies, deployment persona variation and two crypto/rand markers.
No inference or model/key management backend exists. Add a bounded, immutable
literal honeytoken matcher through the injected policy enforcer. Sensors match
separate acquired fields before preview truncation, retain only safe token ids
in findings and replace values before evidence. Config is strictly decoded and
validated (64 markers, 16..256-byte printable values, unique ids/values, slug
ids, enumerated kinds). No configured regex, runtime-selected command/path,
configuration mutation or enforcement action is introduced.

Append LLM-001..004, HT-001 and AGT-001 after the published detection registry;
all are observe-only even under aggressive existing severity actions. Append
COR-005..008 to the existing bounded, opt-in correlation engine. Use event-time
predicates, the existing cooldown and contributing event IDs. Cadence is not an
AI attribution mechanism: scanners and scheduled clients may also match.
Replay means the same peer host previously interacted with another sensor,
not demonstrated disclosure by that sensor.

Credential stuffing needs distinctness without retaining secrets. Carry
length-framed SHA-256 digests only as ephemeral envelope metadata and private
worker IPC, strip them before all storage/index/export/fan-out paths, and feed
only the local correlation ring after a successful authoritative append. A
stored COR-007 signal cannot be independently recomputed from saved credential
values because neither values nor digests are saved. This explicit privacy
tradeoff is preferable to durable password-verification material.

Add catalog `frameworks` references from exactly the requested editorial
ATT&CK/ATLAS/OWASP LLM 2025 table, with a pinned test covering every rule and
empty cells. Expose them in CLI and console API; caller-owned slices cannot
mutate the registry. Mappings mean "relates to", never coverage/completeness or
compliance. AGT-001 mirrors a defender-planted instruction technique, not
established attacker use. Runtime framework content is never fetched.

**Rejected alternatives.** A bus-only matcher cannot recover dropped SSH
credentials or truncated previews. Regexes from configured markers add no
value over bounded literal matching. Persisting credential digests enables
unnecessary offline guessing and increases disclosure. A new response engine
or remote LLM adds execution/egress and state that static shapes do not need.

**Consequences.** Fake marker secrecy and uniqueness within operator-owned decoy
material are operational premises. A human or scanner can replay a marker.
NAT groups clients; rotating addresses split them. Shared `/v1/*` paths cannot
identify vLLM and default to `openai_compatible`. No unacquired, encoded or
cross-field marker matching is claimed. Existing sensor limits, event/storage
contracts and enforcement semantics for older rules are retained. New data is
additive and no dependency is added. Exact predicates and the synthetic
measurement scope are in `docs/ai-threat-detection.md`.

## ADR-0022 — bounded session stories, framework relations and operator downloads

**Status:** implemented locally, uncommitted; verification in `docs/verification.md`.

**Context.** Operators need a chronological account and portable observations
without granting the console another control or egress path. The disposable
index has count/byte bounds and incomplete history; source keys are not actors.

**Alternatives considered.** Implementing each projection directly in HTTP
handlers would couple transport, grouping and rendering and duplicate CLI
indicator behavior. Persisting sessions as another mutable index would add
backfill, eviction and transactional ownership. A shared pure projection over
one bounded snapshot provides the smaller interface and preserves read-only
console ownership.

**Decision.** `evidenceindex.Analysis()` copies at most 8192 newest summaries
and consistent index stats under one read lock. `evidenceview` groups source
sessions at an idle gap greater than 30 minutes, computes deterministic cadence,
explicit automation evidence and catalog relation counts. `indicatorexport`
renders conservative IP proposals in STIX/CSV/TXT for the HTTP and local CLI
seams. `evidencereport` owns inert Markdown; the console supplies already scoped
annotations, summaries and verified local dry-run recommendations. No new
dependency, configuration field, model call, sensor control or runtime egress.
The final wire contracts and formulas are in `console-api.md`.

Session IDs hash tenant/source/first retained origin+event; they are stable
only while that anchor remains first. List cursors bind an immutable snapshot
digest and selection under the tenant's process HMAC key; stale reads restart.
A 200-event timeline also bounds phase runs. Sensor/kind lists cap at 64 with
an explicit flag. Responses/downloads cap at 2 MiB, with no partial downloads;
STIX additionally stops object construction near 2048 objects. Source reports
and assessments disclose every omitted/capped count. Credential/provider output
and arbitrary observation text never become exec, paths, policy or enforcement.

Automation requires eight non-signal events; correlated outputs cannot create
fast timing evidence. Sub-second median or regular 1..30-second timing and
listed marker/signal predicates are observations, not verdicts. Framework
relations are catalog editorial references, not execution or completeness claims.
STIX notes carry origin-qualified evidence references and conservative 15/100
confidence; no automatic blocklist application or delivery connector exists.

Report data is bounded, JSON quoted on a single line inside fixed text fences;
only static strings supply Markdown headings. Existing recommendation generation
is local-only, verified and capped; missing/forwarded references are disclosed.
All successful sensitive downloads are audited before bytes are released.

**Review corrections carried forward.** Honeytokens use crypto/rand rejection
sampling in provider-shaped formats without a visible synthetic marker. They
are never registered or validated with a provider. It is impossible to prove
offline that random strings never collide with provider credentials; do not
claim that guarantee. Committed examples reject explicit unreplaced placeholders.
Generic `/version`, `/metrics`, `/sse` paths no longer identify AI surfaces.
COR-005 accepts sub-second upper medians, or medians <=30 seconds with its
at-most-one-outlier test; zero gaps are included with timestamp caveats.

**Consequences and deferred work.** Session reconstruction is sample-dependent,
not durable actor tracking. No complete-history, hard tenancy, external SIEM
interoperability, attribution or production-capacity claim is made. UI/dev mock
integration belongs to the frontend workstream. Native evidence remains the
source of truth. No push, tag, PR, merge, release or deployment is implied.

## ADR-0023 — static MCP environments, local SIEM formats and bounded digest

**Status:** implemented locally, uncommitted; final local checks in
`docs/verification.md`. No publication or deployment is implied.

**Grounding.** Sensors pass bounded interactions through the existing policy
engine before redacted authoritative append. The console index receives only
successful appends and partitions by authenticated tenant. `evidenceview`
already owns retained sessions; native envelopes remain authoritative.
`ecsexport` and Markdown neutralisation already define read boundaries.

**Two designs considered.** (A) Make each MCP tool a callback to arbitrary
workspace/file/query adapters, and implement format/digest logic separately in
CLI and HTTP. This expands authority and duplicates behavior. (B) Compile
strict declarative entries into exact in-memory maps, keep connection-local
observation state, and share pure render/analysis packages between CLI and
HTTP. B has the smaller authority surface and one testable format contract.
No new dependency, plugin, interpreter, transport or mutable environment is
needed. A persistent attacker-selected MCP session table was also rejected:
connection context bounds ownership without a new identity/retention protocol.

**Usage and module contract.** Operators declare `Sensor.Environment` or scaffold
`init --profile ai-decoy`; sensors expose only five fixed synthetic tools.
`eventexport.Render([]event.OriginEnvelope, format)` verifies and stages
bounded bytes. `digest.Build(Input)` consumes an anchored snapshot plus explicit
operator/recommendation counts; `digest.Render` emits JSON/inert Markdown.
Console handlers own authentication/scoping/audit; CLI owns explicit local
reader/identity/output flags. `DecoyCatalog` projects configuration to value-free
metadata before the console retains it. No handler receives token values.

**Decision.** Files/env/query results remain declared static data. Names are
exact map keys, never OS paths/environment access, SQL, regexes or commands.
A server-created HTTP connection owns up to 256 steps and the first 32 scrubbed
tool names. MCP-001..003 append to detection order and cannot select policy
actions; framework mappings use existing catalog IDs only. Replay reuses
HT-001/COR-008 without upgrading cross-sensor contact into proven disclosure.

Exports support CEF, RFC5424, OTLP JSON encoding and ECS locally; 8192 inputs,
2 MiB staged bytes, origin-qualified resolution, fixed attachment names and
audit-before-disclosure. OTLP is format only; no exporter/collector is added.
Digest compares adjacent sampled windows at one anchor; source novelty is
relative, automation is evidence-consistent, recommendations are unexecuted.
CLI investigation reads are fixed-name, bounded and read-only; unavailable state
is null, not a zero. New catalog APIs are local-tenant-only and value-free.

**Perimeter decisions.** Separately budget invalid Bearer attempts using the
existing bounded throttle state; install hub rejection headers at the response
writer; audit raw event detail before bytes, including viewer reads. The real
review and failing-first evidence are in `security-review-2026-11.md`.

**Measured performance.** Share one lazy immutable SSE frame per tenant/event,
leaving filtering/admission/write deadlines per subscriber. Resolve overview
node names once per origin after counting. Matching before/after harnesses,
including a real accepting hub and enrolled synthetic identities, are in
`performance/2026-11-22`. Keep allocation/latency evidence separate; a paced
SSE workload cannot show throughput gains and single-stream overhead remains.

**Consequences.** Data contracts are additive; overview rule severity is now
catalog severity rather than an unrelated highest finding. Native event schema
is unchanged, with optional MCP observation fields. Source histograms include
all retained events independently of page size; digest/catalog/session work
uses the bounded newest sample. No hard tenant, complete-history, real SIEM,
automation attribution, production performance or perimeter-security claim.
UI/mock changes remain outside this backend task.

## ADR-0024 — exact-prefix campaigns, hedged actor vocabulary and posture checks

**Status:** implemented on branch `feat/campaigns-posture`; not merged or released.
The human reading and the role check are amended by ADR-0030.

**Context.** Defenders want to know whether separate sources ran the same
playbook, whether a session looks scripted, agent-driven or human, and whether
their deployment can observe AI-specific behaviour at all. Inputs are limited to
the bounded index projection (newest 8192 summaries per tenant): redacted
one-line summaries, rule IDs, timestamps and sensor metadata. Everything is
attacker-influenced except catalog data and the configuration.

**Options considered for campaigns.** (A) Similarity scoring (n-gram Jaccard
or longest common prefix with a threshold, then clustering). It groups more
variants but needs pairwise comparison (O(n²) over 4096 sessions), produces
transitive groups that are hard to explain, and makes membership depend on
threshold tuning nobody has measured. (B) Exact fingerprint over a bounded
prefix of collapsed, normalised shapes. Linear, deterministic, explainable in
one sentence, trivially testable; misses near-variants. **Chosen: B.**
Fingerprint = first `min(len, 8)` kind/shape pairs, at least 3 steps, at least
2 distinct source keys; ID = `cmp_` + 48 bits of SHA-256(`[tenant,
fingerprint]`). `basis` states `same_step_sequence` or `same_step_prefix`
(and `same_client_family` when all members share one).

**Actor vocabulary.** `possibly_ai_agent`, `likely_automated`, `likely_human`,
`inconclusive`. Agent level needs a content-level, agent-specific signal (agent
canary followed, chained MCP tool calls after discovery, a request-shape error
corrected within 3 s); fast or regular timing alone is only
`likely_automated`. Human level needs positive evidence (irregular
multi-second think time or typo corrections); absence of automation is
inconclusive. Conflicts and fewer than 8 interactions are inconclusive. Every
signal is listed with `present` so the UI shows what was checked. The
existing `automation` field is unchanged for compatibility.

**Client family.** The projection keeps a closed-vocabulary family derived
from the HTTP User-Agent claim and the verified HTTP status, both unserialised.
Raw User-Agents are not retained in the index; the status removes the need to
parse attacker-controllable summary suffixes.

**Posture.** Checks run over `posture.Facts`, a value snapshot derived once
from the validated config (token values, operator digests, URLs and secret
references reduced to booleans, counts and IDs), plus counts from the analysis
snapshot. Only checks the config or evidence can decide were included: there
are no configurable redaction or evidence-verification settings, admin
listeners are forced to loopback, and console cleartext beyond loopback is
rejected at validation, so those are either omitted or reported as the
validated state. Non-local console tenants get evidence-only checks.

**Consequences and limits.** Additive API fields; no persistence, egress,
model or enforcement. Campaign IDs change if the fingerprint leaves the sample
and differ between CLI (`local`) and console tenants. Near-variant campaigns,
SSH command classes, MCP rejected calls and TCP banner classes are not
represented because the index projection lacks them. No accuracy,
false-positive or attribution claim is made; thresholds are documented
constants awaiting field evaluation.

## ADR-0025 — managed accounts, API keys, session administration and read-only settings

**Status:** implemented on branch `feat/accounts-access`; not merged or released.
The read-only settings and fixed-role parts are refined by ADR-0026.

**Context.** Operators asked for per-person and per-integration access without
editing the config file and restarting for every change, for visibility into
who is signed in, for a way to end sessions, and for an audit download. The
console (ADR-0017) is read-mostly and file-configured; config operators
(token digests) and OIDC identities (ADR-0019) were the only principals.

**Alternatives.** (A) Let the console edit `console.operators` in the config
file. Rejected: it turns an authenticated HTTP request into configuration
mutation (AGENTS.md rule 2), races with operators editing the file, and would
need a reload path the runtime does not have. (B) Passwords for managed
accounts. Rejected: a human-password store needs a slow KDF, reset flows and
breach handling for no gain over high-entropy keys plus SSO. (C) A separate
state file of managed accounts that authenticate only with high-entropy API
keys, alongside unchanged config operators. **Chosen: C.**

**Decision.** `console/accounts` persists one versioned snapshot
(`<state_dir>/accounts/accounts.json`, schema `aegismesh.console.accounts/v1`)
under a private `os.Root`, replaced atomically with fsync like investigations,
decoded strictly and validated on load. Bounds: 200 accounts, 10 keys per
account (inactive keys are pruned first), names of 1..80 printable runes,
labels of 1..64, 1000 seen OIDC identities (least recently seen evicted), 4 MiB.
Roles are exactly viewer|analyst|admin: nothing in the store can grant more
than admin, and the store never contains or changes config operators, which
remain the authoritative break-glass path. A snapshot changed by another
writer since load makes later saves fail closed rather than overwrite it.

API keys are `amk_` + 32 random bytes (base64url); only SHA-256 is stored and
the token is returned once. Expiry is mandatory (1..365 days, default 90).
Authentication hashes once, scans every config digest and every managed key
with constant-time comparison (both registries, always), then fails closed for
revoked or expired keys, disabled accounts and memberships no longer declared.
Bearer failures share the existing per-address throttle. `last_used_at` changes
at most once a minute in memory and is flushed every minute and on shutdown.
Sessions opened with a key never outlive the key and end when it is revoked;
disabling an account or changing its role or tenants ends its sessions. Event
streams authenticated directly by a managed key re-verify it through the store
before each event and on each heartbeat, and stop at the key's expiry.

Principals carry stable ids: `cfg:<name>`, `acc_<16 hex>`, and
`oidc:<12 hex>` = HMAC-SHA-256 of issuer and subject under a random key kept
in the store, so neither value is exposed. Sessions stay in memory and gain
creation/last-seen times, the peer host, a closed-vocabulary client family
(the User-Agent is never stored) and an opaque handle, an HMAC of the session
id under a per-process key; handles list and revoke sessions but cannot
authenticate. `console.session_idle_seconds` (default 1800, 0 disables)
ends inactive sessions; event streams do not count as activity.

Instance administration (`/api/v1/admin/*`, `/api/v1/system`) requires the
admin role and membership of `local_tenant`; its changes go to the local
tenant's audit chain. This is a deliberate, metadata-only exception to the
ADR-0020 "no all-tenant view": administrators see principals and sessions of
every tenant, never evidence. A change that would leave no administrator who
can sign in (config admins with local membership while token login is on,
plus active managed admins with local membership and a usable key) answers
409 `last_admin`; OIDC admins are not counted because the IdP can remove them.

**Settings stay file-driven.** `GET /api/v1/admin/settings` is read-only and
secret-free, with the value's source (config, env, default, or runtime for
observed facts). UI editing was not added because it would need: a validated
write path that never lets request data reach configuration (rule 2), a reload
model the runtime lacks (most values bind listeners or size buffers at
start), conflict handling with file edits and env overrides, and a review of
which settings may change without a restart. Until then the note on every item
says how to change it.

**Audit.** New actions are recorded with actor id, target id and outcome,
never tokens, digests or session ids: `account.create`, `account.update`,
`key.create`, `key.revoke`, `session.revoke`, `preferences.update`,
`audit.export`. Records gain an optional `actor_id`; older records keep their
canonical hashes. Export is bounded to 10000 records per download, appended
to the chain before any byte is sent, and its JSONL is the canonical record
encoding so the chain can be re-verified offline; CSV prefixes cells starting
with `= + - @` TAB or CR with an apostrophe.

**Offline break-glass.** `aegismesh accounts list|disable|enable|key revoke
--state-dir DIR` edits the store with the same validation while the console is
stopped, audits as `cli:local` and skips the last-admin guard. It never mints
keys or creates accounts.

**Enterprise readiness — what exists.** Per-person and service accounts with
expiring, revocable API keys; SSO via OIDC with role and tenant mapping;
viewer/analyst/admin roles; session listing, revocation and idle timeout; a
hash-chained audit trail with bounded export; a read-only effective settings
view; component status; logical tenants.

**What does not exist (by design or not yet).** No SCIM or other user
provisioning API; no password authentication, by design; no MFA beyond what
the IdP enforces; sessions live in one process and are lost on restart and not
shared across replicas (there is no supported multi-replica console); no UI
configuration editing; no fine-grained or custom roles; no IP allowlists per
key; no external audit anchoring or SIEM streaming of the audit trail; no
compliance certification of any kind. Managed state and audit are plaintext
even with evidence encryption; use an encrypted volume when that matters.

**Consequences.** One more fixed-name state file and directory, no new
dependency, no new egress. Store save and audit append remain separate
transactions as for investigations (503 says which one failed).

## ADR-0026 — permission catalogue, custom roles and a narrow settings overlay

**Status:** implemented on branch `feat/roles-settings`; not merged or released.

**Context.** Teams asked for roles between analyst and admin (an auditor, an
account manager, an integration that only exports), and for routine console
settings (session lifetime, idle timeout, key lifetimes, a sign-in banner, an
organization name) without a file edit and restart. ADR-0017 keeps the console
read-mostly with no remote sensor, policy or config control; ADR-0025 kept
settings file-driven and roles fixed, listing what editing would need.

**Alternatives.** (A) Edit the config file from the console. Rejected for the
reasons in ADR-0025: request data would mutate configuration (AGENTS.md rule
2), races with file edits, and most values need a restart. (B) Make every
setting editable through an overlay. Rejected: listeners, TLS, tenants, OIDC,
storage, encryption, detection actions and fleet change what the node exposes
or enforces. (C) A fixed allowlist of console-only values with low blast
radius, in a separate overlay, off by default. **Chosen: C.** For roles, (A)
more fixed roles or (B) a permission catalogue with custom combinations;
**chosen: B**, with the built-in roles expressed in it.

**Decision — permissions.** `console/permission` compiles in a versioned
catalogue of 18 ids (`evidence.read`, `analysis.read`, `evidence.export`,
`reports.download`, `investigations.read|write`, `audit.read|export`,
`fleet.read|manage`, `accounts.read|manage`, `roles.manage`,
`sessions.manage`, `settings.read|manage`, `system.read`, `keys.self`) with a
risk level (high = can grant access or change behaviour). Every route declares
one id, or none for a principal's own session, profile and preferences.
viewer = evidence, analysis, investigations and fleet reads plus `keys.self`;
analyst adds exports, reports and investigation writes; admin holds all. A
test sends a real request for every route as each built-in role and pins the
result recorded before the refactor. Administration routes keep the
`local_tenant` membership requirement. A principal's role resolves to
permissions on every request, so a role edit applies at the next request of
every key and session holding it, and event streams re-check `evidence.read`
on each event and heartbeat. `auth.Granted` remains only to choose the
highest mapped built-in role in OIDC role mapping.

**Decision — custom roles.** Up to 32 roles (`role_<12 hex>`, names 1..40
runes unique case-insensitively and distinct from built-in names) are stored
in the accounts snapshot, schema v2; v1 migrates on open, keeping the v1
document as `accounts.v1.json`, and a newer schema is refused with a clear
error. Only managed accounts may hold them; config operators and OIDC
mappings keep built-in names this round because their values come from files
and the IdP. Combination rules: `roles.manage` and `settings.manage` need
`accounts.manage`; `accounts.manage` and `sessions.manage` need
`accounts.read`; `settings.manage` needs `settings.read`. Built-ins are
immutable (409 `builtin`); assigned roles cannot be deleted (409 `in_use`);
the last-admin guard counts principals that can manage both accounts and
roles. **No escalation:** every administration change is refused with 403
`exceeds_own_permissions` when it would grant or touch permissions the
caller's role lacks — creating or re-roling an account to a wider role,
changing, disabling, minting or revoking keys for an account holding more,
creating or widening a role beyond the caller's set, editing or deleting a
role holding more, and ending a session of a more privileged principal. Built-in
admin holds every permission and is never refused.

**Decision — settings overlay.** `console.settings_editing` is `off` by
default; `console` lets principals with `settings.manage` override exactly:
session lifetime (900..86400 s), idle timeout (0 or 300..86400 s), maximum and
default API key lifetime, sign-in banner, organization name, default time
window, and accepted posture risks. The overlay
(`<state_dir>/settings/settings.json`, `aegismesh.console.settings/v1`) is
strict-decoded, size-capped, atomically replaced and checked for foreign
writers; its keys come from the compiled allowlist, values are validated
before storage and again before use, and every change needs a reason and is
audited (`settings.update`, `settings.revert`) with key, previous and new
values and a history entry (capped at 500). The config file is never written.
Values apply live through existing setters (session TTL for new sessions,
idle timeout at once, key limits for new keys, banner and organization name in
`/api/v1/meta`). With editing off the overlay is retained but not applied, so
the file is again the only source. An override that no longer validates at
startup is ignored with a warning, POS-022 and the `settings` system component
report it, and the console starts; an unreadable or newer overlay is neither
applied nor written.

**Decision — accepted risk.** An attention posture check may be accepted
with a reason and an expiry at most 180 days ahead (`posture.accept`,
`posture.unaccept`); it reports `accepted` and is counted separately; expired
acceptances are ignored and pruned. New checks POS-020 (who can change
settings), POS-021 (service accounts holding high-risk permissions through a
custom role) and POS-022 (ignored overlay values).

**Why this is acceptable under ADR-0017 and AGENTS.md rule 2.** Request data
selects a value only within a fixed allowlist of console-presentation and
session-lifetime keys, each bounded by the same or stricter limits as the
file; nothing reaches `os/exec`, path selection, sensor behaviour, listeners,
storage, encryption, detection actions, fleet, tenants or OIDC endpoints. The
feature is opt-in per deployment and its use is attributable.

**What remains forbidden.** Editing anything outside the allowlist; writing
the config file; remote sensor, policy, listener or fleet control; custom
roles for config operators or OIDC mappings; any permission beyond the
catalogue.

**Consequences.** One more fixed-name state file; no new dependency or egress.
Audit records' role field allows 24 bytes for custom role ids. Overlay save
and audit append remain separate transactions (503 says which failed). A
same-UID local writer can still edit the overlay or accounts file, as before.

## ADR-0027 — in-console notifications, investigation workspace and incremental sessions

**Status:** implemented on branch `feat/notifications-workspace`; not merged or released.

**Context.** Operators asked to be told when something worth a look happens
(a planted credential replayed, an agent canary, a new campaign, posture
drift, a change to their own access) without watching the event stream, and
to turn a campaign or session into an investigation with one action.
AGENTS.md forbids new egress and forbids untrusted data becoming behaviour;
the inbox must therefore be a read model inside the console, derived only
from evidence already indexed and from console state.

**Alternatives.** (A) Push alerts out (mail, webhook, chat). Rejected: new
egress, credentials to store, and attacker-triggered outbound traffic.
(B) Persist rendered titles and summaries. Rejected: any template mistake
would be stored forever and observation text could reach the inbox. (C)
Persist structured facts only and render from fixed templates at read time,
derive inside the console process, bound every dimension. **Chosen: C.**

**Decision — derivation.** One deriver per tenant view walks index append
ordinals (`Index.Appended`, newest 8,192 per pass, woken by a one-slot
non-blocking signal; it holds no stream slot) and maps each new summary to at
most three candidates: `honeytoken_replay` for HT-001/COR-008 (critical),
`agent_canary` for AGT-001 (high), `critical_observation` for any other
catalog rule of severity high or critical. Every 15 s while the index
changes it compares campaign ids with the remembered set (1,024) and adds
`new_campaign` (medium) once per id; every 60 s it evaluates posture and adds
`posture_attention` (medium) for checks newly in attention and for
acceptances expiring within 7 days (once per check and expiry). Console
actions add `account_security` (high: a key created or revoked for your
account, your role or tenants changed, one of your sessions ended by someone
else) and `assignment` (medium: an investigation assigned to you by someone
else). Derived state is persisted at most once a second.

**Decision — no text from attackers.** Items store kind, severity, times,
a group count, a link (closed route set, ids checked against their
grammars) and facts: catalog rule id, source key and sensor id only when they
match strict grammars (`^[0-9A-Za-z.:\[\]%_-]{1,64}$`, `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`),
campaign/check/investigation ids, counts and closed-vocabulary reasons.
Titles and summaries are composed from fixed templates when listed or
streamed; a fact failing its grammar renders as "an unrecognised source" or
"an unnamed sensor". Paths, tool names, user agents, campaign labels, note
and title text never reach an item. The same rule applies to the first note
of an investigation opened from a campaign or session (basis codes, counts,
rule ids, validated source keys and sensor ids, the fixed campaign caveats).

**Decision — flood bounds.** Repeats of one kind + rule + source within 10
minutes of an item's first observation increase `group_count` (saturating at
10⁶) instead of creating items. New evidence-derived items (the three
observation kinds and `new_campaign`) are limited per tenant to 20 per
observation-time minute and 60 per wall-clock minute; beyond that, candidates
fold into one overflow item per rule per 10 wall-clock minutes. Since ADR-0032 it
counts the events of that rule in the period of the folded events, not the ten
minutes in which they were folded. Nothing is
dropped silently: every folded candidate is counted and its observation stays
in the event list. Per-tenant ring of 2,000 items (oldest dropped), at most 256
principals with read state or preferences (least recently active dropped),
16 live subscribers per tenant, 16 notification streams overall (separate
from the 16 event streams and from the 8 request slots).

**Decision — persistence and restarts.** `<tenant state dir>/notifications.json`
(`aegismesh.notifications/v1`) holds items, per-principal read state (a
watermark plus individual ids still in the ring), preferences and the
deriver memory: a high-water mark (time, event key) of derived observations,
seen campaign ids, the last attention set and notified expiries. It is
strict-decoded, capped by the 32 MiB state limit, atomically replaced, and a
corrupt file or a stale `.tmp` fails start-up with an actionable message (the
file holds only derived items and read state). On start-up the deriver
re-reads the retained index but skips observations at or before the
persisted high-water mark, so a restart neither duplicates items nor makes
old ones unread; observations evicted before start-up are never derived.
Out-of-order observations older than the start-up mark (late forwarded
evidence) are not derived after a restart.

**Decision — visibility.** `GET /api/v1/notifications` needs only
authentication; each item is filtered on every request by the caller's
current permissions: evidence kinds need `evidence.read`, posture needs
`analysis.read`, `account_security` and `assignment` are recipient-only.
Preferences (kinds, minimum severity) and read state are per principal per
tenant; `account_security` cannot be disabled or filtered by severity. A
sibling SSE stream (`/api/v1/notifications/stream`) re-verifies the
credential on every frame like the event stream (cookie session alive,
managed key usable and in the tenant) and re-resolves the role per item, so a
removed permission stops delivery of the items it gated at once and a
revoked credential ends the stream. Items never cross tenants; account items
are written into each tenant the affected principal belongs to.

**Decision — workspace.** (Storage format and limits superseded by ADR-0029.)
Investigations (snapshot schema `aegismesh.investigations/v2`; the legacy map is read and migrated in memory
with an empty log and rewritten on the next change) gain `origin`,
`assignee` (an active principal of the tenant whose role grants
`investigations.read`, validated at assignment), a bounded activity log
(200 entries, oldest dropped) whose details come from fixed words, ids and
counts, and a computed summary. `POST /campaigns|sessions/{id}/investigation`
attach at most 200 local events (round-robin, newest per session first) and
are audited as `investigation.create` with the origin. No new permission was
needed; the assignee list uses `investigations.write`.

**Decision — incremental sessions.** Sessions of a source depend only on
that source's events. After an append or eviction the memo aligns the new
sample with the previous generation (insertions anywhere, drops at the
oldest end, at most 1,024 changes) and regroups only the affected sources;
anything else falls back to a full recompute. An equivalence test compares
the result with a full recompute after every random batch (out-of-order
times, idle gaps, eviction, sample truncation, forwarded collisions).

**Consequences.** One fixed-name file per tenant; no dependency, no egress,
no new permission. Read-state changes and preference changes are audited
(`notification.read`, `notification.preferences`), assignments as
`investigation.assign`. The inbox is an observation feed, not incident
management: a notification asserts that an observation matched a rule, not
that an attack happened. Opening an investigation from a campaign twice
creates two investigations (the console disables the button while a request
is in flight). The memo can now hold one previous generation's sample and
sessions until the next generation's sessions are computed.

## ADR-0028 — ingest priority, connection admission, disk pressure and decoy fingerprints

**Status:** implemented on branch `feat/tool-hardening-r9`; not merged or released.

**Context.** An independent round-9 critique claimed that one EMFILE could
stop the runtime, one source could hold every SSH/TCP slot, scanner noise
could evict canary evidence, LLM fallback had no budget, retention held the
store lock while reading every closed segment, and decoys named themselves on
the wire. A loopback stress harness (`make stress`) confirmed each claim
before any fix (docs/performance/2026-11-30). AGENTS.md requires bounded
queues, loopback defaults, and that attacker data never select behaviour.

**Decision — admission.** One `sensor.ConnLimiter` per sensor with a global
and a per-source cap (IPv4 address, IPv6 /64), applied at Accept before any
protocol byte; excess connections are closed and counted. Defaults: SSH
128/16, TCP 256/32, HTTP and MCP 512/64, so one source gets at most 1/8 of
the slots. The TCP semaphore no longer blocks Accept. Accept loops back off
5 ms → 1 s on transient errors and end only on a closed listener.
Alternatives: token-bucket connection rates (rejected for now: caps on
concurrency are what exhausted slots; rates can be added without changing
this seam); kernel-level limits (out of the stdlib-only scope).

**Decision — ingest priority.** The bus gets a second, reserved lane (1,024)
for high-value envelopes: canary invocations, HT-001, AGT-001, MCP-001, and
any high/critical finding, recognised from the sensor-encoded observation
(attacker text is JSON-escaped and cannot forge the markers). High-value
spills into the ordinary lane only when its reserve is full; the consumer
drains the reserve first. Drops are counted per class (`low`, `high_value`,
`low_shed`). Order: FIFO per lane; across lanes a high-value envelope may be
stored before slightly earlier ordinary envelopes. The store never promised
seq order across concurrent sensors; the index sorts by envelope time.
Alternatives: evicting queued noise for a canary (rejected: needs a
lock-protected deque on the hot path for little gain over a reserve);
separate consumers per lane (rejected: two writers on one segment).
Limitation: findings are attacker-triggerable, so a targeted flood can still
fill the reserve.

**Decision — disk.** Retention snapshots the active segment under the lock,
then lists, counts (with a cache keyed by name, size, mtime of immutable
closed segments) and deletes outside it; unreadable segments are skipped and
counted, never deleted. `storage.retention.max_bytes` is off by default
(deleting evidence by size is the operator's call). `storage.min_free_bytes`
defaults to 256 MiB: below it readiness fails, ordinary events are shed and
high-value events are still written, with 10% hysteresis. Rotation and close
fsync (rotation in the background, off the append path); an optional
`storage.sync_high_value` fsyncs high-value events at most every 100 ms.
Shutdown drains the bus before the fleet agent, which forwards its queue for
up to 3 s.

**Decision — LLM fallback budget.** Remote providers are wrapped in
`llm.Budgeted`: a non-blocking global concurrency cap (4), a per-source token
bucket (6/min, burst 3, 4,096 sources LRU) and a bounded TTL cache (256
entries, 10 min) keyed by sensor, method and normalised path. Over budget
answers the existing static 404. Fallback input and the HTTP evidence preview
are bounded before scrubbing (S4 showed multi-MiB scrubs dominating CPU).
Cached text is only text and passes the untrusted-output pipeline again.

**Decision — detection.** EXF-001's path alternatives never matched (`\b`
before `/` or `.`). Fixing them in place would make every dotfile scan a
high-severity refuse, a visible 403 that fingerprints the decoy, so they move
to an observe-only PRB-001. ESC-001 loses its bare `"method":"tools/call"`
branch, which fired on every benign MCP request. New observe-only TRV-001
(traversal) and DRP-001 (download-and-execute shapes) read request text only.
IDs and order are unchanged; new rules are appended; a scanner corpus pins
findings.

**Decision — fingerprints.** No response header names the product or the
policy verdict; wire-visible defaults are generic (OpenSSH_9.6 banner,
`nginx` Server header, `internal-tools` MCP name); MCP transport errors are
JSON-RPC shaped; `initialize` sets an opaque `Mcp-Session-Id` and echoes a
supported protocol version. The SSH host key persists at the fixed path
`<data_dir>/ssh_host_ed25519_key` (0600, exclusive create, strict checks on
reuse); `ssh.ephemeral_host_key` opts out; isolated workers keep per-start
keys because they hold no data-dir authority. net/http's own 400/431 pages
for malformed requests remain (not changeable without replacing the server).

**Measured.** See docs/performance/2026-11-30: S1 sensors survive EMFILE;
S2 second source 5/5 (was 0/5 SSH); S3b canary drops 0/192 (was 186/206);
S4 goroutines 211 (was 915), heap 58 MiB (was 497); S8 max append during
retention 26.9 ms (was 256 ms, the whole pass); S9 fingerprint hits 12, all
stdlib (was 28).

**Not done.** Late-timestamp index insert cost (L: S6 p99 still ~100 ms+ on a
loaded host; fixed 2026-12-25); a scripted static SSH shell (needs its own ADR);
retention holds for investigation-referenced evidence (M; solved differently in
ADR-0029); HTTP malformed-request persona pages.

## ADR-0029 — investigations keep their evidence, and have an end

**Status:** implemented on branch `feat/lasting-evidence`; not merged or released.

**Context.** An investigation referred to events by id only. Retention deletes
whole segments by age, count or size, and the in-memory index keeps the newest
part (about 13,300 of 57,500 stored events with the large demo seed, because of
its 64 MiB budget). A case could lose the evidence it was built from without
saying so. ADR-0028 left this open ("retention holds for
investigation-referenced evidence"). Two more limits met here: a store held at
most 1,000 cases with no way to remove one, and every note rewrote one file of
up to 32 MiB.

**Alternatives.** (A) *Retention holds*: do not delete a segment while a case
refers to an event in it. Rejected: one event pins up to 16 MiB, so a few cases
defeat `max_events`, `max_age_days` and `max_bytes`, which are the operator's
disk bounds; the console still could not show an event the index dropped
without scanning segments per request. (B) *Encrypted copies* to the configured
age recipient. Rejected for now: the runtime has no private identity, so the
console could never read or verify them; they would only repeat what the
encrypted segments hold. (C) *Copies inside the case record.* Rejected: every
note would rewrite the evidence. (D) *A bounded copy of the envelope in a file
beside the case record.* **Chosen: D.**

**Decision — the copy.** Attaching an event (also through a campaign or a
session) stores the exact encoded envelope, one line per event, and records in
the case: the event's own `payload_sha256`, the SHA-256 of the whole line, its
size, time and catalog severity. Reading a case hashes every line again. A line
that matches no recorded hash is never parsed or shown; its event is reported as
`altered`, and the index entry is used when there still is one. The payload hash
alone would not do: it covers the observation only, and someone rewriting the
copy can rewrite it too.

**Decision — honesty per event.** `kept` (a verified copy), `indexed` (readable
from memory now, will not last), `gone`, or `altered`, with the reason there is no copy.
Reaching a bound never refuses the attachment, and never evicts an older copy:
the reference is stored, says why it has no copy, and keeps the payload hash, so
a copy found elsewhere can still be checked. Attaching the event again retries.

**Decision — bounds.** 200 events and 8 MiB of copies per case (one read hashes
all of them); 256 MiB per tenant store by default
(`console.case_evidence_max_bytes`, `-1` turns copies off). A copy is refused
when writing it would take the file system holding the console state below
`storage.min_free_bytes`, or while the watermark is tripped, so cases never cause
the shedding of ADR-0028. Copies do not count towards `storage.retention.*` and
**outlive it**: where retention is a legal duty to delete, turn copies off or
delete the cases.

**Decision — encryption.** With `storage.encryption` enabled no copy is stored,
and neither are the event's hash (it would confirm a guess of the content) nor
its severity. Such events behave as before this change and say
`encryption`. Copies made before encryption was turned on stay, like the
plaintext segments written before it.

**Decision — start-up.** Attached events without a copy are looked for in the
index and then, once, in the stored plaintext segments, and copied. This
recovers cases from before this change as far as retention allows. Events a
complete search did not contain get `searched_at` and are not searched again; an
incomplete search records nothing.

**Decision — who may read and what is recorded.** A copy is served by
`GET /api/v1/events/{id}` with the same permission (`evidence.read`) and the
same `event.read` audit record as an indexed event, from the caller's tenant
only. An altered copy answers 409 `evidence_altered` and is audited as an error.
Only local events can be attached, as before: a case stores bare ids, which
would be ambiguous for forwarded events.

**Decision — the last copy.** Keeping copies means that removing one can destroy
evidence. Detaching stays with `investigations.write` while a durable copy
survives: the byte-identical event is read back, at that moment, from a verified
copy in another case or from a stored segment written around its time (at most
64 MiB read). The index does not count: it is memory, and may hold an event whose
segment is already deleted until the next eviction or restart. Otherwise the
change needs `investigations.delete` and is refused with 403 `last_copy`. "Could
not tell" counts as the last copy: encrypted or unreadable segments, a write
buffer that cannot be flushed, an altered copy, a lookup over its bound. The decision, the audit record and the change
happen under the store's one write lock, so two detaches cannot each count on
the other case. The record (`dropped_copy`, `last_copy`) is appended before
anything changes, and without it nothing does. Accepted: retention may delete the
confirming segment moments after the detach. Retention is the operator's own
policy, it applies to every event no case keeps, and the audit record says that
the copy was dropped.

**Decision — lifecycle.** Archiving makes a case read-only, keeps its evidence,
and removes it from lists, open counts and notifications; it is reversible and
needs `investigations.write`. Deleting needs an archived case and
`investigations.delete`, a new high-risk permission only `admin` holds among the
built-in roles: it destroys copies that may exist nowhere else, which editing
does not. A custom role can hold it without `investigations.write`, which
separates archiving from deleting. The audit record (id and counts) is written
first. Files are unlinked, not overwritten; backups and snapshots keep what they
have. Bounds: 1,000 active and 2,000 archived cases, 64 MiB of records.

**Decision — layout and migration.** `investigations/<name>.json` holds one case,
`<name>.jsonl` its copies; `<name>` is a digest of the server-generated id, so no
request value reaches a path. A change writes only its case. Copies are written
before the record that claims them and removed after the record that stops
claiming them; a deletion first renames the copies, so an interruption is
finished or undone at the next start. Copies without a record are reported in
the log and never removed: the record may have been moved aside for inspection.
`investigations.json` stays as the marker `aegismesh.investigations/v3`. The two
earlier formats are migrated at start: staged, synced, read back, renamed, then
the marker is replaced. No old file is left behind, because it would survive the
deletion of its cases: back up `state_dir` before upgrading. Earlier binaries refuse the
marker instead of starting empty, and this one refuses newer schemas by name.

**Consequences.** One note on a small case with 1,000 others (27 MiB) went from
180 ms and 93 MB allocated to 8 ms and 0.2 MB (docs/performance/2026-12-25).
Copies are plaintext like the segments they come from. A same-UID local writer
who changes copy and record together is not detected, as for segments and the
audit chain: hashes show consistency, not custody.

**Not done.** Attaching forwarded events; readable copies under encryption
(needs an identity in the runtime, against ADR-0016); searching segments for an
event attached after it left the index without a restart.

## ADR-0030 — readings, exports and counts that cannot mislead

**Status:** implemented on branch `feat/true-numbers`.

**Context.** An operator new to the product did real tasks with the seeded demo
and was led to wrong conclusions: credential-stuffing visits read as a person,
two medians for one visit, a blocklist holding 127.0.0.1, SIEM files without a
standard address field, 76 visitors on one screen and 33 on another, and a week
announced over under two days of readable history.

**Decision — readings.** `likely_human` needs a behavioural signal and a second
human-like one. COR-005 and COR-007 are automation signals of their own;
COR-005 no longer sets `regular_cadence`, because it judges a short run and also
fires on fast irregular ones. Irregular pauses alone do not cancel an automation
signal. Considered and rejected: reporting every conflict as `inconclusive`. It
avoids the contradiction but gave visits of one campaign different readings for
no reason an operator could see. A browser User-Agent is accepted as the weak
second signal because nothing stronger exists in the projection; it is a claim
by the client and the wording says so.

**Decision — pace.** One measurement over the visitor's own interactions feeds
the cadence figures, the signals, the automation evidence, the timeline gaps and
the source histogram.

**Decision — exports.** CEF and ECS use their standard address, rule, severity
and action fields. ECS now reads the shared evidence projection, which amends
ADR-0009's envelope-only mapping; the native envelope stays whole. Addresses that
are not globally reachable never enter an indicator format, and the output
counts them by reason. Documentation ranges stay in: the demo is made of them
and blocking them is harmless. A campaign is an export scope with the existing
permission, audit and bounds.

**Decision — counts.** The server groups visits over the whole analysis sample;
the digest and the session filter use the same code. Responses state how far back
their data reaches, whether that covers the window and what limits it. Totals
separate visitor events from the tool's own signals. Nothing new is cached: the
grouping costs 2 to 3 ms on the memoised sessions of the large seed.

**Decision — who sees what.** Counts follow `analysis.read`, anything naming a
source or a visit follows `evidence.read`, case titles follow
`investigations.read`; each is resolved per request. `/recommendations` keeps
returning event ids and payload hashes to `analysis.read`: they open nothing and
carry no content. The threat model records what that role can infer.

**Consequences.** Readings change for existing evidence, CEF headers change, the
ECS mapping version is `aegismesh.ecs/v2`, and blocklists can be shorter; the
changelog lists each. All API changes are additive. The seeded comparison shows
consistency with what was generated, not accuracy on real traffic.

## ADR-0031 — a memory of visitors that outlives the sample

**Status:** implemented on branch `feat/visitor-memory`.

**Context.** Visits, readings and campaigns are computed from the newest 8,192
events. On the large demo seed that is about one of seven days: 712 of 1,075
addresses and 12 of 40 campaigns are missing, and 309 of the 363 addresses shown
have a first sighting that is too late (docs/performance/2026-12-25). An operator
asks two things about any address: have we seen it before, and is it new? The slow
visitor is the one the sample loses.

**Alternatives.** (A) *A larger sample or index*: moves the edge, costs memory
with every event, and still ends. (B) *Scan stored segments per question*: seconds
per request, nothing once retention deleted them, nothing with encryption. (C) *A
summary updated when a visit closes, joined with the sample when read* (the
proposal in the performance notes). Rejected: a visit can be in both, session ids
change when the sample cuts a visit, and a late event reopens a closed one, so
every reader would have to subtract. (D) *A summary that counts every stored event
once, the sample's included.* **Chosen: D.** Nothing is ever added up from two
places: a figure is the sample's or the memory's, and the response says which.

**Decision — counting.** Per address: first and last sighting, events, signals,
decoy tool calls, highest severity, sensor ids, kinds, catalog rules, the newest 16
visits one by one, and older ones added up per step digest. An event joins every
visit it is within 30 minutes of. That rule depends on the set of times and not on
their order, so late events extend, join or open visits exactly as a full
computation would. When one falls among visits that are only sums, the number of
visits is marked approximate.

**Decision — once, across restarts.** The memory is saved together with the stored
position it was counted up to: how many records of each segment. At start-up the
segments are read anyway, to fill the index; records the memory already has are
passed over and the rest are counted. Segments are append-only and never reopened,
so the position is exact after an orderly stop, after a crash and in the middle of
a visit. The store's buffer is written out before a position is saved, so a crash
cannot lose an event the memory counted. Without a saved memory the same path
rebuilds it from everything stored.

**Decision — what "new" may mean.** `complete_since` is one time with one meaning:
every address with a stored event after it is remembered. It is the latest of: when
counting began (after a rebuild, the first stored event), the end of a period whose
events may not have been counted, the last sighting of the most recently seen
address dropped for a limit, and the age limit. `first_time` is said only about a
moment after it, `before` only when an earlier visit is known, and everything else
is `unknown`.

**Decision — readings are stored, not recomputed.** Recomputing needs the events,
and those are what is gone. A visit is read by the existing code when it has ended
and all its events are still indexed; the reading is kept with
`evidenceview.AnalysisVersion`, and so is the step digest. After a change of rules
an old reading keeps its version, and is made again only while the events are at
hand. A test pins the results of a fixed history to the version, so the rules cannot
change without it. A visit whose events were not all available has no reading.

**Decision — campaigns are computed from the visits.** There is no second table to
keep consistent. The digest is the campaign id of ADR-0024, tenant included.
`shared_since` is when the second address appeared, which decides whether a
campaign is older than the sample.

**Decision — bounds.** Per tenant 10,000 addresses, 16 visits each and 16 MiB; a
write at most once a minute and 32 KiB/s on average. Addresses that matched a rule
have up to 8,000 places and those that matched none have the rest, so a flood of
one-event visitors can only displace its own kind. Among the matched, the least
severe go first, then the least recently seen. One IPv6 /64, which a single host can
own, gets 512 places; what it overflows limits only what is said about that network.

**Decision — privacy.** An address would outlive its evidence, so the memory has its
own age limit, `console.visitor_memory_days`. By default it follows
`storage.retention.max_age_days`: an upgrade keeps no address longer than the
operator already declared, and a longer memory is a choice. While an address keeps
coming back its first sighting and totals are kept; single visits past the limit are
not. `-1` turns the memory off and deletes its files. With `storage.encryption`
nothing is written and an existing file is deleted; the memory then lasts as long as
the process. No observed text is stored: an address must parse as one, sensor ids
must match their grammar, rules come from the catalog, and steps exist only as the
digest.

**Decision — files.** `<tenant state>/visitors/` holds 32 parts and a manifest with
the positions and a SHA-256 of each part. A save writes the changed parts under new
names, then replaces the manifest, then removes the old parts, so any interruption
leaves one complete state. A damaged or newer file never stops the start: it is left
alone, the memory is rebuilt in the process from stored evidence, nothing is saved,
and the API, the system page and POS-017 say so. Nothing is written or deleted before
the runtime really starts, so a dry run beside a running node is harmless.

**Decision — POS-017.** A full sample is normal on a busy node, and a check that is
always in attention is not read. It is now `ok` when older visits are remembered,
`info` when they are not by configuration or because the memory is full, and
`attention` only when the memory cannot be kept or deleted.

**Who may read it.** The permissions of what it summarises: anything naming an
address or a campaign needs `evidence.read`, counts go with the figures beside them.
Each tenant has its own memory, held by its view.

**Consequences.** 1 µs or less per event; on the large seed a rebuild adds about a
quarter of a second to a start that took 1.1 s, and a restart 0.06 s. The state
directory now holds addresses for up to the age limit: treat its backups like
evidence. Events dropped before storage are unknown to the memory as to everything
else.

**Not done.** Reading forwarded evidence back at start-up. A hub counts forwarded
events as they arrive; if any were stored after the last save (a crash, or an older
version running meanwhile) or before there was a memory, `complete_since` moves to
the start of the process. An orderly restart does not move it. Deleting one
address (the evidence would still hold it). Steps of a campaign that left the
sample. A memory under encryption (needs an identity in the runtime, against
ADR-0016).

## ADR-0032 — figures, files and limits an operator can act on

Status: accepted (2026-12-25)

**Context.** A second operator did eleven tasks on the large demo history and would not
have fed a firewall or a SIEM from it. The week had 11,555 events in the overview and
7,118 in the digest; the week's address file held 362 of 531 addresses without saying
so, and the 24-hour SIEM and STIX files were refused after the click. A campaign said
"not performed" of visits that had performed the step. A viewer could outlive the end
date an administrator had set. A deleted case left only an id behind.

**Decision — one figure for a window.** The figures disagreed because each view read its own
part: the digest, visits and exports the newest 8,192 events, the overview the whole
index. The analysis sample is now everything the index can hold (16,384 events, from
its 64 MiB and at least 4 KiB for each). Who came in a window is computed by one
function for every view. Where the index does not reach the start of the window, the
visitor memory (ADR-0031) completes it. Every figure carries its period and says when it
is incomplete, by what, and since when it is complete. Events cannot be completed from
the memory, so an event figure for 7 days can stay incomplete, and says so. A test
compares all views for 1 h, 24 h and 7 d.

**Decision — files say what they lack.** An address file takes remembered addresses
too. Limits are 16,384 events and 64 MiB, measured before the first byte. A plan says
beforehand what each file holds and whether it fits. An incomplete file says so in its
headers and inside. What the filter cannot judge is counted and left out of the
file. Text a visitor controls stays data in every format.

**Decision — a download holds no shared place.** With files this large, two slow
clients could keep every other tenant from exporting. A file is made first, under one
of two places, kept compressed in memory, and sent under neither that place nor a
request slot. Seats and kept bytes are divided between tenants and between principals,
by principal id over all its keys. The file is not put on disk, where evidence
encrypted at rest would lie in the clear. Measured on 13,321 events as ECS: 23.3 MB are
kept as 2.4 MB, and making the file takes 0.48 s instead of 0.44 s; a temporary file took 0.50 s.

**Decision — a request slot stands for work.** The same pattern existed for any answer:
eight slow readers, or slow bodies without a sign-in, could hold all eight slots. The
body is now read before the slot is taken and the answer written after it is returned.
What a request holds meanwhile is a place among many, divided the same way. Live streams
are divided too: 8 of 16 for one principal and 12 for one tenant when there are several. The time to
write an answer starts when it is ready; it had started with the arrival of the request.
An answer to a change is never refused for its size, because a key is shown only once.

**Decision — a key does not outlive the key that made it.** A key somebody makes for
their own account ends no later than the credential in use. The store applies this by
whose account the key is for, not by route. It ends a silent self-extension. **It is no
boundary against a holder of `accounts.manage`**, who can create a second account or ask
a colleague; the audit trail records that. Revoking a key does not revoke the keys made
with it; they end by the same date. Operator tokens in the configuration file have no
end and cannot make keys for themselves. A sole administrator whose key is ending
continues with such a token.

**Decision — a folded notice is about its events.** It named ten minutes of the clock while its events
spanned 20 hours, and left out events that had a notice of their own, so its count
was not what its link showed. It now covers one rule in one period and is counted from
the index when it is read.

**Decision — what remains of a deleted case.** The audit trail can never be edited, so
what goes in stays. A title is operator text and may hold a name or a password; an
address is personal data. Neither is written. The record keeps what the console wrote
itself: origin, dates, status, priority, severity and counts. The visit or campaign id
leads to the addresses while they are known. The alternative, a keyed hash of the title,
would confirm guesses and help nobody read the trail. Labels of actions are added when
the trail is read, so records and their hashes do not change.

**Decision — "the only copy" needs a complete search.** The delete dialog asks at the
moment it opens. The search covers all segments in one pass and reports whether it could
read them all. Without that, a missing copy is "unconfirmed" and has to be treated as
the last one. 200 events in 46 MiB take 50 to 160 ms.

**Decision — words.** Rule guidance and recommendations are written for someone who does
not know the rules. They always send the reader to their own logs, because AegisMesh
sees only its decoys. They stay fixed text. A case shows its visit as it is now, and
does not store it: the note it opens with has the reading of that moment.

**Found to be right.** Severity and priority of a case differ by design: one is what the events
were (up to critical), the other what the team chose (up to high). The count of events
of a visit includes conclusions of AegisMesh and is split by
`classification_counts`.

**Consequences.** More memory for the sample, and an export plan of about 1 s (24 h) to
1.5 s (7 d). Any request can answer 429. The first list after a start reads the
copies of every open case once: 2.3 s for 1,000 cases of 200 events, 6 ms afterwards.

**Not done.** Completing `canary_touched` over 7 days (the memory does not keep which visits
called a decoy tool). Events older than the index in an event file; the CLI
reads the stored files directly, but not more than the same 16,384 events. The reading
of the visit in the list of cases. Detaching still uses the narrower
search of ADR-0029, which can ask for `investigations.delete` where a copy exists but was
stored long after its event, as in the seeded demo.

## ADR-0033 — files and figures that other people's tools can use

Status: accepted (2026-12-25)

**Context.** A third operator would now use the address lists in a firewall process, and
found places where two views still said different things: a rule that was critical in the
inbox and severity 0 in the SIEM, 314 automated visits in the digest and 244 in the
filter, a file described as every event of the visitors that held only their matching
visits, and one visit made by two clients under one reading.

**Decision — a severity belongs to the rule.** Correlation signals had none in the
catalogue, on the ground that a signal is a conclusion and not a finding. The inbox gave them one of
its own. The catalogue has it now, next to the rule, and nothing else decides it. A
severity says how much attention the pattern deserves, not that an incident happened.
Remembered visits are raised to the catalogue when the memory is read; its files keep
what they have.

**Decision — two scopes, both named.** The matching visits stay what a filtered file holds, so
nobody's file grows without a change on their side. The whole of what those visitors did
in the window is offered beside it.

**Decision — a change of client is a fact, a second visitor would be a guess.** One address
can be two people, or one person with two tools. A visit is never divided on that ground.
The parts are listed with their own pace, and with a reading where there are enough
interactions for one. The rules of the overall reading and its code are the same,
so the analysis version did not change and stored readings stay valid. A remembered
visit does not say that it was mixed: its parts were not kept.

**Decision — containing is not belonging.** A campaign is defined by how visits begin.
A visit that makes those steps later on is not made a member, which would change every count.
It says that it contains them.

**Decision — a failed sign-in is explained to the administrator only.** The audit trail has
the reason and the ids of key and account. The caller gets one answer for every key
that does not work, or a finder of an old key would learn that it was real. All stored
keys are compared in constant time, as for a sign-in.

**Decision — revoking says what is left, and does nothing more.** Ending all keys of a person is what
disabling the account is for; a revoked key that took others with it would surprise people
who replace a key.

**Not done.** An end date for accounts: it needs a new version of the accounts file, a rule
for the last administrator whose account ends, an end for running sessions and streams,
and a screen. Until then a key's life is the end date, and an account is disabled by hand.
Names of address files say nothing about completeness; headers and the files do.

**Consequences.** Existing SIEM rules on severity will see signals; the changelog lists the
values. A plan now reads each event once for all formats, so it takes under 1 s for a week.
