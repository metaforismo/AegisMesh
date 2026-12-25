# AegisMesh roadmap

Updated: 2026-11-16. Checked items are implemented **and verified** in this
repository and merged to `master` (`7ae0356`, to be tagged v0.2.0). Intent,
research and product direction remain unchecked until an implementation and its
acceptance gates are complete.

## Batch 1 — foundation

- [x] Product brief, principles, non-goals, threat model, trust boundaries and data-flow diagrams
- [x] Competitive-landscape research with claims/evidence separation
- [x] Apache-2.0 governance, contribution, security, support and release policies
- [x] CLI: `init`, `doctor`, `validate`, `run`, `inspect`, `migrate beelzebub`, `version`, `completion`
- [x] Schema-versioned strict configuration with documented precedence
- [x] HTTP, TCP and MCP deception sensors
- [x] Static policy gate and deterministic local provider
- [x] Event envelope v1 and bounded JSONL storage with rotation and retention
- [x] Loopback admin listener: `/healthz`, `/readyz`, `/metrics`, `/version`
- [x] Verified out-of-process observer-extension contract
- [x] Clean-room Beelzebub configuration importer
- [x] Docker/Compose packaging and contract-tested Helm chart
- [x] Unit, integration, golden, fuzz and race coverage in pinned CI workflows

## Batch 1.5 — secure intelligence layer

- [x] Deterministic prompt-injection and abuse findings
- [x] Credential references and strict remote-provider construction
- [x] Local, Ollama and OpenAI-compatible provider profiles
- [x] MCP finding enforcement limited to decoy response behavior
- [x] Provider output treated as bounded, redacted, untrusted response data
- [x] Effective-policy preview, provider readiness and rule-oriented inspection
- [x] Import safety gate that refuses inline credential material

## Batch 2 — defensible single-node v0.2

1. [x] **SSH authentication deception.** Synthetic password/public-key
   authentication, ephemeral in-memory Ed25519 host key, bounded resources and
   unconditional rejection of channels and global requests. No shell, PTY,
   SFTP, forwarding, filesystem or command execution.
2. [x] **Remote providers.** Opt-in OpenAI-compatible and Ollama adapters with
   fail-closed startup, destination classification, redirect/proxy refusal,
   time and byte caps. Provider output remains untrusted data.
3. [x] **ECS-compatible local export.** Conservative deterministic projection
   that preserves the complete native envelope and adds no connector or egress.
4. [x] **Dry-run recommendations.** Deterministic evidence-linked proposals for
   operator review with no enforcement, asset mutation or runtime feedback path.
5. [x] **Optional evidence-at-rest encryption.** Merged in #73 and #77. Native
   age/X25519, explicit key rotation and a persistent plaintext downgrade guard.
   New segments use container v3 with authenticated busy-flush checkpoints, live
   CLI prefix reads, interrupted-segment/doctor warnings and `--require-sealed`;
   historical v2 stays seal-only. See ADR-0016 for the unavoidable rollback
   limit: a removed seal back to a checkpoint looks open unless strict completion
   is required.
6. [x] **Observe-only extension boundary.** Strict manifests and exact
   event-linked acknowledgements; extension output cannot affect evidence,
   policy, responses, paths, configuration or enforcement.
7. [x] **Self-contained demo.** Synthetic HTTP/TCP/MCP/SSH flow on OS-assigned
   loopback ports with verified evidence, eight dry-run proposals and cleanup (current
   local round 3 demo; see verification).
8. [x] **Optional per-sensor process isolation.** Merged in PR #54 as
   `eef2b93`. The exact default remains in-process. Opted-in sensors use a fixed
   same-binary worker, challenge-bound bounded IPC and parent-authoritative
   evidence. This is fault containment, not a resource, network, filesystem,
   syscall or malware sandbox.
9. [ ] **v0.2 release-readiness audit.** The documentation and claims audit was
   performed on 2026-11-16 (see `verification.md`). This item completes when the
   maintainer records the gate results for `7ae0356`, including hosted CI on
   `master`, and creates the tag; neither is done by the audit itself.

The finite acceptance contract is in [DELIVERY-PLAN.md](DELIVERY-PLAN.md), the
live queue is in [BACKLOG.md](BACKLOG.md), and current evidence is in
[verification.md](verification.md).

## Shipped in v0.2.0 beyond the original plan

All merged to `master`. Fleet, forwarding, SSO and tenancy are **experimental**;
the console and its embedded UI are new and verified in Chromium only.

- [x] **Operator console and embedded UI** (#74, #75, #78, #81). Disabled by
  default; fixed v1 API, token roles, bounded index, audited investigations,
  evidence origin and tenant/SSO screens. No sensor control. ADR-0017.
- [x] **Fleet inventory — experimental** (#76). Hub/agent roles, Ed25519
  identities, one-time enrollment, signed heartbeats, permanent revocation. The
  hub permanently has no command, configuration, file or code channel to nodes.
  ADR-0018.
- [x] **Evidence forwarding — experimental** (#79). Opt-in on both ends,
  best effort with counted loss, memory-only queue, local store authoritative.
- [x] **SSO via OIDC — experimental** and **logical tenant isolation —
  experimental** (#80). Exercised only against local test providers; one shared
  process, OS user, data directory and encryption recipient. ADR-0019/0020.
- [x] **Measured performance pass** (#82). `make bench` and
  `architecture/performance.md`; synthetic measurements, not capacity claims.
- [x] **Go 1.27.4 and `x/crypto` v0.59.0** (#72).

## Next after v0.2.0 — not commitments

Ordered by current intent, not by date. Each item needs its own design review;
none is implemented.

1. Review PR #71 (pinned GitHub Action bumps); keep dependency triage current.
2. Verify OIDC against real identity providers before any interoperability claim.
3. Durable encrypted forwarding spool with explicit offline guarantees.
4. Cross-node correlation on the hub, preserving the no-control-channel rule.
5. Hard tenant separation (per-tenant keys and/or processes) before any claim
   stronger than logical isolation.
6. Console performance follow-ups (shared SSE encoding, overview latency under an
   accepting hub, remaining measured items) in [BACKLOG.md](BACKLOG.md).
7. OTLP/SIEM delivery remains future explicit opt-in egress; local file encodings are
   implemented in the uncommitted round 3 slice below.
8. Real-cluster Kubernetes evidence for image, persistence, upgrades, rollback,
   NetworkPolicy and failure paths before any cluster-support claim.
9. Additional AI-agent deception sensors (multi-step synthetic MCP
   environments) and bounded protocol sensors where they add defensive value;
   Telnet and database emulation remain research rather than implied parity.
10. Continuous adversarial simulation that probes only operator-owned decoys in
    CI and never becomes an offensive execution framework.
11. Local-first clustering and TTP summaries over redacted evidence, with model
    output kept non-behavioral.
12. Publish the static landing page under `site/` (needs approval).
13. Make `TestAgentQueueRecoveryOverflowAndGaps` and
    `TestEvidenceByteQuotaIsolationAndRetention` (`internal/fleet/hub`) hold on a
    slow host: they failed under `-race` on a heavily loaded machine
    (see [verification.md](verification.md), 2026-12-22).
14. Post-quantum evidence keys, what is left (ADR-0016 amendment): decide how to
    retire X25519 recipients before an age release refuses them; let `doctor`
    say which retained segments still use an X25519 key (their age headers show
    it without any private key).

## Later product direction — not shipped commitments

- A managed AegisMesh SaaS/control plane around the Apache-2.0 core: hosted
  fleet management, hard tenant isolation, searchable retention, usage
  metering and managed upgrades. Nothing of this ships today.
- Distributed evidence aggregation with attestation, offline buffering and
  deterministic reconciliation. The inventory hub permanently has no
  command/configuration/file/code channel to nodes.

## Commercial and open-source boundary

AegisMesh is intended to be commercially usable and sellable without turning
its defensive core into a crippled teaser. The runtime, evidence format and
single-node defensive capabilities remain Apache-2.0 and self-hostable. A future
SaaS may charge for managed operation, collaboration, hosted retention and
control-plane services. That direction does **not** imply that hard
multi-tenancy, billing, public APIs or hosted operation ship today.

## Permanent non-goals

- Autonomous exploitation, credential theft, persistence, phishing, botnet
  behavior, destructive containment or execution of captured malware.
- Commands, filesystem choices, configuration mutation or enforcement derived
  from attacker input, configuration content, model output or extension output.
- Treating a decoy activation or recommendation as proof of an incident.
- Production-readiness, false-positive or compliance-certification claims
  without explicit independent evidence.


## AI observation pack — local implementation for review

- [x] Static synthetic AI-service profile with randomized scaffold persona and
  fake markers; no inference backend or model/key-management execution.
- [x] Bounded literal honeytokens, safe token-id evidence and generation CLI.
- [x] Append-only observe-only LLM/HT/AGT findings and COR-005..008 correlations.
- [x] Pinned editorial framework references in CLI and console API; structured
  synthetic corpus and loopback demo extension.

Verification and uncommitted status are recorded in `verification.md`.
Follow-up: broader independent synthetic/field evaluation before any detection
quality claim; no false-positive, attribution or coverage assertion follows
from this implementation. Credential distinctness remains intentionally
memory-only. Multi-step MCP environments are implemented locally in round 3; cross-node correlation and actual
provider interoperability are separate work; this pack does not implement them.


## Local backend continuation (uncommitted, ADR-0022)

- Implemented: bounded tenant-scoped source sessions, cadence/evidence/phase
  projections and catalog technique observations; conservative analyst indicator
  and Markdown report downloads; local verified `export indicators`.
- Verification: current exact commands/results are in `docs/verification.md`.
  No merge, release or deployment is implied.
- Deferred to frontend owner: sessions/coverage/export/report UI and dev mock
  integration. No mock change was required by existing contract tests.
- Future decisions: durable history/session identity beyond eviction, hard
  tenant boundaries and independently exercised SIEM interoperability. Current
  sampled observations are not completeness, attribution or incident verdicts.

## Round 3 backend — local implementation, uncommitted (ADR-0023)

Synthetic MCP environments, CEF/RFC5424/OTLP-JSON/ECS **local file formats**,
on-demand digest, value-free configured decoy/token catalogs and the console
contract additions are implemented in this branch. MCP read/replay uses the
existing observation/correlation boundary. Console/hub review fixes and
measured shared-SSE / accepting-hub overview work are documented in
`security-review-2026-11.md` and `architecture/performance.md`; final local gates
are in `verification.md`. This does not mark release/merge/deployment items done.

Remaining: scheduled digest delivery, real SIEM ingestion/interoperability,
same-sensor read/replay correlation, catalogs for remote effective configs,
external body-file planting inference, hard tenancy, cross-node correlation,
public saturation/p99 measurements and external IdP validation. No automatic
export/delivery or new runtime network destination exists.

## Round 11 backend — evidence that lasts, case lifecycle (ADR-0029)

- [x] Verified copies of attached events that survive index eviction,
  retention and restarts, with per-event availability in the API; recovery of
  older cases from stored segments; reports and exports from kept evidence;
  archive, restore and audited deletion (`investigations.delete`), also needed
  to detach a last copy; one file per case; late index inserts by binary search;
  overflow notifications that say what happened.
- Not done: attaching forwarded events; copies under evidence encryption (the
  runtime holds no identity); looking in stored segments for an event attached
  after it left the index without a restart.
- Proposed and measured then, built since: a bounded summary per source
  (ADR-0031, below).

## Round 12 backend — a memory of visitors (ADR-0031)

- [x] A bounded, durable summary per address and campaign that counts every stored
  event once across restarts, crashes, late events and rebuilds; first sightings,
  earlier visits and campaigns beyond the sample; sources without indexed events;
  "first time" only where it is known; its own age limit, off switch and deletion;
  POS-017 no longer in attention on every busy node.
- Not done: reading forwarded evidence back at start-up (after a hub crash, and
  at the first start with a memory, its claim of completeness begins anew); a memory under evidence encryption;
  deleting a single address; the steps of a campaign that left the sample; saying in
  the exports and reports whether an address was seen before.

## Round 9 backend — stress hardening (ADR-0028)

- [x] Loopback stress harness (`make stress`), per-source connection caps on
  every sensor, accept backoff, high-value bus lane with drops by class,
  remote-LLM fallback budget and cache, retention outside the store lock with
  skip-on-bad-segment, free-disk watermark and optional byte cap, fsync on
  rotation/close, persistent SSH host key, EXF-001/ESC-001 fixes and
  observe-only PRB-001/TRV-001/DRP-001, MCP transport realism, shutdown
  forwarding order.
- Not done (breadcrumbs): cheaper late-timestamp index inserts (critique L;
  done in round 11); retention holds for evidence referenced by open
  investigations (M; solved by copies in round 11); persona-styled pages for malformed HTTP (needs a
  custom server); a scripted static SSH shell (needs an ADR); persistent host
  keys for isolated SSH workers; console UI for `dropped_by_class` and
  `disk_low` (API fields exist).

## Round 8 backend — notifications, investigation workspace, incremental sessions (ADR-0027)

- [x] Per-tenant in-console inbox derived from indexed evidence and console
  state (seven kinds, template-rendered text, grouping, per-minute rate limits
  with overflow items, high-water mark across restarts, per-principal read
  state and preferences, sibling SSE stream); campaign/session →
  investigation; assignee, origin, activity log and computed summary;
  incremental session regrouping after appends.
- Not done: any delivery outside the console (mail, webhook, chat, push —
  deliberately not built), digest/quiet-hours scheduling, per-rule
  subscriptions, notification for grouping increments on the live stream,
  idempotency keys for campaign → investigation, preferences shared across
  tenants, incremental cursor digest and snapshot copy (the remaining cost of
  the sessions list after an append), configurable inbox bounds.

## Round 12 backend — trust of a second operator (ADR-0032)

- [x] One figure of visitors per window in every view, exports that say what they
  lack and a plan before the click, downloads and answers that hold no shared place,
  keys that end with the key that made them, folded notices about their events, plain
  guidance, cases marked on their visitors, a deletion check.
- Not done: which remembered visits called a decoy tool, event files older than the
  index from the console, the wider search for a detach, recognising the
  operator's own public addresses.

## Round 12 backend — files for other people's tools (ADR-0033)

- [x] One severity per rule, both scopes of a filtered export, one count of readings, parts
  of a visit with several clients, campaigns whose steps a visit contains, events and
  signals told apart in cases, keys left after a revocation, reasons of failed sign-ins in
  the trail.
- Not done: an end date for accounts (ADR-0033 says what it needs), whether a
  remembered visit had several clients, and cheaper redaction expressions: matching one
  can take a buffer of more than 100 KB, which concurrent sensors each need.

## Round 11 backend — numbers that agree (ADR-0030)

- [x] Readings that do not contradict correlation rules, one definition of
  pace, standard SIEM address fields, blocklists without local addresses,
  campaign exports, server-side visit groups, session filters, ordered and paged
  sources, stated coverage, POS-006 with managed accounts, related visits.
- Not done: the peer's source port (sensors do not record it, so exports have
  none), recognising the operator's own public addresses in a blocklist, how much on-disk retention already
  deleted, and any evaluation of readings on field data.

## Round 6 backend — permissions, custom roles, editable settings (ADR-0026)

- [x] Permission catalogue with every route pinned per built-in role, custom
  roles (accounts store v2), no-escalation rule, opt-in settings overlay for a
  console-only allowlist, accepted posture risk, POS-020..022.
- Not done: custom roles for config operators and OIDC role mapping, editing
  any setting outside the allowlist (listeners, TLS, tenants, OIDC, storage,
  detection actions, fleet), per-tenant roles, approval workflows (two-person
  rule) for settings or role changes, overlay export/import between nodes.

## Round 5 backend — accounts, access and settings (ADR-0025)

- [x] Managed accounts and API keys, session administration with idle timeout,
  per-principal preferences, read-only settings, bounded audit export, system
  status, POS-019 and the offline `accounts` break-glass CLI.
- Not done: UI configuration editing (needs a reload model and a write path
  that keeps request data out of configuration), SCIM, per-key IP allowlists,
  custom roles, sessions shared across processes, audit streaming/anchoring.

## Round 4 backend — campaigns, actor profile, posture (ADR-0024)

- [x] Session `actor` (ten signals, hedged four-value assessment) and
  `campaign_id`; exact-prefix campaigns across >= 2 sources; posture checks
  POS-001..018; console routes and `campaigns`/`posture` CLI mirrors.
- Not done: similarity (non-exact) campaign matching, MCP rejected-call and
  SSH command signals (not in the index projection), body-file honeytoken
  planting, demo traffic from a second source (the demo is single-loopback, so
  it yields no campaign), and any evaluation of signal accuracy on field data.
  Assessments remain observations; no attribution or accuracy claim follows.
