# Architecture and data flow

Version: 0.2.0. Single Go module `github.com/metaforismo/aegismesh`, single binary `aegismesh`.

## Component map

```text
cmd/aegismesh          entrypoint; wires config -> runtime -> admin -> cli
internal/cli           command dispatch, output rendering (human/JSON), errors
internal/config        schema-versioned load/validate/env-override/migrate hooks
internal/runtime       supervisor: sensor lifecycle, bounded event bus, graceful shutdown
internal/sensor        Sensor interface + registry
internal/sensorfactory shared first-party constructors for in-process and worker paths
internal/sensorproc    optional same-binary sensor workers; bounded canonical stdio protocol
  /httpsensor          HTTP deception sensor (net/http, hardened server)
  /tcpsensor           TCP deception sensor (banner + line protocol)
  /mcpsensor           MCP decoy endpoint (JSON-RPC 2.0 over streamable HTTP POST)
  /sshsensor           SSH authentication-only decoy (synthetic auth, rejected channels)
internal/policy        response policy gate: static rules, provider fallback, redaction choke point
internal/detect        prompt-injection/abuse rule engine (PI-*/EXF-*/ESC-*/OBS-*/RES-* findings)
internal/llm           Provider interface; deterministic local provider + remote `openai`/`ollama` adapters
internal/egress        destination classifier shared by validate, LLM providers, and the webhook sink
internal/event         versioned envelope, redaction, integrity hashing, bounded bus
internal/agekey        bounded native age (post-quantum, X25519) recipient/identity parsing
internal/storage       append-only evidence store, optional age framing, rotation, retention, export
internal/ecsexport     deterministic ECS-compatible read-boundary projection
internal/recommend     pure deterministic evidence-to-proposal engine; no I/O or runtime dependency
internal/demo          owned synthetic four-sensor scenario; loopback clients and verified summary
internal/correlate     bounded multi-event correlation engine (COR-001..COR-004 signals)
internal/webhook       signed best-effort evidence stream to an operator-configured collector
internal/extmanager    supervised data-only observer extensions (`observe` permission only)
internal/rulecatalog   read-only catalog of every emit-able rule (detection + correlation)
internal/ruletest      offline detection evaluator behind read-only `rules test`
internal/observe       in-process metrics registry served by admin /metrics
internal/evidenceindex bounded disposable console projection and SSE subscriptions
internal/console       dedicated authenticated HTTP API and embedded static UI host
  /auth                token digests, bounded ephemeral sessions and login attempts
  /audit               fsynced hash-chained audit with bounded rotation
  /investigations      private atomic operator annotations and verified copies of attached events; no evidence mutations
  /stateio             rooted private state I/O; names never come from requests
internal/admin         loopback listener: /healthz /readyz /metrics /version
internal/ext           extension manifest schema, digest/signature verifier, subprocess host
internal/migrate       clean-room importers (beelzebub YAML shapes)
```

`process_isolation: true` places one selected sensor behind
`internal/sensorproc`; omitted and `false` use the in-process constructors.
The parent uses a fixed hidden worker invocation and sends a bounded typed
specification. It materializes `body_file` values first and sends no paths,
credentials, provider destinations, models, or credential references. A local
fallback's bounded prompt remains sensor data. All four sensor kinds use the
same boundary. The worker's stdout projection carries only redaction-safe
observations with `interaction` or `canary_invocation` classification; the
parent owns the event envelope and primary append.

## Runtime data flow

```mermaid
flowchart LR
    subgraph Untrusted side
        A[Attacker scanner] -->|HTTP/TCP/MCP/SSH bytes| B(Sensor listeners\nloopback or explicit opt-in)
    end
    B --> C[Sensor handler:\ncap bytes, apply timeouts]
    C -->|HTTP/TCP/MCP| D{Policy gate}
    C -->|SSH handshake/auth| SSHD[SSH boundary:\nsynthetic auth only,\nreject channels and requests]
    D -->|static rule hit| E[Configured response]
    D -->|rule miss + llm fallback enabled| F[LLM provider interface]
    F -->|deterministic local provider| G[Canned persona text\ntreated as untrusted data]
    F -.->|optional remote provider\nopt-in only| H[(Remote API)]
    G --> I[Redact + size cap]
    C --> J[Event construction:\nredact payloads,\nhash, sequence, timestamp]
    E --> K[Response to attacker]
    I --> K
    SSHD --> J
    J --> L[Bounded event bus, two lanes:\nhigh-value reserve 1024 + ordinary 4096,\nreject new event when full, drops counted by class]
    L --> S{Composite sink}
    S -->|"authoritative raw evidence written first"| M[(Evidence store\nplaintext JSONL or age frames\nrotation + retention)]
    S -.->|"optional offers, never blocking,\ndrops counted per consumer"| W[Webhook sink\nHMAC-signed batches]
    S -.-> X[Observer extension hosts\ndata-only]
    S --> R[Correlation engine:\nobserves raw classifications only]
    R -->|"fired correlation_signal envelopes\nappend directly to the store"| M
    W -.->|operator-configured endpoint,\negress re-validated at connect| V[Operator collector]
    N[/observe.Meter counters\nincremented throughout/] -.-> Q[Admin listener\n127.0.0.1 healthz readyz metrics]
    O[Operator] --> P[aegismesh inspect / export / rules]
    M --> P
    P -->|optional --profile ecs; native envelope preserved| ECS[ECS-compatible NDJSON\nlocal output only]
    O --> REC[aegismesh recommend]
    M -->|complete fail-closed read| REC
    REC -->|buffered human or JSON report| PROPOSAL[Dry-run recommendations\nlocal output only]
    O --> Q
```

The SSH branch is intentionally outside the policy/provider response path. It
uses an in-memory per-sensor-instance Ed25519 host key, completes only synthetic
authentication, rejects every channel and global request, and emits bounded
observation metadata. It has no shell, PTY, subsystem, SFTP, forwarding,
filesystem, command-execution, or outbound-target path.

For an isolated sensor, the listener lives in the worker process but its
authoritative event still enters the parent pipeline. The parent validates the
worker identity, protocol version, readiness challenge, frame size,
classification, redaction, and observation shape. Worker metrics are limited
to declared first-party names. The parent then creates the event ID, timestamp,
sequence, and integrity hash locally. Startup is fail-closed until the
challenge-bound handshake and bind succeed. A worker crash marks only that
sensor unhealthy and degrades
readiness; sibling sensors continue. v0.2 does not restart a crashed worker.
This boundary is fault/process containment, not network, filesystem, CPU,
memory, syscall, or malware sandboxing. Same UID, host/container namespace,
filesystem view, and network policy remain in effect, and it creates no new
egress.

Only after the authoritative store append succeeds, the composite sink
(`internal/runtime.evidenceSink`) offers the raw envelope to enabled consumers
in a fixed order: observer extensions (`Deliver`), webhook stream (`Offer`), then
correlation (`observe`). A failed append returns immediately and is never
offered. Each offer is non-blocking with its own drop counter; none can slow or
fail the store path.

**Known wiring gap:** fired correlation signals are persisted by appending directly to the primary store,
bypassing the bus and the composite sink. Signals therefore reach neither the webhook stream nor observer
extensions today. That fan-out is deferred work, not shipped behavior; correlation signals and raw
interactions are not delivered symmetrically, and nothing here should be read as claiming they are.
When console is enabled, the primary append tap also indexes signals locally,
without adding them to any outbound fan-out. Signals remain observations only — no path from any signal influences decoy behavior or policy.

The recommendation branch is also read-only. It validates and parses the complete
bounded evidence input before applying filters or a final limit, derives all prose
from the static rule catalog, and buffers output until generation succeeds. It does
not submit events, call providers, extensions or webhooks, mutate files or config,
select commands, or feed runtime policy. Evidence links prove observation-payload
hash consistency only; ordering, classification and sensor metadata remain outside
that hash and are not provenance-authenticated.

The demo path is an internal composition boundary, not a general orchestration
API. It builds a repository-owned config with `127.0.0.1:0` listeners, obtains
fresh immutable bound-address snapshots from `internal/runtime`, rejects any
non-loopback or privileged result, and uses fixed bounded clients with HTTP proxy
lookup and redirects disabled. After Stop returns it verifies every listener is
unreachable before reading exactly four
validated envelopes and generating one dry-run proposal. Random IDs, times,
paths and ports never reach its stable summary; its private temporary directory
is removed before success is returned.

## Trust boundary diagram

```mermaid
flowchart TB
    subgraph TB1["TB1: untrusted network"]
        X[Attacker input]
    end
    subgraph CORE["Trusted runtime process"]
        S[Sensors]
        POL[Policy gate]
        EV[Event pipeline]
        COR[Correlation engine]
        WEB[Webhook sink]
        ST[Storage
plaintext JSONL or opt-in age]
        REC[Recommendation engine]
    end
    subgraph WORKER["Optional same-binary worker process"]
        SW[Fixed worker + bounded stdio]
    end
    subgraph TB3["TB3: semi-trusted files"]
        CF[aegismesh.yaml config]
    end
    subgraph TB4["TB4: provider output = untrusted data"]
        LP[Deterministic local provider]
        RP[Optional remote provider]
    end
    subgraph TB5["TB5: extensions = untrusted code"]
        EH[Observer extension hosts\nsupervised by extmanager]
    end
    X --> S
    S -.->|process_isolation=true| SW
    SW --> EV
    CF --> POL
    S --> POL
    LP --> POL
    RP -.->|opt-in only| POL
    S --> EV
    POL --> S
    EV --> ST
    ST --> REC
    EV --> COR
    EV -.->|"optional best-effort raw-envelope offers"| WEB
    COR -->|"signals appended directly;\ncurrently not offered to webhook/extensions"| ST
    EV -.->|"only after successful append;\nexact observe permission required"| EH
    EH -.->|"canonical event-linked ack only"| NFB[No feedback path to sensors or policy]
    WEB -.->|"HMAC-signed, best-effort"| COL[Operator collector]
    REC -->|"buffered local proposals only"| OUT[Operator output]
```

## Lifecycle

```mermaid
sequenceDiagram
    participant U as Operator
    participant CLI as aegismesh run
    participant R as Supervisor
    participant S as Sensors
    participant Ad as Admin listener
    U->>CLI: run --config mesh.yaml
    CLI->>R: Build(config)
    R->>S: Start each in-process sensor or fixed worker
    S-->>R: handshake + listener bind
    R->>Ad: Start loopback admin
    Note over S: interactions produce events -> store
    U->>CLI: SIGINT/SIGTERM
    CLI->>R: Shutdown(ctx with timeout)
    R->>S: Stop listeners and workers concurrently under one bounded deadline
    R->>Ad: Stop admin
    R->>CLI: exit code reflects failures
```

## Operational edges

Helm liveness/readiness probes are exec probes running `aegismesh healthcheck` (works on the shell-less
distroless image). The command GETs `/healthz`/`/readyz` on the loopback admin listener derived from the
same strict config as the runtime; the verdict is the exit code and body content never influences it.
Outbound observer edges lead only to operator-configured destinations: the webhook sink re-classifies
every dial target against `internal/egress` at connect time, and extension hosts run as separate
processes supervised by `internal/extmanager`. Sensor workers are a separate fixed same-binary child edge;
they use stdio only and introduce no destination or other external egress.

## Invariants (enforced in code)

1. Every sensor response originates from validated config or from a provider whose output passes the same
   redaction/size pipeline as attacker input.
2. Inbound bytes and provider text cannot reach `os/exec`, file writes outside the configured data dir, or
   configuration mutation. The only runtime process launch is the fixed same-binary sensor worker with a
   literal hidden argument, minimal environment, private temporary directory, and validated typed spec.
3. The event bus never blocks sensors indefinitely: fixed capacity, explicit overflow counter.
4. Default bind is `127.0.0.1` and port >1024; overrides require validation that fails closed with an
   actionable error.
5. Redaction happens once, at event construction, inside the policy/sensor layer — storage trusts nothing.
6. Derived evidence cannot re-enter its own pipeline: the correlation gate rejects `correlation_signal`
   envelopes, and fired signals append straight to the primary store without traversing the bus.
7. Observer consumers (webhook, extensions, correlation) are strictly read-side: their failures, drops,
   replies, or outputs can never slow an evidence write, alter a decoy response, or mutate configuration.
   Extension requests are capped at 128 KiB and successful replies must equal
   the canonical event-linked acknowledgement byte for byte; extension text is
   never surfaced as a runtime result.
   Fired signals reach the store and, when enabled, the local console index; delivering signals to webhook/extensions is deferred and
   unimplemented.
8. Producer offers hold a shared lifecycle lock from the closed-state check through the non-blocking send;
   shutdown closes each queue only under the exclusive lock and waits after releasing it. Global runtime
   shutdown is guarded by `sync.Once`.
9. The SSH sensor has no post-auth capability: credentials and usernames are omitted rather than hashed,
   channels and global requests are rejected, and its ephemeral host key never selects a filesystem path or
   creates an outbound connection.
10. Recommendation text is static catalog guidance. Observation content cannot populate prose, choose a
    target, or become runtime behavior; recommendations are proposals and never incidents or enforcement.
11. An isolated worker can send only bounded redaction-safe `interaction` or `canary_invocation` projections;
    the parent owns event identity, time, sequence, integrity, storage, readiness, and shutdown. Worker
    protocol or startup failures fail closed for that sensor and never select a command, path, credential,
    provider destination, or enforcement action.

Encrypted v3 segments use authenticated checkpoints on flush after new frames,
and a final seal on size/age/close or checkpoint space exhaustion. Flush pushes
buffers to the OS without `fsync`. Only the next append after sealing opens a
successor. Local reads authenticate a size snapshot and replay the checkpointed
prefix, reporting explicit open/interrupted status; `--require-sealed` rejects
incompleteness. Complete corrupt records fail closed; torn tails after a valid
checkpoint are excluded explicitly. Historical v2 still requires a seal. A removed
v3 seal is indistinguishable from an open checkpointed file in permissive mode;
see ADR-0016 for rollback limits. Only public recipients enter the runtime writer.
Explicit bounded owner-only identities enter the local CLI read boundary; none
reach sensors, workers, LLMs, webhooks, console or logs. CLI output is staged until
the full directory read succeeds. Retention/doctor scan framing without keys or
authenticity claims. There is no new network destination or command execution.

## Console read path (ADR-0017)

```mermaid
flowchart LR
    Bus[Bounded bus] --> Tap[Serialized indexedSink]
    Cor[Direct correlation persistence] --> Tap
    Tap --> Store[Authoritative store append]
    Store -->|success only| Index[Bounded in-memory index]
    Reader[Plaintext startup reader] --> Index
    Index -->|each new event once, with its stored position| Memory[Bounded visitor memory per tenant]
    Memory <-->|at most once a minute; never with encrypted evidence| MFiles[(visitors/ in the tenant state)]
    Memory --> API
    Index --> API[Dedicated console API and SSE]
    Operator[Authenticated operator] --> API
    API --> Notes[Atomic investigations with evidence copies]
    API --> Audit[Fsynced hash-chain audit]
    UI[Embedded UI FS snapshotted at startup] --> API
```

`Runtime.ConsoleNode/ConsoleSensors` supply value snapshots to the console through
its narrow interface. The API has no sensor, bus-submit, config-write or outbound
client capability. Optional fleet routes administer inventory state only. Cookie mutations require role/CSRF/Origin checks; bearer
scripts use the same role grants. No API route can mutate authoritative evidence.
The embedded UI is served only when the console is enabled and renders evidence as text. Plaintext backfill occurs
before serving; encrypted mode never backfills or loads identities. Failed
appends produce neither index entries nor SSE. The tap precedes the existing
raw-envelope observer/webhook/correlation offers; signal appends use only the tap.
The visitor memory (ADR-0031) counts an event only after the index accepted it as
new. At start-up the reader passes every stored record with its position, and the
memory skips those it counted before. It holds no observed text and writes nothing
to evidence. Its last save comes after the bus has drained and before storage closes.
Shutdown closes SSE/HTTP, then sensors, bus, visitor memory and storage. The opt-in demo retains
its synthetic runtime until interruption, then performs its original cleanup.
``aegismesh demo`` without the flag retains its original finite behavior.


## Fleet inventory path (ADR-0018)

```mermaid
flowchart LR
    Append[Successful local evidence append] --> Counts[Process classification counters]
    Runtime[Runtime sensor and health snapshots] --> Snapshot[Bounded inventory projection]
    Counts --> Snapshot
    Seed[Local private Ed25519 seed] --> Sign[Request signing]
    Snapshot --> Sign
    Sign --> Egress[Fixed egress-validated destination]
    Egress -->|agent initiated TLS or dev loopback HTTP| Hub[Dedicated inventory hub listener]
    Hub --> Registry[Atomic registry, token hashes, replay cache]
    Registry --> FleetAPI[Existing authenticated console inventory API]
    Operator[Admin operator] -->|mint, delete token, revoke identity| FleetAPI
    Hub --> Audit[Hub audit and optional console audit]
```

The only hub response is a typed matching-node acknowledgement. There is no
hub-to-agent command/configuration/file/code channel. Counter taps see successful
appends, including direct correlation persistence. Evidence forwarding is a separate opt-in path below.
Snapshots exclude sensor addresses and evidence. Agent scheduling is independent
of sensors, storage, extensions and webhook delivery; failure updates safe local
status/metrics/logs and backs off. Hub state and replay entries persist together;
liveness is derived at query time. Shutdown cancels/joins agent delivery, drains
the hub listener, closes hub state, then closes console/sensors/bus/store.


## Experimental evidence forwarding path (ADR-0018 amendment)

```mermaid
flowchart LR
    Redacted[Native redacted envelope] --> Local[Authoritative local append]
    Local -->|success and agent consent only| Queue[Bounded oldest-drop memory ring]
    Queue --> Worker[Separate batch worker and transport]
    Worker -->|signed outbound batches; fixed hub| Validate[Authenticated hostile ingestion]
    Validate -->|hub consent and per-node quotas| Copy[Native per-node storage.Store]
    Copy -->|append success| Index[Bounded index plus authenticated origin metadata]
    Index --> Fleet[Console event list, detail, overview and SSE]
```

Experimental; best-effort forwarding with counted loss; local store authoritative.
Disabled forwarding does no serialization. Enabled offers do bounded memory work without
network/disk waits. The 4,096-event/16 MiB ring drops oldest; at most one 4 MiB in-flight
batch may retain evicted references. No disk spool or history read exists, and no private
read identity enters the runtime. Node encryption and hub encryption are independent.
Signed redacted plaintext crosses the new confidentiality boundary within TLS beyond
loopback; redaction is the control against unintended disclosure to a compromised hub.

The hub copies only under the authenticated canonical node ID, never a claimed name or
content-derived path. Per-node locks span append/index work; the registry mutex does not.
Origin stays outside native bytes. Names resolve from the registry at read time and
related-event links stay within that origin. Forwarded events never enter the hub bus,
correlation engine, providers, webhooks, extensions or enforcement. Queue loss, invalid
skips, gap counts, fixed-label metrics and disabled-reception status are observable.
Neither acknowledgements nor forwarded content select commands or configuration.

## Console OIDC and tenant partition flow (ADR-0019/0020)

SSO via OIDC (experimental) adds a distinct opt-in egress edge:

```mermaid
flowchart LR
    Browser --> Login[OIDC login: bounded state + nonce + S256]
    Login --> IdP[Configured issuer authorization]
    IdP --> Callback[Browser-bound callback]
    Callback --> Token[Guarded token exchange + signature/claims verification]
    Token --> Session[Same ephemeral session + CSRF format]
    Session --> Scope[One declared active tenant view]
    Scope --> Index[Tenant index, sources, overview and SSE]
    Scope --> State[Tenant investigations and audit chain]
    Scope --> Registry[Tenant hub registry and enrollment tokens]
    Registry --> Forwarded[Tenant forwarded evidence store]
```

Only console Start launches background discovery/JWKS/token acquisition. The
scheme/authority is fixed to the validated issuer; shared egress classification
runs again at dial time, redirects/proxies are refused, and time/bytes/key refresh
are bounded. Provider outages affect SSO availability independently of sensors.
No provider text or received token selects a filesystem path, config mutation,
sensor action or enforcement behavior.

Logical tenant isolation (experimental) constructs partitions from validated
configuration at startup. One pre-handler view selection covers all data routes,
SSE and counters. Successful local appends feed only local_tenant's index;
accepted forwarded appends feed only the enrolled node's immutable registry
partition. Fleet routing identifies that registry but never dials a node.
The hub's receiver encryption recipient and signing/egress policy remain shared.
Authentication failures with no resolved tenant use a separate fixed chain in
multi-tenant configs. Migration renames existing state into default without
rewriting evidence or hashes. This remains one process/OS-user/data-directory
boundary, with shared-resource and host-compromise risks.

## Ingest priority, admission and disk pressure (ADR-0028)

- **Admission.** Every sensor admits a connection through a global and a
  per-source cap (IPv4 address or IPv6 /64) before any protocol byte;
  excess connections are closed and counted. Accept errors back off
  (5 ms → 1 s) instead of ending the accept loop, so EMFILE degrades service
  rather than stopping the runtime.
- **Bus lanes.** `event.HighValue` marks canary invocations, HT-001, AGT-001
  and MCP-001 findings, and any high/critical finding. Those go to a
  1,024-slot reserved lane and spill into the 4,096-slot ordinary lane only
  when the reserve is full; the single consumer always drains the reserve
  first. Order is FIFO within a lane; across lanes a high-value envelope can
  be stored before ordinary envelopes submitted slightly earlier. The store
  is append-only in arrival order (it never was strictly seq-ordered across
  concurrent sensors) and the index orders by envelope time.
- **Disk watermark.** The maintenance loop checks free space at start and
  every flush. Below `storage.min_free_bytes` the bus sheds ordinary events,
  readiness fails, and one retention pass runs; high-value events keep being
  written. Recovery needs 10% headroom.
- **Retention.** Snapshot under the store lock, count and delete outside it,
  cache counts of closed segments, skip unreadable segments. Optional
  `storage.retention.max_bytes` byte cap.
- **Shutdown.** Sensors stop, the bus drains into the store and forward
  queue, the fleet agent forwards what is queued (bounded 3 s), then the
  store flushes, fsyncs and closes. Rotation also fsyncs.
- **LLM fallback.** Remote providers sit behind a non-blocking global
  concurrency cap, a per-source token bucket and a bounded path cache; over
  budget answers the static 404. Fallback input and the evidence preview are
  bounded before scrubbing.
