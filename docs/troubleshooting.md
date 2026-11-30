# Troubleshooting

Symptom-first, exact-cause-first. Run `aegismesh doctor --config mesh.yaml`
before anything else; most answers below appear in its output.

## Config and startup

**`field X not found in type config.Y — unknown field`**
Strict schema: a field exists in an older example or your file has it under
the wrong section. Check spelling against docs/configuration.md; `aegismesh
init --force` regenerates a known-good example.

**`listen "0.0.0.0:8081" binds beyond loopback ... allow_public_bind`**
Default policy. Either bind `127.0.0.1:` or set
`security.allow_public_bind: true` deliberately (the Compose demo does this
for container-local binds only).

**`uses privileged port 808; allow_privileged_ports`**
Ports < 1024 need the explicit opt-in or a port ≥ 1024. Port `0` (OS-assigned)
needs no opt-in.

**Bind fails with "address already in use"**
Another process holds the port. On macOS, AirPlay holds :5000/:7000 — pick
different ports. `doctor` checks availability before you run.

## Sensors

**HTTP decoy answers 404/405 where I expected my rule**
Precedence: first rule matching path **and** method wins; a methods-less
catch-all shadows everything for its paths; method-mismatch → 405 + Allow;
fallback fires only when no rule matches the path. See
docs/configuration.md ("Response precedence").

**HEAD returns 405 although GET works**
GET does not imply HEAD. Add `"HEAD"` to that rule's methods.

**TCP session drops immediately**
An over-long line (> `max_line_bytes`) ends the session by design — no
truncation, so rules can't be split-smuggled.

**Connections close immediately without a banner**
The global or per-source connection cap was reached (ADR-0028).
`aegismesh_sensor_conn_rejected_total{label="ssh.per_source"}` (or
`tcp.`/`http.`/`mcp.`, `.global`) counts them. One source holding many idle
sessions hits `per_source`; raise `max_connections_per_source` only if a
legitimate client needs more parallel sessions.

**`ssh accept failing; backing off` / `tcp accept failing; backing off`**
Accept returned a transient error, usually EMFILE (process out of file
descriptors). The loop retries 5 ms → 1 s and keeps serving;
`aegismesh_sensor_accept_errors_total{label=<kind>}` counts retries. Raise
`ulimit -n`, or lower `max_connections`, if it keeps growing.

**Fallback pages turn into 404s under load**
With a remote LLM provider, calls over `llm.max_concurrent_calls` or a
source's `per_source_per_minute` budget answer the static 404 instead of
waiting. `aegismesh_llm_fallback_total{label="skipped_concurrency"}` and
`{label="skipped_source_budget"}` count them; `cache_hit` counts repeated
paths served from the cache.

**SSH startup fails: host key "must not be group or world accessible"**
`<data_dir>/ssh_host_ed25519_key` exists with a loose mode, is a symlink, or is
not an Ed25519 OpenSSH key. Fix the mode (`chmod 600`) or remove the file to
generate a new key (returning clients will then see a key change). Use
`ssh.ephemeral_host_key: true` to opt out of persistence.

## Evidence

**`dropped_events` is non-zero (admin `/healthz`, console node)**
The event bus was full. `aegismesh_bus_dropped_total{label=...}` and the
status split say which class: `low` (ordinary interactions; the 4,096-slot
lane was full), `high_value` (canary, planted-token or high/critical
findings overflowed both the 1,024-slot reserve and the ordinary lane: a
sustained targeted flood or a stalled disk), `low_shed` (ordinary events
refused while free disk was below `storage.min_free_bytes`).

**`/readyz` answers 503 `disk_low`**
Free space on the data-dir filesystem fell below `storage.min_free_bytes`
(`aegismesh_storage_free_bytes`, `aegismesh_storage_disk_low`). Ordinary
events are shed, high-value events are still written. Free space or set
`storage.retention.max_bytes`; readiness returns once free space exceeds the
watermark by 10%.

**`retention skipped unreadable segment`**
A closed segment could not be read (permissions, truncated framing). It was
not counted and not deleted; the pass continued
(`aegismesh_storage_retention_skipped_segments_total`). Inspect the named
file; remove it yourself only after preserving what you need.

**`inspect list` shows fewer events than interactions I made**
Events flush to disk every 5s and on graceful shutdown (SIGTERM/SIGINT).
`kill -9` skips the final flush on purpose — evidence integrity beats
completeness.

**`warning: N corrupt line(s) skipped`**
A segment line failed JSON parsing (partial write from a crash, disk issue).
The count is printed wherever you read with `inspect`; corrupt lines are
never silently dropped. Export with `--verify` for an audit trail.

**Integrity check fails (`integrity_ok=false`)**
The payload hash doesn't match — someone/something edited stored evidence.
Treat the affected segment as compromised; investigate out-of-band.

## Extensions

**`ext verify` says digest mismatch**
The manifest's sha256 doesn't match the binary on disk. Rebuild and update
the manifest, or refuse the artifact. This message is the system working.

**Extension killed at call time**
Deadline exceeded → automatic revocation (process kill). Raise
`call_timeout_ms` if the workload justifies it; otherwise treat as hostile
or buggy extension behavior.

## Admin

**Admin listener refuses to bind non-loopback**
Invariant, not a preference. Health/metrics stay internal.
