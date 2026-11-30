# Loopback stress pass — 2026-11-30 (round 9, ADR-0028)

## Machine and method

- Apple M3, 8 cores, 16 GiB, macOS 26.5.2, Go 1.27.4, branch
  `feat/tool-hardening-r9`.
- The host was shared with other agents: 1-minute load average about 34 on
  8 cores during the after-run. Absolute latencies are therefore pessimistic
  and noisy; compare the before/after columns for direction, not as
  capacity numbers.
- `make stress` runs Go tests behind the `stress` build tag
  (`internal/runtime/stress_test.go`, `internal/sensor/{ssh,tcp}sensor/stress_test.go`),
  sequentially, one package at a time. Every listener binds `127.0.0.1:0`.
  Results are JSON lines: [before.jsonl](before.jsonl) (master `bd24787`
  plus the harness only) and [after.jsonl](after.jsonl) (this branch).
  The harness records; it asserts nothing about time.
- "Other sources" are simulated: `stresskit.SourceListener` maps a client's
  ephemeral port to an RFC 5737 address inside the sensor, because macOS
  loopback only has 127.0.0.1 and ::1. Nothing binds beyond loopback.
- EMFILE (S1): the test lowers its own `RLIMIT_NOFILE` to open descriptors
  + 64 and a re-executed child process of the same test binary dials 600
  connections, so only the server process hits the limit.
- Disk full (S7) uses an injected free-space function in
  `TestDiskWatermarkShedsLowAndRecovers` (unit test, part of `make test`), not
  a real full disk.
- kill -9 (S10): a re-executed child runs the runtime; the parent floods it
  for 2 s, sends SIGKILL, then reads and reopens the data directory.
- S5 (17 live-stream clients plus a slow reader) was **not run** in this
  harness: the console already has real-listener tests for its 16-stream
  cap and slow-consumer drops (docs/performance/2026-11-15), and this round
  did not change that path.

## Results

| Scenario | Before | After |
|---|---|---|
| S1 accept under EMFILE | SSH and TCP sensors **terminated** (`Done` fired; `Run` would stop the process); neither served afterwards | Both alive and serving after descriptors returned; retries counted |
| S2 SSH slowloris, 200 conns from one source | second source: **0/5** logins; 128 slots held by one source | 5/5 logins (p50 17.7 ms); one source holds 16, 184 rejected as `ssh.per_source` |
| S2 TCP slowloris, 400 conns from one source | 4/5 banners, one waited **5.9 s** (accept stalled on full semaphore) | 5/5 banners, max 6.9 ms; 368 rejected as `tcp.per_source` |
| S3 HTTP flood (64 workers, 5 s) + MCP canary every 50 ms | 0 bus drops; 25/25 canaries stored; HTTP p50 79 ms / p99 1,016 ms | 0 bus drops; 20/20 canaries stored; HTTP p50 124 ms / p99 857 ms. The consumer kept up in both runs; latency is dominated by host load and per-request regex detection (about 7 ms per 2 KiB POST single-client) |
| S3b bus overload, slow sink (200 µs/event), 8 noise producers, 3 s | canaries **186 of 206 dropped** | 0 of 192 dropped; noise drops counted as `low` |
| S4 200 clients × 1 MiB bodies, LLM stub sleeping 15 s | 0 responses (all 200 timed out at 6 s), 0 provider calls, 915 goroutines, 497 MiB heap, 367 MiB peak RSS: the fallback scrubbed each whole body before truncation | 96 responses, 3 provider calls (per-source burst), 97 `skipped_source_budget`, 128 connections rejected `http.per_source`; 211 goroutines, 58 MiB heap, 233 MiB peak RSS. Client timeout was 25 s in the after-run (6 s before) |
| S6 index add, 50k events, 10% late timestamps | p99 192.7 ms, max 990 ms (in-order p99 1.3 ms) | p99 114.5 ms, max 574 ms (in-order p99 0.23 ms). **Unchanged code**: the backwards walk (critique L) still costs O(n) under the write lock; the difference is host noise |
| S8 retention, 153 segments / 300k events, concurrent appender | pass 256 ms; **28 appends** during the pass, max append 256 ms (blocked for the whole pass); unreadable segment: **pass aborted**, 0 removed | pass 1,067 ms; 1,179 appends during it, max 26.9 ms, p99 4.6 ms; unreadable segment skipped, 3 removed |
| S9 malformed replay (HTTP, MCP, SSH, TCP) | 28 fingerprint hits incl. `X-AegisMesh-Action`, `aegismesh-canary`, Go `method not allowed` / `unsupported media type` text; no crash | 12 hits, all net/http's own 400/431 pages for malformed request lines and oversized headers (stdlib behaviour before any handler); initialize sets `Mcp-Session-Id` and echoes `2025-03-26`; no crash |
| S10 kill -9 during load | 50,450 acked, 50,172 stored, 278 lost, 1 corrupt (partial last line), reopen OK | 8,627 acked, 8,528 stored, 99 lost, 1 corrupt, reopen OK. Loss is the in-memory bus queue plus the 4 KiB write buffer; fsync cannot help a process kill. Throughput differed 6x between runs because of host load |

Durability cost (`BenchmarkAppendSyncHighValue`, 2 s): buffered 15.0 µs/op,
`sync_high_value` 13.7 µs/op — no measurable average cost because the sync
is bounded to once per 100 ms. The first after-run showed rotation fsync
under the store lock costing a 279 ms append; it now runs in the background.

## What is not claimed

- No throughput or capacity figure: the host was heavily loaded and the
  harness is a single process talking to itself over loopback.
- The priority lane protects high-value evidence from *undirected* noise.
  High/critical findings are attacker-triggerable, so a targeted flood can
  still fill the reserve (drops are then counted as `high_value`).
- S6 shows late-timestamp inserts remain expensive; critique item L was not
  changed this round.
- Go's net/http default error pages remain observable for malformed HTTP.
- RSS is the process peak (`getrusage`) and is monotonic across scenarios in
  one run.
