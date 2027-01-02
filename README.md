---
type: Documentation
title: "Solum — Unified Go 1.27.4 Layer 0/1 Open-Source Foundation Library"
description: "Apache-2.0 Go 1.27.4 multi-module foundation library (16 CRP-isolated modules) providing zero-dependency core primitives (including core/lasset), HTTP/OIDC/OTel/MCP servers, PG/Redis adapters, PAL, sandbox, updater, HDR, and OTLP telemetry."
status: active
stale_after: 2027-12-29T00:00:00Z
tags: [solum, go, foundation, multi_module, apache2]
related_repos: [solum]
---

# Solum

> *Solum* (Latin: foundation, ground) — Unified Go 1.27.4 Layer 0/1 open-source foundation library (Apache-2.0). Toolchain baseline SSOT: `toolchains-and-environments-overview.md`.

Solum is Go's counterpart to `aether` (C++20 Layer 0) and `tecton` (TypeScript/React Layer 2), organized as strictly isolated Go Multi-Modules (`go.mod` per module) to enforce the Common Reuse Principle (CRP) and zero transitive dependency bloat.

## Modules

| Module | Import Path | External Dependencies | Role |
|---|---|---|---|
| `core` | `github.com/dervgen/solum/core` | **0 (Go stdlib only)** | Atomic files, audit, authcontract, backoff, clock, coord, deviceauth, diskfree, envelope, errors, gitx, grafana, health, httpmw, httpx, i18n, lasset, leasefsm, loki, metrics, netguard, netprobe, nodelabels, pool, pprof, procgroup, reconcile, redact, runtimeguard, shutdown, spa, tenant, trace, uuidv7, vfs, worktree |
| `otel` | `github.com/dervgen/solum/otel` | OpenTelemetry SDK + OTLP gRPC + `google.golang.org/grpc` (**0 Gin**) | OpenTelemetry Trace/Metric provider lifecycle, OTLP gRPC exporters, and W3C `traceparent` propagation |
| `pg` | `github.com/dervgen/solum/pg` | `solum/core` + `pgx/v5` | PostgreSQL pool helper (`postgres`), transactional retries, advisory-locked `migrate`, `auditpg`, and `pgtest` |
| `redis` | `github.com/dervgen/solum/redis` | `solum/core` + `go-redis/v9` (**0 `solum/server`**) | Redis client lifecycle, distributed locks, cache, `revocation` checker, `oidcstate`, and `redistest` |
| `server` | `github.com/dervgen/solum/server` | `solum/core` + `jwt/v5`, `caarlos0/env/v11`, `gobreaker/v2`, OTel, Prometheus (**pure `net/http`; 0 Gin, 0 Pion, 0 PG/Redis, 0 gRPC**) | Production HTTP backend primitives (`authmw`, `config`, `httpclient`, `httpserver`, `log`, `m2m`, `metrics`, `oidcsso`) |
| `gin` | `github.com/dervgen/solum/gin` | `gin-gonic/gin` + `solum/{core,server}` | Thin Gin middleware/handler adapters |
| `rtc` | `github.com/dervgen/solum/rtc` | `pion/webrtc/v4` | WebRTC helpers |
| `pakvfs` | `github.com/dervgen/solum/pakvfs` | `solum/core` + `zstd` + `lz4` | `.pak` archive virtual filesystem |
| `grpcutil` | `github.com/dervgen/solum/grpcutil` | `google.golang.org/grpc` + OTel + Prometheus | gRPC interceptors and helpers |
| `pal` | `github.com/dervgen/solum/pal` | `solum/core` (**0 runtime third-party deps**; test-only `goleak`) | Cross-platform peer-cred IPC (`ipc`), sysinfo (`sysinfo`), hardware probe (`hwprobe`), CoW reflink/OverlayFS (`cow`), OS browser (`browser`), worker process-group/Job Objects (`proc`) |
| `sandbox` | `github.com/dervgen/solum/sandbox` | `solum/core` (**0 Docker/Moby**) | Linux `bwrap` isolation builder (`bwrap`), SSRF-filtered UDS prewarm proxy (`prewarm`), cross-platform process-group cancellation (`procgroup`, converged onto `core/procgroup`) |
| `updater` | `github.com/dervgen/solum/updater` | `solum/core` (**0 third-party deps**) | Ed25519 + SHA-256 signed manifest verification, anti-rollback `Seq`, TOCTOU staged-binary re-verification, atomic binary swap, post-restart crash-loop rollback (`RecordPendingStartup` / `ConfirmPendingVerification`) & scheduled auto-updates |
| `mcp` | `github.com/dervgen/solum/mcp` | `solum/core` + `jwt/v5` (**pure `net/http`, 0 Gin**) | Bidirectional Streamable HTTP (`2024-11-05 .. 2026-01-26`) Server/Client, stdio JSON-RPC 2.0 Server (`stdio`), OAuth 2.1/RFC 9728 JWKS, SessionStore, AsyncJob, SSE `tools/list_changed`, `CompositeDispatcher` federation, `skillpack`, `mcptest` |
| `testkit` | `github.com/dervgen/solum/testkit` | `solum/core` + `solum/sandbox` (**0 runtime third-party deps**; test-only `goleak`) | Backend integration testing primitives: ephemeral ports & process-group supervisor (`env`), ephemeral OIDC/JWKS authority with key rotation (`jwt`), HTTP/SSE/RFC 6455 WS test client (`httpc`), cross-platform mock binary helper (`mockbin`), Observability-as-Assertion Prometheus/traceparent/error matchers (`assert`), Shopify Toxiproxy DSL (`chaos`), HTTP/Auth compliance suites (`contract`). Paired with `pg/pgtest` and `redis/redistest`. |
| `hdr` | `github.com/dervgen/solum/hdr` | **0 (Go stdlib only)** | Pure-Go linear HDR Float16/Float32/Uint8, scanline OpenEXR v2 (`NONE`/`ZIPS`/`ZIP`, `DefaultMaxFrameBytes`), and PNG codecs; ACES/AgX/Khronos PBR Neutral/False-Color EV tone-mapping; O(1) `io.ReaderAt` pixel probes; windowed SSIM + NVIDIA FLIP diffing; 64 MiB LRU `FrameCache` with pre-cache `Authorizer`/`ScopeResolver` tenant isolation & embeddable `net/http` handler |
| `telemetry` | `github.com/dervgen/solum/telemetry` | **0 (Go stdlib only)** | Embeddable OTLP/HTTP JSON (`metrics`, `traces`, `logs`, `gzip`, `415` protobuf guard, `partialSuccess`) ingestion & query handler, lock-free LTTB downsampling, tenant-scoped SSE streaming (`event: resync`), bounded `MemoryStore`, crash-safe `JSONLStore` WAL, and offline `.otlp.jsonl` replay |

## License

Apache License 2.0 — see [LICENSE](LICENSE).
