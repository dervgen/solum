# Solum

> *Solum* (Latin: foundation, ground) — Unified Go 1.27.4 Layer 0/1 open-source foundation library (Apache-2.0).

Solum is Go's counterpart to `aether` (C++20 Layer 0) and `tecton` (TypeScript/React Layer 2), organized as strictly isolated Go Multi-Modules (`go.mod` per module) to enforce the Common Reuse Principle (CRP) and zero transitive dependency bloat.

## Modules

| Module | Import Path | External Dependencies | Role |
|---|---|---|---|
| `core` | `github.com/dervgen/solum/core` | **0 (Go stdlib only)** | Atomic files, backoff, clock, coord, deviceauth, diskfree, envelope, errors, gitx, grafana, health, httpmw, httpx, i18n, loki, nodelabels, pool, pprof, reconcile, redact, runtimeguard, shutdown, spa, uuidv7, vfs, audit |
| `server` | `github.com/dervgen/solum/server` | Pure `net/http` + pgx/v5, go-redis, jwt, OTel, Prometheus (**0 Gin, 0 Pion**) | Production backend primitives (`authmw`, `config`, `eventsource`, `feature`, `httpclient`, `log`, `metrics`, `migrate`, `oidcsso`, `otel`, `postgres`, `ratelimit`, `redis`, `auditpg`) |
| `gin` | `github.com/dervgen/solum/gin` | `gin-gonic/gin` + `solum/{core,server}` | Thin Gin middleware/handler adapters |
| `rtc` | `github.com/dervgen/solum/rtc` | `pion/webrtc/v4` | WebRTC helpers |
| `pakvfs` | `github.com/dervgen/solum/pakvfs` | `solum/core/vfs` + `zstd` + `lz4` | `.pak` archive virtual filesystem |
| `grpcutil` | `github.com/dervgen/solum/grpcutil` | `google.golang.org/grpc` + OTel + Prom | gRPC interceptors and helpers |
| `pal` *(Wave 2)* | `github.com/dervgen/solum/pal` | Minimal `x/sys` | Cross-platform IPC, service manager, sysinfo, CoW clone |
| `sandbox` *(Wave 2)* | `github.com/dervgen/solum/sandbox` | **0 Docker/Moby** | OS-native process sandboxing (Seatbelt, bwrap/Landlock, Job Objects) |
| `updater` *(Wave 2)* | `github.com/dervgen/solum/updater` | **0 (Go stdlib only)** | Ed25519 + SHA-256 atomic self-updater |
| `mcp` *(Wave 2)* | `github.com/dervgen/solum/mcp` | Pure `net/http` (**0 Gin**) | Bidirectional Streamable HTTP + stdio MCP Server/Client, OAuth 2.1, Session, AsyncJob, Federation, Skillpack, `mcptest` |

## License

Apache License 2.0 — see [LICENSE](LICENSE).
