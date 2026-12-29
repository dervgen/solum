# Solum Agent Guidelines

- **Layer 0/1 Pure Open-Source Foundation (Apache-2.0)**: Never introduce product-specific business logic, internal hostnames, Tailscale node IPs (`100.64.x.y` except RFC 6598 CIDR `100.64.0.0/10`), or private organization strings.
- **Strict CRP Multi-Module Isolation**:
  - `core/go.mod`, `hdr/go.mod`, and `telemetry/go.mod` MUST have **0** `require` dependencies (Go stdlib only; `go list -m all` emits only the module itself).
  - `updater/go.mod` may ONLY require `github.com/dervgen/solum/core` (0 third-party dependencies).
  - `redis/go.mod` MUST NEVER import `github.com/dervgen/solum/server` or `github.com/golang-jwt/jwt/v5` (use `github.com/dervgen/solum/core/authcontract` for shared auth/state interfaces).
  - `server/go.mod` MUST NEVER import `gin-gonic/gin`, `pion/webrtc`, `go-ruleguard`, `pgx`, `go-redis`, `google.golang.org/grpc`, or OTLP gRPC.
  - `mcp/go.mod` MUST NEVER import `gin-gonic/gin`, `pion/webrtc`, or `go-ruleguard`.
  - `sandbox/go.mod` MUST NEVER import Docker/Moby (`github.com/moby/`, `github.com/docker/`).
  - Committed `go.mod` files MUST NEVER contain local `replace => ../` directives.
- **Go Style & Alignment**: Follow Google Go Style (`R-GO-02`), enforce `govet` `fieldalignment`, zero builtin shadowing (`min`/`max`/`len`/`cap`), and `gofmt -s` across all 16 modules. Global baseline rules and toolchain versions are governed by `00-global-core.md` and `toolchains-and-environments-overview.md` in the DervGen ecosystem overview repository.
- **Verification**: Run `CC=clang CGO_ENABLED=1 go test -race ./...` and `CGO_ENABLED=0 golangci-lint run --config=../.golangci.yml ./...` inside each modified module before PR merge.
