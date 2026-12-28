# Solum Agent Guidelines

- **Layer 0/1 Pure Open-Source Foundation (Apache-2.0)**: Never introduce product-specific business logic, internal hostnames, Tailscale node IPs (`100.64.x.y` except RFC 6598 CIDR `100.64.0.0/10`), or private organization strings.
- **Strict CRP Multi-Module Isolation**:
  - `core/go.mod`, `updater/go.mod`, `hdr/go.mod`, and `telemetry/go.mod` MUST have **0** external `require` dependencies (`go list -m all` emits only the module itself).
  - `server/go.mod` and `mcp/go.mod` MUST NEVER import `gin-gonic/gin`, `pion/webrtc`, or `go-ruleguard`.
  - `sandbox/go.mod` MUST NEVER import Docker/Moby (`github.com/moby/`, `github.com/docker/`).
  - Committed `go.mod` files MUST NEVER contain local `replace => ../` directives.
- **Go Style & Alignment**: Follow Google Go Style (`R-GO-02`), enforce `govet` `fieldalignment`, zero builtin shadowing (`min`/`max`/`len`/`cap`), and `gofmt -s` across all 16 modules.
- **Verification**: Run `CC=clang CGO_ENABLED=1 go test -race ./...` and `CGO_ENABLED=0 golangci-lint run --config=../.golangci.yml ./...` inside each modified module before PR merge.
