set shell := ["bash", "-euo", "pipefail", "-c"]

# Unified top-level ecosystem check entry point (PLAN-0435 / GCC-06)
check: fmt-check lint test

# Run race tests across all present Go modules
test:
  for m in core server pg redis otel gin rtc pakvfs grpcutil pal sandbox updater mcp testkit hdr telemetry; do \
    if [ -f "$m/go.mod" ]; then \
      echo "==> go test -race ($m)"; \
      (cd "$m" && GOTOOLCHAIN=local CGO_ENABLED=1 go test -race ./...); \
    fi; \
  done

# Run golangci-lint across all present Go modules
lint:
  for m in core server pg redis otel gin rtc pakvfs grpcutil pal sandbox updater mcp testkit hdr telemetry; do \
    if [ -f "$m/go.mod" ]; then \
      echo "==> golangci-lint ($m)"; \
      (cd "$m" && GOTOOLCHAIN=local CGO_ENABLED=0 golangci-lint run --config=../.golangci.yml --allow-parallel-runners ./...); \
    fi; \
  done

# Standard cross-repo Go verification gate (gofmt + race tests + lint)
check-go: fmt-check test lint

# Run race tests for a single Go module
test-mod mod:
  (cd "{{mod}}" && GOTOOLCHAIN=local CGO_ENABLED=1 go test -race ./...)

# Run golangci-lint for a single Go module
lint-mod mod:
  (cd "{{mod}}" && GOTOOLCHAIN=local CGO_ENABLED=0 golangci-lint run --config=../.golangci.yml --allow-parallel-runners ./...)

# Run race tests across all 16 Go modules using a temporary GOWORK workspace
test-workspace:
  root="$PWD"; \
  go_ver="$(awk '/^go / {print $2; exit}' core/go.mod)"; \
  base="$(mktemp)"; \
  workfile="${base}.work"; \
  trap 'rm -f "$base" "$workfile" "${workfile}.sum"' EXIT; \
  { \
    echo "go ${go_ver}"; \
    echo "use ("; \
    for m in core server pg redis otel gin rtc pakvfs grpcutil pal sandbox updater mcp testkit hdr telemetry; do \
      if [ -f "$m/go.mod" ]; then printf '  "%s/%s"\n' "$root" "$m"; fi; \
    done; \
    echo ")"; \
  } > "$workfile"; \
  for m in core server pg redis otel gin rtc pakvfs grpcutil pal sandbox updater mcp testkit hdr telemetry; do \
    if [ -f "$m/go.mod" ]; then \
      echo "==> GOWORK go test -race ($m)"; \
      (cd "$m" && GOTOOLCHAIN=local GOWORK="$workfile" CGO_ENABLED=1 go test -race ./...); \
    fi; \
  done

# Verify gofmt -s formatting across all present Go modules
fmt-check:
  failed=0; \
  for m in core server pg redis otel gin rtc pakvfs grpcutil pal sandbox updater mcp testkit hdr telemetry; do \
    if [ -f "$m/go.mod" ]; then \
      out="$(gofmt -s -l "$m")"; \
      if [ -n "$out" ]; then \
        echo "==> unformatted ($m):"; \
        echo "$out"; \
        failed=1; \
      fi; \
    fi; \
  done; \
  exit "$failed"

# Run govulncheck across all present Go modules
vuln:
  for m in core server pg redis otel gin rtc pakvfs grpcutil pal sandbox updater mcp testkit hdr telemetry; do \
    if [ -f "$m/go.mod" ]; then \
      echo "==> govulncheck ($m)"; \
      (cd "$m" && GOTOOLCHAIN=local govulncheck ./...); \
    fi; \
  done
