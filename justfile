set shell := ["bash", "-euo", "pipefail", "-c"]

# Run race tests across all present Go modules
test:
  for m in core server pg redis otel gin rtc pakvfs grpcutil pal sandbox updater mcp testkit; do \
    if [ -f "$m/go.mod" ]; then \
      echo "==> go test -race ($m)"; \
      (cd "$m" && CGO_ENABLED=1 go test -race ./...); \
    fi; \
  done

# Run golangci-lint across all present Go modules
lint:
  for m in core server pg redis otel gin rtc pakvfs grpcutil pal sandbox updater mcp testkit; do \
    if [ -f "$m/go.mod" ]; then \
      echo "==> golangci-lint ($m)"; \
      (cd "$m" && CGO_ENABLED=0 golangci-lint run --config=../.golangci.yml --allow-parallel-runners ./...); \
    fi; \
  done
