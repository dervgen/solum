# `solum/telemetry`

Embeddable pure-Go OTLP/HTTP JSON telemetry ingestion, bounded ring storage, LTTB time-series downsampling, tenant-scoped SSE streaming, and offline `.otlp.jsonl` replay (**0 external dependencies**, Go stdlib only).

## Capabilities

- **OTLP/HTTP JSON Ingest**: `POST /otlp/v1/{metrics,traces,logs}` (and `/v1/{metrics,traces,logs}` standard OTLP aliases) with `415 Unsupported Media Type` rejection of binary `application/x-protobuf` (`OTEL_EXPORTER_OTLP_PROTOCOL=http/json` guidance), optional `Content-Encoding: gzip` decompression, 64 MiB uncompressed payload guard, `partialSuccess.rejectedDataPoints` reporting, `json.Number` 64-bit timestamp precision, `Gauge`/`Sum`/`Histogram` support, full `AnyValue` union (`string`, `int`, `double`, `bool`, `bytes`, `arrayValue`, `kvlistValue`), and `"artifact.tag"` / `"tag"` / `"dervgen.tag"` normalization.
- **Query & Run Lifecycle**: `GET /runs`, `GET /runs/{id}`, `DELETE /runs/{id}`, `GET /runs/{id}/{scalars,traces,logs,artifacts,configs}` with lock-free LTTB downsampling (`DownsampleLTTB`, automatic timestamp X-axis fallback when `step` is constant).
- **Tenant-Scoped Live SSE**: `GET /runs/{id}/stream` and `Store.Subscribe(tenantID, projectID, runID)` enforce strict `(tenant_id, project_id, run_id)` isolation and emit in-band `event: resync` (`{"dropped": N}`) notices on slow-consumer ring pressure.
- **Bounded MemoryStore & Crash-Safe JSONLStore WAL**: Configurable `MaxRuns` LRU eviction, `MaxSeriesPerRun` cardinality guard, per-signal ring caps (`MaxScalarsPerSeries`, `MaxSpansPerRun`, `MaxLogsPerRun`, `MaxArtifactsPerRun`), zeroed slice compaction (`clear`), and zero-dependency `NewJSONLStore` write-ahead log persistence with torn-tail crash recovery and atomic `Compact()`.
- **Offline `.otlp.jsonl` Replay**: `WriteOTLPJSONL` and `IngestOTLPJSONL` for deterministic local capture and offline replay of OTLP metric, span, and log envelopes.
