# `solum/telemetry`

Embeddable pure-Go OTLP/HTTP JSON telemetry ingestion, bounded ring storage, LTTB time-series downsampling, tenant-scoped SSE streaming, offline `.otlp.jsonl` replay, and legacy `.tbevt` v1 binary/NDJSON migration reader (**0 external dependencies**, Go stdlib only).

## Capabilities

- **OTLP/HTTP JSON Ingest**: `POST /otlp/v1/{metrics,traces,logs}` (and `/v1/{metrics,traces,logs}` standard OTLP aliases) with optional `Content-Encoding: gzip` decompression, 64 MiB uncompressed payload guard, `json.Number` 64-bit timestamp precision, `Gauge`/`Sum`/`Histogram` support, full `AnyValue` union (`string`, `int`, `double`, `bool`, `bytes`, `arrayValue`, `kvlistValue`), and `NaN`/`Inf` sanitization.
- **Query & Run Lifecycle**: `GET /runs`, `GET /runs/{id}`, `DELETE /runs/{id}`, `GET /runs/{id}/{scalars,traces,logs,artifacts,configs}` with LTTB downsampling (`DownsampleLTTB`, automatic timestamp X-axis fallback when `step` is constant).
- **Tenant-Scoped Live SSE**: `GET /runs/{id}/stream` and `Store.Subscribe(tenantID, projectID, runID)` enforce strict `(tenant_id, project_id, run_id)` isolation so multi-tenant embeds never leak events across tenants.
- **Bounded MemoryStore**: Configurable `MaxRuns` LRU eviction, `MaxSeriesPerRun` cardinality guard, per-signal ring caps (`MaxScalarsPerSeries`, `MaxSpansPerRun`, `MaxLogsPerRun`, `MaxArtifactsPerRun`), and zeroed slice compaction (`clear`) preventing backing-array pointer retention.
- **Offline `.otlp.jsonl` & `.tbevt` v1 Transition**: `WriteOTLPJSONL` / `IngestOTLPJSONL` plus `telemetry/legacytbevt.IngestReader` supporting both binary `0x56454254 ("TBEV")` v1 CRC32-verified logs (with crash-truncated tail recovery) and NDJSON transition streams.
