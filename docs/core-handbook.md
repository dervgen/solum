---
type: Guide
title: "solum 核心手册：核心概念、规则、隐含约定与核心流程"
description: "DervGen Layer 1 开源 Go 1.27.4 多模块公共基础底座 solum 的核心手册，涵盖 16 个 CRP 物理隔离模块、Apache-2.0 净室规范、coord 黄金向量对齐与零 replace 本地联调隐含约定。"
tags: [handbook, core-concepts, rules, conventions, workflows, solum]
status: active
last_revised: 2027-01-02
stale_after: 2027-07-02T00:00:00Z
related_repos: [solum, all-overview, aether, passport, foundary, castra, asset-vault, render-farm, agent-arca, graft-common, forgekit, grand-studio, kalpa, soma]
---

# `solum` 核心手册（Layer 1 · Go 1.27.4 多模块开源公共底座）

> **仓库定位**：DervGen 全生态唯一 Go `1.27.4` 开源 Multi-Module 公共基础库（Apache-2.0，GitHub-Only 分发，全面替代已归档 `cloudbase` 与 `traceboard` 服务端），与 `aether`（C++20）及 `tecton`（TS/React）并列全生态三语言底座。
> **关联 Review 技能**：[`.agents/skills/solum-review/SKILL.md`](../.agents/skills/solum-review/SKILL.md)

---

## 1. 核心概念 (Core Concepts)

| 模块分层 | 16 个独立 Go 子模块（各自独立 `go.mod`，无根 `go.mod`） | 核心职责与依赖边界 |
|---|---|---|
| **零外部依赖纯标准库核 (3)** | `core` · `hdr` · `telemetry` | `core`（36 包：`authcontract`/`coord`/`envelope`/`errors`/`health`/`httpmw`/`leasefsm`/`netguard`/`redact`/`runtimeguard`/`tenant`/`uuidv7`/`vfs`/`worktree` 等，0 外依）；`hdr`（纯 Go EXR v2/PNG/AgX/ACES/SSIM/FLIP/64 MiB 租户隔离 `FrameCache`，0 外依）；`telemetry`（OTLP/HTTP JSON/LTTB/SSE/JSONL WAL，0 外依）。 |
| **极简系统与测试层 (4)** | `updater` · `pal` · `sandbox` · `testkit` | `updater`（Ed25519+SHA-256 原子升级与防回滚，仅依赖 `solum/core`）；`pal`（CoW/IPC/进程组/硬件探针 `hwprobe`）；`sandbox`（Linux `bwrap` + SSRF 过滤 UDS 代理）；`testkit`（临时 OIDC/JWKS、`mockbin`、Toxiproxy Chaos DSL、合约断言）。 |
| **服务端与协议层 (4)** | `server` · `mcp` · `otel` · `grpcutil` | `server`（纯 `net/http`：`authmw`/`config`/`httpserver`/`oidcsso`/`m2m`/`log`，零 Gin/PG/Redis/gRPC）；`mcp`（Streamable HTTP `2024-11-05..2026-01-26` + `stdio` + OAuth 2.1 RFC 9728 + `CompositeDispatcher`）；`otel`（OTLP gRPC 遥测，零 Gin）；`grpcutil`（gRPC 拦截器）。 |
| **存储与专有适配器层 (5)** | `pg` · `redis` · `gin` · `pakvfs` · `rtc` | `pg`（`pgx/v5` + 咨询锁迁移 + `auditpg`/`eventsource`）；`redis`（`go-redis/v9` 限流/吊销/OIDC State）；`gin`（薄 Gin 适配器）；`pakvfs`（zstd/lz4 `.pak` VFS）；`rtc`（`pion/webrtc/v4`）。 |

**明确非职责边界**：严禁包含公司产品业务逻辑、内网主机名、Tailscale 私网节点 IP（仅允许 RFC 6598 通用 CIDR `100.64.0.0/10`）、私密组织字符串或 Docker/Moby 集成。

---

## 2. 核心规则 (Explicit Rules & Invariants)

1. **Apache-2.0 纯净开源红线 (`AGENTS.md`)**：全仓公开可分发，严禁任何内网域名/IP/私密凭据/私有业务语义混入。
2. **16 模块 CRP 物理隔离 (`audit_solum_boundaries.py`)**：
   - `core`、`hdr`、`telemetry` 的 `go.mod` 必须维持 **0 条 `require`**（`go list -m all` 仅含自身）。
   - `updater/go.mod` 仅允许依赖 `github.com/dervgen/solum/core`（0 三方库）。
   - `redis/go.mod` 严禁依赖 `solum/server` 或 `jwt/v5`（共享认证契约必须下沉至 `solum/core/authcontract`）。
   - `server/go.mod` 严禁引入 `gin-gonic/gin`、`pion/webrtc`、`pgx`、`go-redis`、`grpc`、`OTLP gRPC`；`mcp/go.mod` 禁引 `gin`/`webrtc`；`sandbox/go.mod` 禁引 Docker/Moby。
   - **提交的 `go.mod` 严禁残留 `replace => ../` 本地指令**，且仓库根目录不提交 `go.mod` 或 `go.work`。
3. **禁令三方库 (`depguard` in `.golangci.yml`)**：永久禁用 `go.uber.org/automaxprocs`（改用 `solum/core/runtimeguard`）、`github.com/lib/pq`（改用 `pgx/v5`）、`github.com/spf13/viper`（改用 `solum/server/config`）、`go.uber.org/zap`（改用 `log/slog`）、`gorm.io/gorm`、`github.com/sourcegraph/conc`。
4. **Google Go Style、内存对齐与防泄漏**：统一 Go `1.27.4`（`GOTOOLCHAIN=local`）；`.golangci.yml` 开启全量 `govet` 强制非测试结构体 **`fieldalignment`**、零内置标识符遮蔽（`min`/`max`/`len`/`cap`）、`errcheck` 校验类型断言与 `_` 丢弃；全部 12 个非零依模块（含 `pakvfs`、`pal`、`sandbox`、`mcp`、`pg`、`redis`、`testkit` 全部子包）单测以 `goleak.VerifyTestMain(m)` 100% 阻断 Goroutine 泄漏；进程组生命周期统一收敛至 `core/procgroup`。
5. **坐标系语义锁步 (`core/coord`)**：与 `all-overview/schemas/coordinate_system_contract.v2.json` 14 预设（10 基线 + 4 v2.8）及 `aether` 黄金向量 0 偏差对齐，显式区分 `ExtrinsicsCameraToWorld` 与 `ExtrinsicsWorldToCamera`。

---

## 3. 隐含约定 (Implicit Conventions & Gotchas)

1. **零 `replace` 跨模块联调机制 (`just test-workspace`)**：因为仓内不提交 `go.work` 且 `go.mod` 禁写 `replace`，本地跨模块联动测试必须经 `just test-workspace` 在 `mktemp` 动态合成临时 `GOWORK`（`trap` 自动清理），严禁手动把 `replace` 提交入库。
2. **子模块独立 SemVer Tag 发版与全兄弟锁步**：16 个模块独立打 Tag（`PLAN-0441` 基线：`core/v0.8.3`、`server/v0.5.3`、`gin/v0.4.3`、`mcp/v0.4.3`、`sandbox/v0.4.3`、`testkit/v0.2.3` 等）；按依赖分层顺序先发 `core` → 中层 11 模块 → 顶层 `gin`/`testkit`，每层均须验证 `goproxy.dervgen.com` 返回 `HTTP/2 200`，并严守 `SOLUM_INTERNAL_CORE_DRIFT` 与 `SOLUM_INTERNAL_SIBLING_DRIFT` 零漂移。
3. **`hdr` `FrameCache` 租户隔离顺序**：64 MiB LRU 缓存必须在命中缓存返回**之前**执行 `Authorizer` / `ScopeResolver` 鉴权，防止跨租户缓存旁路泄漏。
4. **`misspell` 白名单特例**：`.golangci.yml` 显式忽略 `foundary` 拼写（DervGen 服务专名），切勿误删该忽略规则导致下游模板误报。
5. **纯 Go 与 `-race` 构建双轨**：`go test -race` 需要 `CC=clang CGO_ENABLED=1`，而 `golangci-lint` 与日常分发编译固定 `CGO_ENABLED=0`（保障全平台零 CGO 静态产物）。

---

## 4. 核心流程 (Core Workflows & Cross-Repo Handoffs)

### 4.1 子模块演进与下游扩散流程

```text
确定目标子模块 (严守 CRP 依赖边界) -> 编写零分配/字段对齐 Go 代码 + goleak 竞态单测
  └─► just fmt-check && just lint-mod <mod> && just test-mod <mod> && just test-workspace
        └─► PR 合入 main -> 打独立 Tag <mod>/vX.Y.Z (PATCH+1) -> 验证 goproxy.dervgen.com HTTP 200
              └─► 按需联动更新下游 17 个活跃 Go 消费仓 go.mod 并跑 all-overview audit_solum_boundaries.py
```

### 4.2 本仓 Tier 1 必跑门禁命令

```bash
# 1. 单模块竞态测试与 Lint（PR 合入前必跑）
cd <mod> && CC=clang CGO_ENABLED=1 go test -race ./...
cd <mod> && CGO_ENABLED=0 golangci-lint run --config=../.golangci.yml --allow-parallel-runners ./...

# 2. 全 16 模块测试、跨模块临时 GOWORK 联调与格式/漏洞检查
just fmt-check
just lint
just test
just test-workspace
just vuln
```

---

## 5. 关联 Review 与权威入口
- 本仓专属 Review 技能：[`.agents/skills/solum-review/SKILL.md`](../.agents/skills/solum-review/SKILL.md)
- 权威入口：[`AGENTS.md`](../AGENTS.md) · [`README.md`](../README.md) · [`justfile`](../justfile) · [`.golangci.yml`](../.golangci.yml)
