---
type: Architecture
title: "solum 顶层架构设计：Go 多模块基础设施底座、核心概念、核心模块与全局约定"
description: "DervGen Layer 1 零业务耦合 Go 1.27.4 多模块基础设施底座 solum 的顶层设计、16 个 CRP 子模块拓扑、安全/遥测/坐标/HDR 契约及全局工程约定。"
tags: [architecture, solum, golang, crp, netguard, redact, telemetry, hdr]
status: active
last_revised: 2027-01-02
stale_after: 2027-07-02T00:00:00Z
related_repos: [solum, all-overview, passport, foundary, castra, asset-vault, render-farm, agent-arca, orbis-core, soma, forgekit, grand-studio, kalpa, graft-common, graft-server, graft-client]
---

# `solum` 顶层架构设计 (`ARCHITECTURE.md`)

> **仓库层级**：Layer 1（全生态 Go `1.27.4` 公共基础设施多模块底座 · Apache-2.0 开源纯净）  
> **全局工具链 SSOT**：[`toolchains-and-environments-overview.md`](https://github.com/dervgen/all-overview/blob/main/architecture/toolchains-and-environments-overview.md)  
> **工程手册与审查**：[`docs/core-handbook.md`](docs/core-handbook.md) · [`.agents/skills/solum-review/SKILL.md`](.agents/skills/solum-review/SKILL.md)

---

## 1. 顶层设计 (Top-Level Design)

`solum` 是 DervGen 面向全部 Go 服务端、CLI 与控制面工具的**零业务耦合多模块公共底座**（`go 1.27.4`，`CGO_ENABLED=0`），采用**共同复用原则（CRP）**将底座拆分为独立可版本化 Go 子模块，防止轻量子模块被迫拉入 PG/Redis/Gin/gRPC/OTel 重依赖：

```text
  ┌─────────────────────────────────────────────────────────────────────┐
  │                 solum/core (零外部依赖纯标准库锚点 · 36 包)           │
  │  netguard · redact · errors · tenant · coord/v2.8 · vfs (RFC 0169)  │
  └──────────────┬────────────────────────┬─────────────────────────────┘
                 │                        │
     ┌───────────▼───────────┐ ┌──────────▼────────────────────────────┐
     │  纯 Go 专项域模块      │ │  框架与基础设施适配子模块 (按需引入)   │
     │  hdr · pakvfs · pal   │ │  server · gin · grpcutil · pg · redis │
     │  telemetry · rtc · mcp│ │  otel · sandbox · updater · testkit   │
     └───────────┬───────────┘ └──────────┬────────────────────────────┘
                 └────────────┬───────────┘
                              ▼
   下游 15+ Go 仓 (passport / foundary / castra / asset-vault / render-farm /
   agent-arca / orbis-core / soma / forgekit / grand-studio / kalpa / graft-*)
```

- **设计核心权衡**：
  1. **CRP 细粒度多模块隔离**：`solum/core` 严格保持**零第三方依赖**，使 `graft-common`、`castra/fleetctl`、`orbis-core` 等零依赖模块可安全复用基础原语而不被传递依赖污染。
  2. **跨仓全局约定单一实现源**：将 SSRF 防护（`core/netguard`）、多租户 HTTP 上下文（`core/tenant`）、结构化脱敏（`core/redact`）、结构化 API 错误信封（`core/errors`，含 `request_id` 与 `agent_fix_hint`）、坐标系 `v2.8` Go 校验（`core/coord`）与 `RFC 0169 ResourceURI v1`（`core/vfs`）下沉为全生态单一真值源（已在 `PLAN-0435` 收敛落地）。
  3. **开源纯净与跨平台零 CGO**：所有公开模块严禁包含内部私有域名、私网 IP 或业务服务契约，且支持 Linux/macOS/Windows 零 CGO 交叉编译。
- **显式非职责边界（Non-Goals）**：严禁包含任何业务逻辑、具体业务数据库 Schema 或反向引用任意 Layer 1–4 业务仓；严禁引入 `import "C"`；严禁编写服务级 `Dockerfile`。

---

## 2. 核心概念 (Core Concepts)

| 核心概念 | 权威子模块 | 语义与跨仓契约 |
|---|---|---|
| **CRP 多模块边界** | 16 个独立 `go.mod`（无提交根 `go.work`，经 `just test-workspace` 临时 `GOWORK` 联调） | 每个子模块独立打 `<submod>/vX.Y.Z` Tag 发布至私有 Go 模块代理，严格禁止子模块间循环引用、残留 `replace => ../` 或 `core` 反向依赖重模块。 |
| **统一 SSRF 拨号器 (`netguard`)** | `core/netguard` | Dial 时校验解析 IP，永久硬拦截 `0.0.0.0/8`、回环、RFC1918、CGNAT、NAT64/Teredo/6to4 与云元数据地址（`169.254.169.254`/`100.100.100.200`/`fd00:ec2::254`/`metadata.goog`），跨重定向链以 Context 传播外部来源标记防 DNS 绕过，并支持显式 `PinnedLoopbackHostPorts` / `AllowLoopback` / `AllowRFC1918` / `StripAuthOnCrossHostRedirect`。 |
| **统一多租户与错误契约** | `core/tenant` · `core/errors` · `gin` | `core/tenant` 规范 `X-Org-ID` / `X-Workspace-ID` / `X-User-ID`（畸形 `X-Org-ID` 严格 Fail-Closed，只读兼容 `X-Tenant-ID`）；`gin.TenantScopeFromClaims` 将多租户作用域硬绑定至已验签 `authmw.Claims`；`core/errors` + `solum/gin` 自动附带 `request_id` 与 `agent_fix_hint` 且校验错误不回显原始值。 |
| **统一脱敏引擎 (`redact`)** | `core/redact` | 零分配热路径脱敏 JWT、Bearer、API Key、DSN 与私钥（注：`graft-*` 家族在其上扩展 `graft-common/redact` 覆盖 6 大 Graft 凭据族）。 |
| **遥测与高动态图像 (`telemetry` / `hdr`)** | `telemetry/` · `hdr/` | 收编原已归档 `traceboard` 的纯 Go 遥测收集器与 OpenEXR/HDR 诊断原语，零外部依赖直嵌 `render-farm` 等服务进程内。 |
| **坐标与 URI 黄金对齐** | `core/` · `pakvfs/` | 与 Layer 0 `aether` 保持 `coordinate-system-standards v2.8` 及 `RFC 0169 ResourceURI v1` 黄金向量逐项一致。 |

---

## 3. 核心模块 (Core Modules)

| 模块目录 | 依赖层级 | 职责与核心能力 |
|---|:---:|---|
| `core/` | 零三方依赖 | `netguard` SSRF 防护、`tenant` 多租户头、`redact` 脱敏、`errors` 错误模型、`atomicfile`/`httpmw`/`health`/`coord`/`vfs` 等 36 包基础原语 |
| `pal/` | `core`（测试含 `goleak`） | 跨平台 peer-cred IPC（`ipc`）、CoW（`cow`）、硬件探针（`hwprobe`）、系统信息（`sysinfo`）、浏览器（`browser`）与进程组（`proc`） |
| `server/` & `sandbox/` | 轻量核心扩展 | 纯 `net/http` 服务端原语（`authmw`/`config`/`httpserver`/`oidcsso`/`m2m`/`log`）与 Linux `bwrap` / UDS 预热代理沙箱 |
| `updater/` & `testkit/` | 极简系统/测试 | Ed25519+SHA-256 原子升级防回滚（0 三方依赖）与集成测试脚手架（`env`/`jwt`/`httpc`/`assert`/`chaos`/`contract`/`mockbin`） |
| `hdr/` & `pakvfs/` | 轻量纯 Go | 纯 Go HDR/EXR 解析与 `.pak`（`PAK1`）包只读 VFS 零拷贝读取器 |
| `telemetry/` & `otel/` | 观测适配 | 进程内轻量遥测追踪与 OpenTelemetry / Prometheus 指标导出适配 |
| `gin/` & `grpcutil/` | Web/RPC 适配 | 统一 Gin 中间件（鉴权/限流/结构化错误/请求追踪）与 gRPC 拦截器 |
| `pg/` & `redis/` | 存储适配 | PG16 `pgx/v5` 连接池超时注入、`auditpg` 审计日志表写入、Redis 吊销列表与 Fail-Closed 辅助 |
| `mcp/` & `rtc/` | 协议适配 | Streamable HTTP / stdio MCP 传输辅助与 WebRTC 信号中继公共原语 |

---

## 4. 关键约定与工程红线 (Conventions & Invariants)

1. **Google Go 风格与热路径零分配 (`R-OPS-04`)**：全仓遵循 `go 1.27.4`、`golangci-lint` v2（含 `fieldalignment` 内存对齐）、`%w` 错误包装、显式 `context.Context` 传递与 `goleak.VerifyTestMain` 零协程泄漏。
2. **Apache-2.0 开源洁净**：全仓源码、测试与注释严禁出现 `dervgen.com` 内部私有节点 IP、业务表名或明文密钥；禁止将 `replace => ../` 留在正式发版子模块 `go.mod` 中。
3. **版本发布规范 (`R-OPS-02`)**：变更公开 API 后按 `PATCH+1` 为受影响子模块打 `<module>/vX.Y.Z` Tag 并验证私有 Go 模块代理返回 `HTTP/2 200`。
4. **全生态全局约定与零信任安全加固收敛（`PLAN-0435` & `PLAN-0441` + `Wave R` ✅）**：全 16 模块完成 `PATCH+1` 锁步发版（`core/v0.8.4`、`server/v0.5.4`、`gin/v0.4.4`、`sandbox/v0.4.4`、`updater/v0.4.4`、`mcp/v0.4.4`、`pakvfs/v0.4.4`、`pal/v0.5.5`、`pg/v0.4.4`、`redis/v0.4.4`、`grpcutil/v0.3.2`、`otel/v0.4.2`、`rtc/v0.3.1`、`hdr/v0.2.4`、`telemetry/v0.3.4`、`testkit/v0.2.4`），100% 统一收敛 `core/procgroup`、全部 45/45 非零依子包 `goleak` 覆盖与 `SOLUM_INTERNAL_SIBLING_DRIFT` 机械守门。
5. **文档与审查联动**：工程细则见 [`docs/core-handbook.md`](docs/core-handbook.md)，PR 审查必须执行 [`.agents/skills/solum-review/SKILL.md`](.agents/skills/solum-review/SKILL.md)。

```bash
# Tier 1 必跑验证门禁
just fmt-check
just lint
just test
just test-workspace
```
