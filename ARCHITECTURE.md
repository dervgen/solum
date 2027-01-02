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
  │                 solum/core (零外部依赖纯标准库锚点)                  │
  │  netguard (SSRF) · redact · apierr · coord/v2.8 · uri (RFC 0169)    │
  └──────────────┬────────────────────────┬─────────────────────────────┘
                 │                        │
     ┌───────────▼───────────┐ ┌──────────▼────────────────────────────┐
     │  纯 Go 专项域模块      │ │  框架与基础设施适配子模块 (按需引入)   │
     │  hdr · pakvfs · pal   │ │  gin · grpcutil · pg · redis · otel   │
     │  telemetry · rtc · mcp│ │  s3 · auth · auditpg                  │
     └───────────┬───────────┘ └──────────┬────────────────────────────┘
                 └────────────┬───────────┘
                              ▼
   下游 15+ Go 仓 (passport / foundary / castra / asset-vault / render-farm /
   agent-arca / orbis-core / soma / forgekit / grand-studio / kalpa / graft-*)
```

- **设计核心权衡**：
  1. **CRP 细粒度多模块隔离**：`solum/core` 严格保持**零第三方依赖**，使 `graft-common`、`castra/fleetctl`、`orbis-core` 等零依赖模块可安全复用基础原语而不被传递依赖污染。
  2. **跨仓全局约定单一实现源**：将 SSRF 防护（`core/netguard`）、结构化脱敏（`core/redact`）、结构化 API 错误信封（`core/apierr`）、坐标系 `v2.8` Go 校验与 `RFC 0169 ResourceURI v1` 下沉为全生态单一真值源（见 `PLAN-0435` 收敛路线）。
  3. **开源纯净与跨平台零 CGO**：所有公开模块严禁包含内部私有域名、私网 IP 或业务服务契约，且支持 Linux/macOS/Windows 零 CGO 交叉编译。
- **显式非职责边界（Non-Goals）**：严禁包含任何业务逻辑、具体业务数据库 Schema 或反向引用任意 Layer 1–4 业务仓；严禁引入 `import "C"`；严禁编写服务级 `Dockerfile`。

---

## 2. 核心概念 (Core Concepts)

| 核心概念 | 权威子模块 | 语义与跨仓契约 |
|---|---|---|
| **CRP 多模块边界** | 根 `go.work` + 16 个独立 `go.mod` | 每个子模块独立打 `<submod>/vX.Y.Z` Tag 发布至 `goproxy.dervgen.com`，严格禁止子模块间循环引用或 `core` 反向依赖重模块。 |
| **统一 SSRF 拨号器 (`netguard`)** | `core/netguard` | Dial 时校验解析 IP，永久硬拦截回环、RFC1918、CGNAT、NAT64 与云元数据地址（`169.254.169.254`/`100.100.100.200`/`fd00:ec2::254`/`metadata.goog`）。 |
| **统一脱敏引擎 (`redact`)** | `core/redact` | 零分配热路径脱敏 JWT、Bearer、API Key、DSN 与私钥（注：`graft-*` 家族在其上扩展 `graft-common/redact` 覆盖 6 大 Graft 凭据族）。 |
| **遥测与高动态图像 (`telemetry` / `hdr`)** | `telemetry/` · `hdr/` | 收编原已归档 `traceboard` 的纯 Go 遥测收集器与 OpenEXR/HDR 诊断原语，零外部依赖直嵌 `render-farm` 等服务进程内。 |
| **坐标与 URI 黄金对齐** | `core/` · `pakvfs/` | 与 Layer 0 `aether` 保持 `coordinate-system-standards v2.8` 及 `RFC 0169 ResourceURI v1` 黄金向量逐项一致。 |

---

## 3. 核心模块 (Core Modules)

| 模块目录 | 依赖层级 | 职责与核心能力 |
|---|:---:|---|
| `core/` | 零三方依赖 | `netguard` SSRF 防护、`redact` 脱敏、`apierr` 错误模型、配置/时间/重试、坐标系与 URI 基础原语 |
| `pal/` | 零三方依赖 | 跨平台原子文件落盘（`atomicfile`）、文件锁（`flock`）与进程/信号生命周期封装 |
| `hdr/` & `pakvfs/` | 轻量纯 Go | 纯 Go HDR/EXR 解析与 `.flpk` 包只读 VFS 零拷贝读取器 |
| `telemetry/` & `otel/` | 观测适配 | 进程内轻量遥测追踪与 OpenTelemetry / Prometheus 指标导出适配 |
| `gin/` & `grpcutil/` | Web/RPC 适配 | 统一 Gin 中间件（鉴权/限流/结构化错误/请求追踪）与 gRPC 拦截器 |
| `pg/` & `redis/` | 存储适配 | PG16 `pgx/v5` 连接池超时注入、`auditpg` 审计日志表写入、Redis 吊销列表与 Fail-Closed 辅助 |
| `mcp/` & `rtc/` | 协议适配 | Streamable HTTP / stdio MCP 传输辅助与 WebRTC 信号中继公共原语 |

---

## 4. 关键约定与工程红线 (Conventions & Invariants)

1. **Google Go 风格与热路径零分配 (`R-OPS-04`)**：全仓遵循 `go 1.27.4`、`golangci-lint` v2（含 `fieldalignment` 内存对齐）、`%w` 错误包装、显式 `context.Context` 传递与 `goleak.VerifyTestMain` 零协程泄漏。
2. **Apache-2.0 开源洁净**：全仓源码、测试与注释严禁出现 `dervgen.com` 内部私有节点 IP、业务表名或明文密钥；禁止将 `replace => ../` 留在正式发版子模块 `go.mod` 中。
3. **版本发布规范 (`R-OPS-02`)**：变更公开 API 后按 `PATCH+1` 为受影响子模块打 `<module>/vX.Y.Z` Tag 并验证 `goproxy.dervgen.com` `HTTP/2 200`。
4. **已知跨仓待收敛项（`PLAN-0435`）**：全生态已有 7 个 Go 仓接入 `solum/core/netguard`，仍有 6 仓保留手写 SSRF（`GCC-01`）及多租户头/错误信封/日志脱敏碎片化（`GCC-02..05`），将在 `PLAN-0435` `PR-435-01` 中于本仓补齐 `core/tenant`、pinned-loopback `netguard` 与默认脱敏中间件。
5. **文档与审查联动**：工程细则见 [`docs/core-handbook.md`](docs/core-handbook.md)，PR 审查必须执行 [`.agents/skills/solum-review/SKILL.md`](.agents/skills/solum-review/SKILL.md)。

```bash
# Tier 1 必跑验证门禁
just fmt-check
just lint
just test
just test-workspace
```
