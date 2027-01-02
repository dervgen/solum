---
name: solum-review
description: "solum Layer 1 Go 多模块公共底座专属零信任 Review 技能：联动 review-framework、后端安全与数学专项，专检 16 模块 CRP 隔离、零分配对齐、goleak 与开源纯净。"
---

# 🧱 `solum` 专属 Review 技能 (Layer 1 · Go 1.27.5 多模块基础底座)

> **三向 Review 联动**：
> - **继承 Layer 1 总控**：`all-overview/devenv-skills/skills/review-framework/SKILL.md`
> - **绑定 Layer 2A 跨仓专项**：`review-backend-and-security` · `review-math-and-coord`（改 `core/coord` 或 `hdr` 时）· `review-cross-repo-integration`
> - **必读本仓核心手册**：[`docs/core-handbook.md`](../../../docs/core-handbook.md)

---

## 1. 上下游跨仓互调路由表

`solum` 处于 **Layer 1 根底座（无 DervGen 上游代码依赖；数学/坐标系契约对齐 `aether`）**，支撑全生态 17 个活跃 Go 消费仓。变更以下模块时必联邻居 `<repo>-review`：

| 本仓变更触发面 | 必联邻居 `<repo>-review` 技能 | 联合核查契约 |
|---|---|---|
| `core/coord` · `hdr/` | `aether-review` · `render-farm-review` · `kalpa-review` | 14 预设坐标系黄金向量与 EXR/FLIP/SSIM 口径一致 |
| `core/{authcontract,envelope,netguard,redact}` · `server/` | `passport-review` · `foundary-review` · `castra-review` · `asset-vault-review` · `agent-arca-review` · `graft-common-review` | OAuth/JWT/SSRF/脱敏/Castra Vault 信封零破坏 |
| `mcp/` · `sandbox/` · `pal/` | `castra-review` · `forgekit-review` · `grand-studio-review` · `graft-server-review` · `graft-client-review` | Streamable HTTP MCP 协议、bwrap 沙箱与进程组清理 |
| `pg/` · `redis/` · `telemetry/` · `testkit/` | `integration-test-review` · `passport-review` · `asset-vault-review` · `render-farm-review` · `soma-review` | PG16 迁移锁、OTLP JSON/SSE 与零 Stub E2E 夹具 |

---

## 2. 本仓专属深度 Review 检查清单

### P0 · 硬阻断项
1. **破坏 16 模块 CRP 物理隔离**：`core`/`hdr`/`telemetry` 出现任何三方 `require`；`updater` 引入 `core` 以外依赖；`redis` 引入 `server`/`jwt`；`server`/`mcp` 引入 `gin`/`webrtc`；`sandbox` 引入 Docker/Moby；提交含 `replace => ../` 的 `go.mod` 或根 `go.work`。
2. **开源污染与安全失守**：泄露公司内网域名、Tailscale 节点 IP（`100.64.x.y`）或私有凭据；`netguard` 漏阻断云元数据/DNS Rebinding/外部重定向链；`authmw` `RequireAudience` 未 Fail-Closed；`gin` `POST /callback` 缺少跨源 CSRF 与体量上限；`hdr` `FrameCache` 未在命中前鉴权或 EXR/NaN 阈值未 Fail-Closed；`telemetry` HTTP 读/写跨租户越权；`updater` 缺失 Ed25519/SHA-256、TOCTOU 复检、防回滚 `Seq` 或重启后崩溃回滚闭环；`pakvfs` zstd 未受限流式解压。
3. **竞态、泄漏与全兄弟锁步**：`go test -race` 失败；12 个非零依模块任一子包漏加 `goleak.VerifyTestMain(m)` 或后台循环未监听 `ctx.Done()`；内部子模块出现 `SOLUM_INTERNAL_CORE_DRIFT` 或 `SOLUM_INTERNAL_SIBLING_DRIFT`（如 `gin -> server`、`testkit -> sandbox` 滞后）。

### P1 · 契约与一致性项
1. **禁令库与对齐退化**：引入 `depguard` 禁用库（`cloudbase`/`automaxprocs`/`lib/pq`/`viper`/`zap`/`gorm`）；非测试结构体违反 `fieldalignment`；遮蔽内置标识符；丢弃类型断言或 `_` 错误。
2. **坐标系/线协议漂移**：`core/coord` 偏离 `coordinate_system_contract.v2.json`；修改公开签名后未评估 17 个下游消费仓与私有 Go 模块代理发版栅栏。

### P2 · 工程卫生项
1. **格式化与漏洞检查**：`gofmt -s` / `gofumpt` / `golangci-lint` v2 零告警；`govulncheck` 无高危漏洞。

---

## 3. 反假绿陷阱与必跑 Tier 1 门禁

- **本仓高频假绿陷阱**：只跑单模块 `go test` 未跑 `just test-workspace` 漏掉跨子模块接口破坏；未带 `-race` 掩盖并发竞态；用 `replace => ../` 临时跑通后误提交入库。
- **必跑命令**：
```bash
just fmt-check
just lint
just test
just test-workspace
# 在 all-overview 联合校验 CRP 边界：
python3 ../all-overview/scripts/audit_solum_boundaries.py --workspace-root .. --strict
```
