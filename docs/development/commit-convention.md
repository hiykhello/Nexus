# Git 提交信息规范

Nexus 仓库采用统一、克制、机器易检索的子系统前缀提交规范，确保 `git log --oneline` 与变更审计一眼可读。

## 1. 提交标题格式

```text
<module>: <concise imperative summary>
```

### 规则约束

1. **`<module>` 必填，全小写**：使用下方标准子系统前缀表中的单个精确模块名，不加括号，不使用 `feat:` / `fix:` / `chore:` 等泛化类型标签替代模块名。
2. **冒号后留一个空格**，紧接简洁的祈使句摘要（英文小写动词开头，或简洁技术短语；末尾**不加句号**）。
3. **标题总长度建议 ≤ 72 字符**（硬上限 80 字符），直述“改动了什么与为什么”，避免“update files / fix bug / misc changes”等空泛描述。
4. **跨模块提交**：当一次原子变更确需跨越相邻模块时，优先以**主变更所属子系统**作为前缀；仅在两个对等子系统同步变更时使用逗号分隔（如 `config,control: expose display-name on outbound groups`），禁止超过两个前缀或堆叠路径。

---

## 2. 标准子系统前缀表

| 前缀 | 负责范围与典型目录 |
| --- | --- |
| `tls` | 自研 TLS 1.3、uTLS 指纹、REALITY、ECH、kTLS、证书信任缓存与热重载（`src/net/tls/`、`src/base/crypto/`） |
| `quic` | 自研 QUIC 传输、连接迁移、Hysteria 2 / TUIC / HTTP/3 / MASQUE 底层承载（`src/net/quic/`、`src/protocols/vpn/masque/`） |
| `relay` | 代理转发运行时、各入出站协议实现、路由执行引擎、策略组探活与连接复用（`src/relay/`、`src/net/rules/`、`src/net/udp-runtime/`） |
| `dns` | DNS 协议编解码、DoT/DoH/DoQ/DoH3、FakeIP、视图分流、乐观缓存与反向域名映射（`src/net/dns/`、`src/net/dns-shared/`） |
| `tun` | 用户态网络栈、Linux/Darwin/Windows TUN 适配、策略路由、`auto-redirect` 与 `systemd-resolved`（`src/net/tun/`） |
| `config` | KDL 2.0 解析器、语法糖脱糖、多文件合并、热重载边界校验与 Workspace Schema（`src/app/config/`） |
| `provider` | 本地/远程节点提供源同步、订阅格式导入转换（`convert-config`）与工作区同步（`src/app/provider/`、`src/app/tools/provider_*`、`src/app/tools/workspace_*`） |
| `control` | HTTP 控制面（`/v1/*`、`/v1/ws`、`/metrics`、`ssmapi`）、本地 `NEXUS/1` IPC 与嵌入式控制台服务（`src/app/control_api/`、`src/app/tools/control*`、`src/app/tools/proxy_control*`） |
| `tools` | 独立内核 CLI 入口、规则工具、系统服务/系统代理管理与网络诊断子命令（`src/app/tools/`） |
| `desktop` | Linux / Windows 原生桌面客户端（Slint + C++26，`desktop/`） |
| `android` | Android 客户端与 VPN Bridge（Kotlin + Compose，`android/`） |
| `apple` | macOS / iOS 客户端与 Network Extension Bridge（Swift 6 + SwiftUI，`apple/`） |
| `web` | 通用 Web Dashboard 前端（Lit + Vite，`web/`） |
| `packaging` | 多平台发行包脚本、Systemd 单元模板、安装器清单与发布产物构建（`packaging/`、`scripts/`） |
| `ci` | CI 流水线、构建配置、工具链锁定与自动化检查（`.github/`、`mcpp.toml`） |
| `docs` | 架构文档、独立内核参考文档、配置示例、设计规范与 README（`README.md`、`DESIGN.md`、`docs/`） |
| `tests` | 单元测试、集成测试、故障注入、互通与回归套件（`tests/`） |

> 若修改集中在基础支撑库或 L3 端点运行时（如 `src/base/platform/`、`src/base/logging/`、`src/base/state/`、`src/base/encoding/`、`src/relay/endpoints/`），可按实际职责使用 `platform`、`logging`、`state`、`relay` 或归入对应的上层主子系统。

---

## 3. 正文（Body）规范

简单直观的单点变更可以只有标题；涉及行为变更、架构取舍、安全边界或故障根因修复时，空一行后撰写正文：

- 每行建议换行在 72–80 列内。
- 说明 **动机 / 根因（Why）**、**关键设计或边界变化（What）** 以及 **验证方式（Tests）**。
- 避免粘贴大段无裁剪终端日志或复述代码 diff 本身。
- 若存在配置或 API 破坏性变更，在正文以 `BREAKING:` 段落明确标出迁移路径。

---

## 4. 推荐示例

```text
config: add display-name property and child node to outbounds
```

```text
control: return 409 restart_required payload on non-reloadable diff

Surface structured restart_reasons from POST /v1/reload and expose
component-level health on GET /v1/health so GUI and CLI clients can
distinguish live swaps from restart-only mutations.
```

```text
relay: probe io_uring availability at startup with epoll fallback

When NEXUS_IO_BACKEND is unset or set to auto on Linux builds with
io-uring enabled, probe io_uring_setup once and fall back to epoll on
ENOSYS/EPERM/EACCES/EINVAL (such as default Docker seccomp profiles).
```

```text
docs: add standalone core reference guides for CLI, HTTP API, and IPC
```

```text
desktop: isolate runtime and state directories under nexus-desktop
```

---

## 5. 反面示例（避免）

| 不推荐 | 问题 | 建议改写 |
| --- | --- | --- |
| `fix bug` | 无子系统前缀，无有效信息 | `dns: prevent stale FakeIP reuse after flush` |
| `feat(control): add metrics.` | 混用 Conventional Commits 括号风格且带句号 | `control: expose OpenMetrics gauges on /metrics` |
| `Update README.md and spec.md` | 仅列文件名，未说明内容与模块 | `docs: reorganize root README and KDL configuration spec` |
| `wip / temp / fix typo again` | 中间草稿提交未整理 | 提交或合入前 squash 为语义完整的原子提交 |
| `tls,quic,relay,dns,config: big refactor` | 单次提交横跨过多无关模块 | 按子系统边界拆分为多个可独立编译测试的原子提交 |
