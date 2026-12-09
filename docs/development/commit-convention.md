# Git 提交信息规范

Nexus 仓库采用简洁、语义清晰、机器易检索的 Conventional Commits 风格，确保 `git log --oneline`、变更日志汇总与子系统审计一眼可读。

## 1. 提交标题格式

```text
<type>(<scope>): <concise imperative summary>
```

（对明显单一领域的 docs / chore 变更，也可省略 `<scope>` 写作 `<type>: <summary>`。）

### 规则约束

1. **`<type>` 必填，全小写**：使用 `feat`、`fix`、`perf`、`refactor`、`ui`、`docs`、`test`、`build`、`ci`、`chore`。
2. **`<scope>` 使用下方标准子系统名（全小写）**：跨两个对等子系统时可用逗号分隔（如 `feat(gui,provider): ...`），避免超过两个作用域或堆叠文件路径。
3. **冒号后留一个空格**，紧接简洁祈使句摘要（英文小写动词开头，末尾**不加句号**）。
4. **标题总长度建议 ≤ 72 字符**（硬上限 80 字符），直述“改动了什么与为什么”，避免 `fix bug` / `update files` 等空泛描述。

---

## 2. 常用 `<scope>` 子系统表

| 作用域 | 负责范围与典型目录 |
| --- | --- |
| `tls` / `quic` | 自研 TLS 1.3、uTLS 指纹、REALITY、ECH、kTLS、QUIC / HTTP/3 传输（`src/net/tls/`、`src/net/quic/`、`src/base/crypto/`） |
| `net-core` / `finalmask` | 通用异步网络框架、嗅探、正交 TCP/UDP 遮罩（`src/net/core/`、`src/net/transport/`、`src/net/sniff/`） |
| `protocol` / `relay` | 代理/VPN 协议状态机、转发运行时、路由执行、策略组与 L3 端点（`src/protocols/`、`src/relay/`、`src/net/rules/`） |
| `dns` / `tun` | DNS/FakeIP 引擎、用户态 TUN、策略路由与 `auto-redirect`（`src/net/dns/`、`src/net/tun/`） |
| `config` / `provider` | KDL 2.0 解析、外部订阅转换与 Workspace v2 同步（`src/app/config/`、`src/app/provider/`） |
| `control` / `tools` | HTTP 控制面、本地 `NEXUS/1` IPC、CLI 子命令（`src/app/control_api/`、`src/app/tools/`） |
| `desktop` / `android` / `apple` / `web` / `gui` | 四端原生客户端与共享设计体系（`desktop/`、`android/`、`apple/`、`web/`） |
| `packaging` / `mcpp` / `ci` / `deps` | 发行包、mcpp 构建配置、CI 流水线与第三方依赖锁定（`packaging/`、`scripts/`、`.github/`、`3rdparty/`） |
| `docs` / `release` / `interop` | 文档、发布准备、跨实现互通与回归测试（`docs/`、`tests/`） |

---

## 3. 正文（Body）规范

简单单点变更可只有标题；涉及行为变更、架构取舍、安全边界或根因修复时，空一行后撰写正文：

- 每行建议换行在 72–80 列内；
- 说明**动机 / 根因（Why）**、**关键变更（What）**与**验证方式（Tests）**；
- 存在破坏性配置或 API 变更时，以 `BREAKING:` 段落标出迁移路径。

---

## 4. 推荐示例

```text
feat(gui,provider): add ML-DSA-65, VLESS Encryption, and FinalMask to Workspace v2
```

```text
fix(control): return 409 restart_required payload on non-reloadable diff

Surface structured restart_reasons from POST /v1/reload and expose
component-level health on GET /v1/health so GUI and CLI clients can
distinguish live swaps from restart-only mutations.
```

```text
test(protocol,interop): add PQ/FinalMask/SBO fuzz regression and live sing-box interop suite
```

```text
docs(release): update support matrix for PQ/FinalMask and add CHANGELOG.md
```

---

## 5. 反面示例（避免）

| 不推荐 | 问题 | 建议改写 |
| --- | --- | --- |
| `fix bug` | 无作用域与有效信息 | `fix(dns): prevent stale FakeIP reuse after flush` |
| `Update README.md and spec.md.` | 仅列文件名且带句号 | `docs(config): document FinalMask and ACME ES384 options` |
| `wip / temp / fix typo again` | 中间草稿未整理 | 合入前整理为语义完整的原子提交 |
