# Nexus HTTP 控制面与 `/metrics` 参考

本文档为 Nexus 独立内核 HTTP/1.1 控制面（`/v1/*`、`/v1/ws`）、OpenMetrics 指标端点（`/metrics`）、可选 Shadowsocks 多用户管理接口（`/ssmapi/*`）与内置嵌入式 Web 控制台（`dashboard-root`）的权威协议参考。所有路由、字段名、JSON 类型与 HTTP 状态码均以 `src/control_api/` 当前源码为准。

> **相关参考**：[KDL 2.0 配置参考](../configuration/spec.md) · [CLI 参考](cli.md) · [本地 IPC (`NEXUS/1`) 参考](ipc.md) · [控制面架构与安全边界](../architecture/control-api.md)

## 目录

- [1. 启用方式与编译特性](#1-启用方式与编译特性)
- [2. 鉴权、CORS、限额与错误格式](#2-鉴权cors限额与错误格式)
- [3. 端点总览](#3-端点总览)
- [4. 健康检查、状态与异步操作](#4-健康检查状态与异步操作)
- [5. 模式、策略组与出站探活](#5-模式策略组与出站探活)
- [6. 路由规则与实时 DNS 查询](#6-路由规则与实时-dns-查询)
- [7. 活动连接与日志流](#7-活动连接与日志流)
- [8. 热重载、缓存与网络事件](#8-热重载缓存与网络事件)
- [9. 多路复用 WebSocket (`GET /v1/ws`)](#9-多路复用-websocket-get-v1ws)
- [10. OpenMetrics 指标 (`GET /metrics`)](#10-openmetrics-指标-get-metrics)
- [11. Shadowsocks 多用户管理 (`ssmapi`)](#11-shadowsocks-多用户管理-ssmapi)
- [12. 内置与自定义 Web 控制台 (`dashboard-root`)](#12-内置与自定义-web-控制台-dashboard-root)

---

## 1. 启用方式与编译特性

HTTP 控制面默认关闭，需在主配置顶层 `control` 节点显式启用，且二进制需包含对应编译特性：

| 功能 | 所需编译特性 | 配置字段 |
| --- | --- | --- |
| `/v1/*` JSON / SSE / `/v1/ws` | `control-http-json`（被 `control-http` 隐含） | `control http-listen="127.0.0.1:9090"` |
| 内置 / 自定义 Web 控制台 | `control-http` | 显式设置 `dashboard-root="embedded"` 或绝对目录路径（省略时不托管 Web UI） |
| `/metrics` OpenMetrics 1.0.0 | `metrics-openmetrics` | `metrics=#true` |
| `/ssmapi/*` SS-2022 用户管理 | `ssmapi` | `services { ssmapi enabled=#true prefix="/ssmapi" }` |

最小配置示例：

```kdl
control socket="/run/nexus/control.sock" \
        http-listen="127.0.0.1:9090" \
        bearer-token-file="/etc/nexus/control.token" \
        metrics=#true \
        dashboard-root="embedded" {
    cors-allow-origin "http://127.0.0.1:5173"
}
```

---

## 2. 鉴权、CORS、限额与错误格式

### 鉴权模型

- **Bearer 令牌文件**：`bearer-token-file` 读取受限私有文件（自动剔除末尾单个 `\n`），有效长度为 **`16..512` 字节**。
- **回环 vs 非回环绑定**：绑定到非回环地址（如 `0.0.0.0:9090` 或局域网 IP）时，配置加载阶段**强制要求**配置 `bearer-token-file`；仅在回环地址（`127.0.0.1` / `::1`）允许省略令牌（建议生产仍配置令牌）。
- **常量时间校验**：所有 `/v1/*`、`/metrics`、`/ssmapi/*` 请求通过 `Authorization: Bearer <token>` 请求头鉴权，内部使用常量时间比较防止时序侧信道。
- **严禁 URL 传参携带令牌**：任何在查询字符串中携带 `?token=` 的 HTTP 请求直接返回 `401 Unauthorized`；`/v1/ws` 握手请求携带 `?token=` 或 `?secret=` 直接返回 `400 Bad Request`。

### CORS 预检与响应头

- 通过 `cors-allow-origin` 显式配置精确的 `scheme://host[:port]` 白名单（也支持 `"*"` 通配，生产不推荐）。
- 当配置了白名单且客户端发送 `OPTIONS` 预检请求时：
  - `Origin` 匹配白名单：返回 `204 No Content`，附带 `Access-Control-Allow-Origin`、`Vary: Origin`、`Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS`、`Access-Control-Allow-Headers: Authorization, Content-Type`、`Access-Control-Max-Age: 600`。
  - `Origin` 不在白名单：返回 `403 Forbidden`（`error.code = "cors-origin-denied"`）。

### 服务端资源硬限额

| 限制项 | 数值 | 超限行为 |
| --- | --- | --- |
| 最大并发 HTTP/SSE 连接数 | `16` | 超出暂不 accept，等待空闲槽位 |
| 最大并发 WebSocket 连接数 | `16` | 返回 `503 Service Unavailable` |
| 单次 HTTP 请求总大小（头+体） | `8192` 字节（8 KiB） | `413 Payload Too Large`（`request-too-large`） |
| 单次 HTTP 请求体 `Content-Length` | `4096` 字节（4 KiB） | `413 Payload Too Large`（`body-too-large`） |
| 普通 HTTP 请求空闲超时 | `2s` | 服务端关闭连接并计入 `expired_requests` |
| SSE 心跳保活 / 写阻塞超时 | `15s` / `30s` | 超时断开 |
| 活动连接列表单次快照上限 | `1024` 条 | 截断至前 1024 条活跃连接 |

### 统一错误响应格式

所有 JSON API 响应默认携带 `Content-Type: application/json` 与 `Cache-Control: no-store`。标准错误形态为：

```json
{"error":{"code":"unknown-group","message":"unknown-group"}}
```

---

## 3. 端点总览

| 方法与路径 | 说明 | 流式 / 异步 |
| --- | --- | --- |
| `GET /v1/health` | 组件级健康状态（`listeners` / `dns` / `tun`）与 `restart_required` 标志 | 同步 |
| `GET /v1/status` | 进程实例、工作线程、监听器数、累计上下行字节与活动会话汇总 | 支持 `?stream=1` SSE |
| `GET /v1/operations/{id}` | 查询异步操作（如 `reload`）状态、`control_generation` 与 `restart_reasons` | 同步 |
| `GET /v1/mode` / `PUT /v1/mode` | 读取或切换全局路由模式（`rule` / `global` / `direct`）及全局出站 | 同步 |
| `GET /v1/groups` / `GET /v1/outbounds` | 列出所有策略组及其成员状态、延迟与 `display_name`（二者为完全等价别名） | 同步 |
| `PUT /v1/groups/{tag}` | 切换策略组选中成员，或恢复自动策略组优选（`{"auto":true}` / `{"member":"--auto"}`） | 同步 |
| `POST /v1/groups/{tag}/probe` | 触发策略组全成员异步健康探测 | `202 Accepted` |
| `POST /v1/outbounds/{tag}/probe` | 对单个具名出站发起实时探测并返回延迟与状态码 | 延迟等待返回 `200` |
| `GET /v1/rules` | 按配置顺序返回当前生效路由规则摘要（含 `target_display_name`） | 同步 |
| `GET /v1/dns/query` | 经由内核 DNS 引擎执行实时域名解析查询 | 延迟等待返回 `200` |
| `GET /v1/connections` | 列出当前活动连接快照（含 `outbound_display_name`、进程路径与 UID） | 支持 `?stream=1` SSE |
| `GET /v1/connections/{id}` | 查询单个活动连接详情 | 同步 |
| `DELETE /v1/connections` | 关闭全部允许关闭的活动连接 | 同步 |
| `DELETE /v1/connections/{id}` | 关闭指定 ID 的活动连接 | 同步 |
| `GET /v1/logs` | 读取常驻内存环形日志缓冲（增量游标与多维过滤） | 支持 `?stream=1` SSE |
| `POST /v1/log-level` | 动态调整全局或单模块日志级别 | 同步 |
| `GET /v1/diagnostics` | 返回控制面鉴权统计、超时与活跃连接数诊断 | 同步 |
| `GET /v1/events` | 按游标拉取控制面操作与选择变更审计事件 | 同步 |
| `POST /v1/reload` | 触发既有主配置热重载；需重启边界变更时返回 `409 Conflict` 详细契约 | `200` / `202` / `409` |
| `POST /v1/cache/fakeip/flush` | 清空运行中的 FakeIP 映射表 | 同步 |
| `POST /v1/state/clear-cache` | 清理 `all` / `dns` / `rulesets` / `fakeip` 缓存 | 同步 |
| `POST /v1/network-change` | 通知宿主网络环境切换 | 同步 |
| `GET /v1/ws` | 多路复用 RFC 6455 WebSocket（`logs` / `connections` / `metrics`） | 双向长连接 |
| `GET /metrics` | OpenMetrics 1.0.0 文本指标 | 同步 |
| `/ssmapi/*`（可配置前缀） | 可选 Shadowsocks 2022 多用户与流量计量管理接口 | 同步 |

---

## 4. 健康检查、状态与异步操作

### `GET /v1/health`

返回组件级健康探针结果。当 `listeners`、`dns`、`tun` 三个组件的 `healthy` 全为 `true` 时返回 **`200 OK`**（`status: "ok"`）；任一组件异常时返回 **`503 Service Unavailable`**（`status: "degraded"`）。

```json
{
  "status": "ok",
  "instance": "9f3a2c1e8b4d7012",
  "restart_required": false,
  "restart_reasons": [],
  "components": {
    "listeners": {"state": "running", "healthy": true, "count": 2},
    "dns": {"state": "running", "healthy": true, "count": 1},
    "tun": {"state": "disabled", "healthy": true, "count": 0}
  }
}
```

组件对象字段：`state`（字符串）、`healthy`（布尔）、`count`（整数）、可选 `detail`（非空时出现）。

### `GET /v1/status`

返回运行期全局聚合快照。注意 `control_generation`、`upload_bytes_total`、`download_bytes_total` 为 **十进制字符串**（避免 JavaScript 53 位整型精度丢失）。

```json
{
  "instance": "9f3a2c1e8b4d7012",
  "state": "running",
  "workers": 4,
  "listeners": 2,
  "control_generation": "7",
  "active_sessions": 14,
  "upload_bytes_total": "1048576",
  "download_bytes_total": "18874368",
  "restart_required": false,
  "restart_reasons": [],
  "components": {
    "listeners": {"state": "running", "healthy": true, "count": 2},
    "dns": {"state": "running", "healthy": true, "count": 1},
    "tun": {"state": "disabled", "healthy": true, "count": 0}
  }
}
```

- **SSE 实时流**：`GET /v1/status?stream=1&interval_ms=1000`（`stream=1` 或 `stream=true`；`interval_ms` 范围 `200..10000`），持续推送 `event: status\ndata: <JSON>\n\n`。

### `GET /v1/operations/{id}`

查询由 `POST /v1/reload` 等异步控制操作返回的操作记录（最近保留 64 条）。

```json
{
  "id": 3,
  "action": "reload",
  "state": "succeeded",
  "control_generation": "8",
  "restart_required": false,
  "restart_reasons": []
}
```

- `state` 取值：`pending`、`succeeded`、`failed`、`restart_required`。
- 若操作失败，附带 `"reason": "..."`。
- 错误码：`400 invalid-id`、`404 unknown-operation`。

---

## 5. 模式、策略组与出站探活

### `GET /v1/mode` 与 `PUT /v1/mode`

读取或切换运行期全局路由模式。

- **GET 响应（`200 OK`）**：

```json
{
  "mode": "rule",
  "outbound": "proxy-auto",
  "outbound_display_name": "自动优选"
}
```

> `outbound_display_name` 仅在对应出站/策略组配置了 `display-name` 时输出。

- **PUT 请求体**：`{"mode": "rule" | "global" | "direct", "outbound": "<可选出站标签>"}`
- **状态码**：`200 OK`（返回更新后的模式对象）、`400 invalid-body` / `invalid-mode`、`404 unknown-outbound`、`409 Conflict`。

```sh
curl -sS -X PUT http://127.0.0.1:9090/v1/mode \
  -H "Authorization: Bearer $(cat /etc/nexus/control.token)" \
  -H "Content-Type: application/json" \
  -d '{"mode":"global","outbound":"hk-01"}'
```

### `GET /v1/groups` 与 `GET /v1/outbounds`

两者为完全等价的路由别名，返回所有策略组、当前选中项、手动覆盖状态、每个成员的健康度与探活延迟，**绝不返回任何节点密钥、UUID 或密码**。

```json
{
  "groups": [
    {
      "name": "proxy-auto",
      "mode": "url-test",
      "selected": "hk-01",
      "override": false,
      "display_name": "香港自动",
      "selected_display_name": "香港 01 · BGP",
      "members": [
        {
          "name": "hk-01",
          "state": "up",
          "display_name": "香港 01 · BGP",
          "latency_ms": 28,
          "ewma_ms": 31,
          "last_status": 204
        },
        {
          "name": "hk-02",
          "state": "down",
          "display_name": "香港 02 · 备用",
          "breaker_open": true
        }
      ]
    }
  ]
}
```

可选字段仅在有值时出现：`display_name`、`selected_display_name`、成员 `display_name`、`latency_ms`、`ewma_ms`、`last_status`、`breaker_open`（仅熔断器打开时输出 `true`）。

### `PUT /v1/groups/{tag}`

切换指定策略组的当前选中成员（`{tag}` 执行一次严格 URL 解码，禁止 `%2F` / `/` 与 NUL）。

- 手动指定成员：`{"member": "hk-02"}`
- 清除自动组手动覆盖、恢复自动优选：`{"auto": true}` 或 `{"member": "--auto"}`（不可同时传 `"auto": true` 与非 `"--auto"` 的 `"member"`）

**响应（`200 OK`）**：

```json
{
  "group": "proxy-auto",
  "selected": "hk-02",
  "result": "selected=hk-02 control-generation=9\n"
}
```

错误码：`400 invalid-group` / `invalid-body`、`404 unknown-group`、`409 Conflict`（例如成员不存在或状态持久化异常）。

### `POST /v1/groups/{tag}/probe`

异步触发指定自动策略组（`url-test` / `fallback` / `load-balance`）的全成员健康探活。

- **响应（`202 Accepted`）**：`{"group":"proxy-auto","probe":"triggered"}`
- 错误码：`400 invalid-group`、`404 unknown-group`、`409 Conflict`。

### `POST /v1/outbounds/{tag}/probe`

对单个具名出站发起实时连通性与延迟探活。请求体为空或可选 JSON 对象：

```json
{
  "url": "https://www.gstatic.com/generate_204",
  "timeout_ms": 5000,
  "mode": "http"
}
```

- `mode` 可选 `"http"`（默认）或 `"h2-ping"`。
- 服务器异步执行探活并在同一 HTTP 连接上轮询等待完成后返回 **`200 OK`**（含 `outbound`、`resolved_outbound`、`state` (`"up"`/`"down"`)、`latency_ms`（数值或 `null`）、可选 `status_code`、`url`）。
- 错误码：`400`（参数非法）、`404`（出站不存在）、`409`（探测不可用）、`429`（探测队列已满）。

---

## 6. 路由规则与实时 DNS 查询

### `GET /v1/rules`

按主配置中的实际求值顺序返回已加载路由规则的公开摘要。

```json
{
  "rules": [
    {
      "index": 1,
      "type": "rule-set",
      "action": "route",
      "target": "proxy-auto",
      "summary": "rule-set=gfw",
      "target_display_name": "香港自动"
    }
  ]
}
```

### `GET /v1/dns/query`

通过运行中的内核 DNS 路由引擎（或指定命名 DNS 服务器）发起实时解析，便于排障与可视化面板诊断。

- **查询参数**：
  - `name`（必填）：合法域名（`1..253` 字节，允许末尾 `.`）。
  - `type`（可选，默认 `A`）：支持 `A`、`NS`、`CNAME`、`SOA`、`PTR`、`MX`、`TXT`、`AAAA`、`SRV`、`SVCB`、`HTTPS`、`CAA` 或十进制数字类型（`1..65535`，排除 OPT `41`）。
  - `server`（可选）：显式指定 `dns.servers` 中的具名服务器标签；省略则走完整 DNS 路由规则。
- **响应（`200 OK`）**：

```json
{
  "name": "example.com",
  "type": "A",
  "rcode": 0,
  "rcode_name": "NOERROR",
  "ttl": 300,
  "elapsed_ms": 14,
  "answers": [
    {"name": "example.com", "type": "A", "ttl": 300, "data": "93.184.216.34"}
  ]
}
```

- 错误码：`400 invalid-name` / `invalid-qtype` / `invalid-server`、`404 unknown-server`、`429 dns-query-busy`、`504 dns-timeout`、`409 dns-unavailable`（最长等待上限 12 秒）。

---

## 7. 活动连接与日志流

### `GET /v1/connections` 与 `GET /v1/connections/{id}`

返回当前活动连接列表（最多 1024 条）或指定数字 ID 的单条连接详情。支持 `GET /v1/connections?stream=1&interval_ms=1000` SSE 实时流（`event: connections`）。

单条连接对象结构：

```json
{
  "id": "42",
  "listener": 0,
  "protocol": "tcp",
  "path": "vless",
  "destination_port": 443,
  "upload_bytes": "2048",
  "download_bytes": "65536",
  "duration_ms": 4820,
  "can_close": true,
  "inbound": "mixed-in",
  "source": "127.0.0.1:51432",
  "target": "api.example.com:443",
  "outbound": "hk-01",
  "outbound_display_name": "香港 01 · BGP",
  "route_mode": "rule",
  "route_rule": "2",
  "process_path": "/usr/bin/curl",
  "source_uid": 1000
}
```

> `id`、`upload_bytes`、`download_bytes` 均为字符串。`inbound`、`source`、`target`、`outbound`、`outbound_display_name`、`route_mode`、`route_rule`、`process_path`、`source_uid` 仅在对应连接上下文具备该信息时出现。

### `DELETE /v1/connections` 与 `DELETE /v1/connections/{id}`

- `DELETE /v1/connections`：关闭所有标记 `can_close: true` 的活动连接，返回 `{"closed": 12}`。
- `DELETE /v1/connections/{id}`：关闭单个连接，返回 `{"id": "42", "closed": true}`；错误码 `400 invalid-id`、`404 unknown-connection`、`409 Conflict`。

### `GET /v1/logs`

读取常驻内存环形日志缓冲（`log { ring-capacity ... }`）。

- **查询参数**（均可省略）：
  - `since=<seq>`：仅返回序号大于 `since` 的增量条目。
  - `level=<trace|debug|info|warn|error|fatal|off>`：最低日志级别过滤。
  - `domain=<core|net|tls|quic|dns|route|tun|proxy|control|state>`：模块域过滤。
  - `search=<substr>`：消息子串过滤。
  - `limit=<1..2048>`：单次返回最大条数。
  - `stream=1`（或 `stream=true`）：切换为 SSE 实时流，逐条推送 `event: log\ndata: <单条 entry JSON>\n\n` 并自动推进服务端游标。

**快照响应（`200 OK`）**：

```json
{
  "latest_seq": 108,
  "evicted": 0,
  "entries": [
    {
      "seq": 108,
      "timestamp_ns": 1796102400123456789,
      "level": "info",
      "domain": "route",
      "event": 0,
      "session": 42,
      "message": "route decision outbound=hk-01"
    }
  ]
}
```

### `POST /v1/log-level`

在线动态调整全局或单模块日志级别（重启前有效）。

- **请求体**：`{"domain": "global", "level": "debug"}`（`domain` 省略时默认为 `"global"`；单域可选 `core` / `net` / `tls` / `quic` / `dns` / `route` / `tun` / `proxy` / `control` / `state`）。
- **响应（`200 OK`）**：`{"domain": "global", "level": "debug"}`。

---

## 8. 热重载、缓存与网络事件

### `POST /v1/reload`

重新加载启动时指定的主配置文件或配置目录（**不接收**请求体中的任意路径或远程 URL，防止路径注入）。

- **异步排队（`202 Accepted`）或立即完成（`200 OK`）**：

```json
{
  "state": "pending",
  "operation_id": 4,
  "restart_required": false,
  "restart_reasons": [],
  "detail": "id=4 state=pending\n"
}
```

- **触及不可热重载边界（`409 Conflict`）**：
  当新配置改动了需要重启进程的字段（如 `workers`、`control`、`state`、`tun` 设备参数等，完整矩阵见 [KDL 2.0 配置参考 §13](../configuration/spec.md#13-热重载与重启边界矩阵)），内核保留旧运行时不受影响，并返回明确的结构化契约（同时在 `/v1/health` 与 `/v1/status` 中反映 `restart_required: true`）：

```json
{
  "state": "restart_required",
  "operation_id": 5,
  "restart_required": true,
  "restart_reasons": ["workers", "tun"],
  "detail": "id=5 state=restart-required restart-required=1 restart-reasons=workers,tun\n"
}
```

> 若当前运行模式完全不支持热重载，则返回 `409 Conflict`：`{"error":{"code":"reload-unavailable","message":"reload-unavailable"},"restart_required":true,"restart_reasons":["listeners"]}`；若已有重载任务在途，则返回 `409 Conflict`（`error.code = "reload-busy"`）。

### `GET /v1/diagnostics` 与 `GET /v1/events`

- `GET /v1/diagnostics` 返回：
  ```json
  {
    "instance": "9f3a2c1e8b4d7012",
    "control_generation": "8",
    "authorized_requests": 124,
    "unauthorized_requests": 0,
    "expired_requests": 0,
    "reply_failed": 0,
    "listeners": 2,
    "active_connections": 14
  }
  ```
- `GET /v1/events?cursor=0` 返回最近 128 条操作与策略组选择事件（单次最多 32 条）：
  ```json
  {
    "instance": "9f3a2c1e8b4d7012",
    "next": 6,
    "latest": 6,
    "gap": false,
    "events": [
      {"id": 5, "event": "reload-succeeded", "control_generation": 8, "operation": 4}
    ]
  }
  ```

### `POST /v1/cache/fakeip/flush`

立即清空运行中的 FakeIP 映射表。响应（`200 OK`）：`{"flushed": 42, "fakeip": true}`；未启用 FakeIP 时返回 `409 Conflict`（`fakeip-unavailable`）。

### `POST /v1/state/clear-cache`

清理运行中与持久化缓存。可通过查询参数 `?scope=<target>` 或请求体 `{"target": "<target>"}` 指定范围（`scope` 优先于请求体；均省略时默认 `"all"`）。

- 允许值：`all`、`dns`、`rulesets`、`fakeip`。
- 响应（`200 OK`）：`{"target": "dns", "cleared": true, "detail": "..."}`。

### `POST /v1/network-change`

通知内核宿主网络接口或默认路由发生变化，触发底层探活与网络状态刷新。请求体可选 `{"generation": "<string>"}`；响应（`200 OK`）：`{"accepted": true, "detail": "..."}`。

---

## 9. 多路复用 WebSocket (`GET /v1/ws`)

单 TCP 连接多路复用日志、连接与实时状态流，供桌面端、移动端与 Web 控制台使用，与 SSE 端点完全共存。

### 握手与安全校验

1. 标准 RFC 6455 Upgrade：`GET /v1/ws`，携带 `Upgrade: websocket`、`Connection: Upgrade`、`Sec-WebSocket-Version: 13` 与 16 字节 Base64 `Sec-WebSocket-Key`。
2. **禁止 URL 令牌**：包含 `?token=` 或 `?secret=` 一律返回 `400 Bad Request`。
3. **CSWSH `Origin` 防护**：仅允许无 `Origin`（原生客户端）、回环来源（`http(s)://127.0.0.1*` / `localhost` / `[::1]`）或已显式配置在 `cors-allow-origin` 中的来源；其他浏览器来源返回 `403 Forbidden`。
4. **双路径鉴权**：
   - **原生客户端**：在 HTTP Upgrade 请求头携带 `Authorization: Bearer <token>`；令牌错误在升级前直接返回 `401 Unauthorized`。
   - **浏览器客户端**：若服务端启用 Bearer 鉴权且升级请求未携带 `Authorization` 头，完成 `101 Switching Protocols` 后进入 `pending_auth` 状态（**5 秒超时**）；客户端首条文本帧**必须**为 `{"type":"auth","token":"<token>"}`。校验失败、超时或收到非 `auth` 帧将发送 Close `4401` 并断开。

### 帧限制与心跳

- 客户端上行帧必须设置 `MASK = 1`（RFC 6455 §5.1）。
- 单帧最大入站载荷：**`64 KiB`**（超限返回 Close `1009`）；下行发送缓冲区上限：**`512 KiB`**。
- 服务端每 `20s` 发送 WebSocket Ping，空闲超时 `60s`。

### JSON 消息协议

| 方向 | 帧内容 | 说明 |
| --- | --- | --- |
| Client → Server | `{"type":"auth","token":"<token>"}` | 浏览器首帧鉴权（仅 `pending_auth` 阶段） |
| Client → Server | `{"type":"subscribe","channels":["logs","connections","metrics"],"since":0,"interval_ms":1000}` | 订阅一个或多个频道，可指定日志起始游标 `since` 与推送间隔 `interval_ms` |
| Client → Server | `{"type":"unsubscribe","channels":["logs"]}` | 动态退订指定频道 |
| Client → Server | `{"type":"ping"}` | 应用层心跳 |
| Server → Client | `{"type":"auth_ok"}` | 首帧鉴权通过 |
| Server → Client | `{"type":"subscribed","channels":["logs","metrics"]}` | 确认当前生效的订阅频道列表 |
| Server → Client | `{"type":"pong"}` | 应用层心跳回复 |
| Server → Client | `{"type":"log","data":{...}}` | 单条增量日志对象（结构同 `GET /v1/logs` 中 `entries[]` 元素） |
| Server → Client | `{"type":"connections","data":{"connections":[...]}}` | 活动连接快照（结构同 `GET /v1/connections`） |
| Server → Client | `{"type":"metrics","data":{...}}` | 运行状态与流量指标快照（结构同 `GET /v1/status`） |
| Server → Client | `{"type":"error","code":"...","message":"..."}` | 结构化错误回报 |

---

## 10. OpenMetrics 指标 (`GET /metrics`)

同时启用 `metrics-openmetrics` 编译特性与 `control metrics=#true` 后暴露，返回 `Content-Type: application/openmetrics-text; version=1.0.0; charset=utf-8`，遵循低基数原则（绝不使用域名、客户端 IP 或会话 ID 作为标签）。

| 指标名称 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `nexus_control_generation` | `gauge` | 无 | 当前控制面配置/选择发布代次 |
| `nexus_active_sessions` | `gauge` | `listener`, `port` | 各监听器当前活动会话数 |
| `nexus_traffic_upload_bytes_total` | `counter` | `listener`, `port` | 各监听器累计上行有效载荷字节数 |
| `nexus_traffic_download_bytes_total` | `counter` | `listener`, `port` | 各监听器累计下行有效载荷字节数 |
| `nexus_outbound_group_members_up` | `gauge` | `group` | 各策略组当前状态为 `up` 的成员数量 |
| `nexus_outbound_group_override` | `gauge` | `group` | 各策略组是否处于手动覆盖状态（`1` 或 `0`） |
| `nexus_control_requests_total` | `counter` | `result` | 控制面请求计数（`result` 取 `authorized` / `unauthorized` / `expired`） |

```sh
curl -sS http://127.0.0.1:9090/metrics \
  -H "Authorization: Bearer $(cat /etc/nexus/control.token)"
```

---

## 11. Shadowsocks 多用户管理 (`ssmapi`)

当二进制启用 `ssmapi` 特性且配置 `services { ssmapi enabled=#true prefix="/ssmapi" }` 时，HTTP 控制面会在指定前缀下挂载 SS-2022 多用户管理接口（与 `/v1/*` 共享同一 Bearer 鉴权与 CORS 策略）。

| 方法与路径（以默认前缀 `/ssmapi` 为例） | 说明 |
| --- | --- |
| `GET /ssmapi/stats` | 返回聚合统计：`userCount`、`uplinkBytes`、`downlinkBytes`、`uplinkPackets`、`downlinkPackets`、`tcpSessions`、`udpSessions`。 |
| `GET /ssmapi/users` | 返回 `{"users":[...]}` 用户列表与各自计量（**绝不回显 `uPSK`**）。 |
| `POST /ssmapi/users` | 创建或更新用户；请求体 `{"username":"alice","uPSK":"<base64>","enabled":true,"byteQuota":0}`；成功返回 `201 Created`。 |
| `GET /ssmapi/users/{username}` | 查询单个用户状态与计量（`200` / `404`）。 |
| `PUT /ssmapi/users/{username}` | 更新指定用户的 `uPSK`、`enabled` 或 `byteQuota`（`200` / `400`）。 |
| `DELETE /ssmapi/users/{username}` | 删除用户并清零内存中的密钥（`204 No Content` / `404`）。 |

---

## 12. 内置与自定义 Web 控制台 (`dashboard-root`)

Web 控制台为**显式启用**机制。仅当配置了 `dashboard-root` 时，不属于 `/v1/*`、`/metrics` 或已启用 `ssmapi` 前缀的请求才会交由只读静态控制台处理器分发：

- **默认关闭（省略 `dashboard-root`）**：仅配置 `http-listen` 而省略 `dashboard-root` 时，HTTP 控制面仅暴露 `/v1/*`（以及已启用的 `/metrics`、`/ssmapi/*`），**不会**隐式托管内置 Web 控制台；对 `/` 等非 API 路径返回常规 `404 Not Found` JSON（若启用了 `bearer-token-file` 且未携带有效令牌，先返回 `401 Unauthorized`）。
- **内置嵌入式模式（`dashboard-root="embedded"`）**：显式设置 `dashboard-root="embedded"` 时，直接托管通过 C++26 `#embed` 编译进核心二进制的预压缩 gzip 静态资源（零运行时外部依赖）。若当前二进制未启用 `control-http` 特性（例如仅含 `control-http-json` 的精简客户端构建），启动阶段将 fail-closed 报错拒绝。
- **自定义目录模式（`dashboard-root="/abs/path"`）**：将 `dashboard-root` 设为绝对目录路径时，从该目录托管静态资源；启动时校验可读性并禁止路径穿越、符号链接逃逸与点文件访问（未启用 `control-http` 特性时同样 fail-closed 拒绝）。
- **只读与安全头**：仅允许 `GET` / `HEAD`（其余方法返回 `405 Method Not Allowed` + `Allow: GET, HEAD`）；无扩展名 SPA 路由回退至 `/index.html`。统一附带严格 `Content-Security-Policy`（`default-src 'self'; connect-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 与 `Referrer-Policy: no-referrer`。
- **压缩协商**：内置资源以 `Content-Encoding: gzip` 与 `Vary: Accept-Encoding` 返回；若客户端显式拒绝 gzip（例如 `Accept-Encoding: identity` 或 `gzip;q=0`），服务端返回 `406 Not Acceptable`。
