# 自研 HTTP 代理线规与边界

本文阐述 Nexus HTTP/1.1 正向代理与 `CONNECT` 隧道的协议线规、安全校验与生命周期边界。通用 HTTP/1.1·HTTP/2·HTTP/3 分层见[HTTP 架构](http.md)，Mixed 协议嗅探与 SOCKS5 路径见[SOCKS5 / Mixed](protocols/socks5-mixed.md)，HTTP/3 `CONNECT-UDP` / `CONNECT-IP` 详见 MASQUE 相关配置与[支持矩阵](../planning/proxy-kernel-support-matrix.md)。

## 1. HTTP/1.1 CONNECT 隧道

- **目标与首部校验**：遵循 [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) 与 [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112)，接受合法 authority-form（IPv4、方括号 IPv6 或 ASCII 域名加必需端口，不做隐式 IDNA 转换），要求 `Host` 存在且与目标一致（可省略端口）。头部严格使用 CRLF，单行上限 8192B、最多 100 字段、总头上限 16 KiB；拒绝在 CONNECT 请求中携带 `Content-Length`、`Transfer-Encoding`、`Expect` 或 `Upgrade`。
- **认证与状态码**：按配置执行可选 Basic 认证与访问控制，所有鉴权与路由检查均在目标拨号前完成。不支持的特性返回 `501`，畸形报文返回 `400`，请求头超限返回 `431`，路由阻断返回 `403`，解析或拨号失败返回 `502` 并关闭连接。
- **交接与隧道转发**：仅在目标连接成功并完整写出 `200` 响应后切换为双向字节流隧道；解析期间预读的隧道首段载荷按原序保留并精准转发一次，不丢失、不重复。在两端满足状态、加密边界与统计契约的 Linux 裸 TCP 场景下可按配置进入条件化 `splice(2)` 通道。

## 2. HTTP/1.1 正向代理

- **请求重写与定界**：接受合法 token 方法与 `http://` 绝对 URI，依据目标重建 `Host` 与 origin-form 请求行，剥离逐跳头及 `Connection` 指定字段（`Host` 与 URI 不一致时以 URI 为准）。支持 `Content-Length` 与单一 `chunked` 请求体；拒绝冲突的 `Content-Length`/`Transfer-Encoding` 组合、不支持的传输编码与协议升级请求，防止请求走私。
- **`Expect: 100-continue` 与 1xx 转发**：支持单个 `Expect: 100-continue` 原样透传并及时转发上游 `100` 或提前返回的最终响应（重复或其他期望值返回 `417`）。最多转发 8 条合法 1xx 中间响应，拒绝 `101` 升级及带消息体定界字段的 1xx。
- **并发双向流与安全回收**：请求体上传与上游响应读取并发执行，使用有界缓冲。最终响应写出后先关闭客户端写方向并丢弃残余上传数据（最多等待 5 秒后回收连接），防止未读上传数据触发 TCP RST 截断客户端已排队的响应。请求体畸形或提前 EOF 时半关闭上游写方向并等待上游最终响应。
- **响应定界与 chunked 校验**：支持 `Content-Length`、单一 `chunked`、`HEAD`/`204`/`205`/`304` 无正文与关闭定界（204/205 仅允许零长 `Content-Length`，拒绝 `Transfer-Encoding`）。请求与响应的 chunked 块均增量校验块大小（行限 8192B）、剥离扩展与 trailer（限 16 KiB / 100 字段，拒绝影响消息定界的 trailer 字段）。响应头发出后若正文畸形或发生未认证提前 EOF，直接关闭连接且不写出 chunked 终止块，使客户端明确感知截断。
- **经 TLS 代理出站的关闭定界转换**：经 VLESS/TLS 等带认证关闭语义的出站收到关闭定界响应时，自动重写为 HTTP/1.1 `chunked`（必要时将 HTTP/1.0 状态行升级为 HTTP/1.1）；仅在收到已认证的 TLS `close_notify` 时才发出终止块，传输层截断绝不伪造完成。

## 3. CONNECT-UDP / MASQUE 边界

[RFC 9298](https://www.rfc-editor.org/rfc/rfc9298.html) 的 UDP 隧道与 [RFC 9297](https://www.rfc-editor.org/rfc/rfc9297.html) 的 HTTP Datagram / Capsule 语义与普通 HTTP/1.1 `CONNECT` 严格区分：不将普通 `CONNECT` 的 `200` 响应或自定义方法冒充标准 `CONNECT-UDP`。Nexus 的 `CONNECT-UDP` 与 `CONNECT-IP` 能力统一由 MASQUE（HTTP/3 Extended CONNECT + QUIC DATAGRAM / Capsule）模块承载，详见[支持矩阵](../planning/proxy-kernel-support-matrix.md)与[配置规范](../configuration/spec.md)。

## 4. 验收要点

端到端测试在 `epoll` 与 `io_uring` 双后端下覆盖逐字节拆包、预读尾部透传、普通 GET/POST 与 chunked 上传、`100-continue`、持续上传期间上游提前返回大响应、1xx 合包/拆包、畸形 framing、超限 `431`、截断不发终止块、半关闭、会话配额回收及 `curl` 互通。
