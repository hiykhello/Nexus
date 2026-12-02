# Nexus 独立内核 KDL 2.0 配置参考

本文档为 Nexus 独立内核（`nexus`）主配置（`schema-version 1`）的权威规范参考，涵盖 KDL 2.0 语法基线、自动脱糖、全部顶层块、18 种入站、19 种叶出站与 4 种策略组、路由与 DNS 引擎、Linux/跨平台 TUN、持久化状态、日志、控制面、节点提供源、运维服务及热重载重启边界矩阵。所有节点名、属性与取值范围均与 `src/config/` 当前源码保持一致。

> **相关参考**：[CLI 参考](../reference/cli.md) · [HTTP 控制面与 `/metrics` 参考](../reference/control-api.md) · [本地 IPC (`NEXUS/1`) 参考](../reference/ipc.md) · [KDL 与 BEVE 规则集说明](rule-sets.md) · [配置示例目录](examples/README.md)

## 目录

- [1. KDL 2.0 语法基线、解析限额与多文件加载](#1-kdl-20-语法基线解析限额与多文件加载)
- [2. 顶层结构与进程级选项](#2-顶层结构与进程级选项)
- [3. 自动脱糖与语法糖](#3-自动脱糖与语法糖)
- [4. `inbounds` 入站参考](#4-inbounds-入站参考)
- [5. `outbounds` 出站与策略组参考](#5-outbounds-出站与策略组参考)
- [6. `routing` 路由与规则集](#6-routing-路由与规则集)
- [7. `dns` 域名解析与 FakeIP](#7-dns-域名解析与-fakeip)
- [8. `tun` 虚拟网卡与透明路由](#8-tun-虚拟网卡与透明路由)
- [9. `state` 持久化状态与缓存预算](#9-state-持久化状态与缓存预算)
- [10. `log` 结构化日志与环形缓冲](#10-log-结构化日志与环形缓冲)
- [11. `control` 本地 IPC 与 HTTP 控制面](#11-control-本地-ipc-与-http-控制面)
- [12. `http-clients`、`proxy-providers`、`services` 与独立 `endpoint`](#12-http-clientsproxy-providersservices-与独立-endpoint)
- [13. 热重载与重启边界矩阵](#13-热重载与重启边界矩阵)
- [14. 完整配置示例](#14-完整配置示例)

---

## 1. KDL 2.0 语法基线、解析限额与多文件加载

### 格式基线

- 配置文件必须是 **UTF-8** 编码的 [KDL 2.0](https://kdl.dev/spec/) 文档，解析库锁定为 `nexus.glaze-kdl`。
- **布尔值与空值**：使用 KDL 2.0 规范字面量 `#true`、`#false`、`#null`。
- **注释**：支持 `//` 单行注释、`/* ... */` 块注释及 `/-` 节点级注释。
- **重复属性语义**：遵循 KDL 2.0 规范，同一节点上重复出现的同名属性以最后出现的值为准；语义层会严格拒绝未知节点、未知属性、重复组件标签与悬空引用。
- **凭据隔离原则**：私钥、密码、Bearer 令牌、UUID 等敏感凭据优先使用 `*-file` 指向受限私有文件（POSIX 建议 `0600`），避免在共享配置中裸露明文。
- **相对路径解析**：通过 `nexus -D <dir>` 指定工作目录后，所有相对路径按该目录解析；未指定 `-D` 时按配置文件所在工作目录解析。

### 加载流程与硬性上限

加载管线：**读取文件 / 目录合并 → 语法糖脱糖 → KDL 2.0 解析 → 类型化构造 → 语义与交叉引用校验 → 原子装配**。任何校验失败都不会启动或覆盖现有网络组件；使用 `nexus check -c config.kdl`（或 `-C conf.d --print-merged`）可离线验证并预览合并脱糖结果。

| 限额项 | 上限 | 说明 |
| --- | --- | --- |
| 单个配置文件 / 合并文档体积 | `8 MiB` | `max_config_bytes` |
| 入站数量（`inbounds`） | `16` | 单实例最多声明 16 个入站 |
| 隧道出站数量（`outbounds`） | `65535` | `max_tunnel_outbounds` |
| 路由规则 / 规则集数量 | `65535` | 单条规则输入上限 `256 MiB` |
| DNS 服务器 / DNS 视图数量 | `64` / `64` | `dns.servers` 与 `dns.view` |
| 具名 HTTP 客户端数量 | `4096` | `http-clients` |

### 多文件合并（`-C`）与宿主覆盖（`--host-override`）

- `nexus run -C /etc/nexus/conf.d` 按文件名词典序加载目录下所有 `*.kdl` 并合并；子块级节点按规则合并，单值顶层选项后加载者覆盖先前值。
- `--host-override <file.kdl>` 可在单文件或目录配置之上叠加单机差异化覆写（例如本机监听端口、接口名、`state` 目录与 `control` 路径）。

---

## 2. 顶层结构与进程级选项

主配置**必须**包含 `schema-version 1`、`role`、`inbounds`（至少 1 个入站）、`outbounds`（必须包含 `direct` 出站）与 `routing`（包含 `final`）。早期旧版单数顶层节点 `inbound` / `outbound` 已移除并会被拒绝。

| 顶层节点 | 必填 | 语法与约束 |
| --- | --- | --- |
| `schema-version` | 是 | 固定整数 `1`（与规则集 `schema-version 2` 独立版本化）。 |
| `role` | 是 | `"client"` 或 `"server"`，校验与启用组件角色一致。 |
| `workers` | 否 | 并发 I/O 工作线程数：正整数（自动夹紧至宿主可用并行度 `H`），或动态表达式 `"auto"`、`"max"`、`"auto-<K>"`、`"max-<K>"`，可选属性 `max=<M>`。`H` 取自 `sched_getaffinity`、cgroup v2 `cpu.max`、cgroup v1 `cfs_quota/period` 与 `hardware_concurrency` 的最小值。 |
| `shutdown-grace-ms` | 否 | 优雅停机排空毫秒数，范围 `0..30000`（默认 `0`；统一监听器热换代内部默认排空 `5000` ms）。 |
| `sessions-per-listener` | 否 | 每监听器最大活跃会话预算，范围 `1..4096`（默认 `64`）。 |
| `tcp-splice-pipes` | 否 | Linux `splice(2)` 零拷贝管道池大小，范围 `0..65535`（Linux 默认 `64`，设为 `0` 禁用 splice）。 |
| `certificate` | 否 | 全局 TLS 证书信任库：`certificate { ca-file "/path/ca.pem"; store "system"\|"custom"; }`。 |
| `ntp` | 否 | 内置 SNTPv4 时钟偏移校准：`ntp { server host="pool.ntp.org" port=123; interval-ms 1800000; timeout-ms 5000; }`，保护无 RTC 设备或时钟漂移环境下的 TLS 与 SS-2022（30s 时间窗）校验。 |
| `log` | 否 | 结构化日志与常驻内存环形缓冲（见 [§10](#10-log-结构化日志与环形缓冲)）。 |
| `state` | 否 | 持久化状态目录与缓存预算（见 [§9](#9-state-持久化状态与缓存预算)）。 |
| `control` | 否 | 本地 IPC socket/pipe、HTTP 控制面、OpenMetrics 与嵌入式控制台（见 [§11](#11-control-本地-ipc-与-http-控制面)）。 |
| `http-clients` | 否 | 具名 HTTP/1.1/2/3 客户端实体池（见 [§12](#12-http-clientsproxy-providersservices-与独立-endpoint)）。 |
| `dns` | 否 | DNS 服务器、规则、视图、FakeIP 与乐观缓存（见 [§7](#7-dns-域名解析与-fakeip)）。 |
| `proxy-providers` | 否 | 本地文件与远程订阅节点提供源（见 [§12](#12-http-clientsproxy-providersservices-与独立-endpoint)）。 |
| `inbounds` | 是 | 全部入站监听器集合（见 [§4](#4-inbounds-入站参考)）。 |
| `outbounds` | 是 | 拨号默认项、全部叶出站与策略组集合（见 [§5](#5-outbounds-出站与策略组参考)）。 |
| `routing` | 是 | 规则集声明、子规则、有序路由规则、`final` 与 `global-outbound`（见 [§6](#6-routing-路由与规则集)）。 |
| `services` | 否 | 服务端与后台运维服务集合（见 [§12](#12-http-clientsproxy-providersservices-与独立-endpoint)）。 |

---

## 3. 自动脱糖与语法糖

配置加载器在结构校验前执行确定性脱糖（`src/config/desugar*.cppm`、`groups.cpp`），允许用更简洁的 KDL 书写：

1. **地址端口简写**：`listen`、`server`、`fallback`、`target` 除标准 `host="..." port=443` 外，均支持单字符串 `"127.0.0.1:7890"` 或 `"[::1]:7890"` 简写。
2. **省略单实例入站/基础出站名**：
   - `inbounds` 中省略名称时自动以类型名作为标签（如 `tun { ... }` 等价于 `tun "tun" { ... }`）。
   - `outbounds` 中 `direct` / `block` 省略名称时默认标签为 `"direct"` / `"block"`（可写作极简单行 `direct` / `block`）。
3. **出站拨号默认值提升**：在 `outbounds { ... }` 顶层可直接声明 `auto-detect-interface`、`interface`、`mark`、`network-type`、`network-strategy`（不加 `default-` 前缀），自动下发为所有未显式覆盖的出站的默认拨号参数。
4. **节点与策略组显示名（`display-name`）**：任意出站或策略组均可通过**属性** `display-name="香港 01 · BGP"` 或**子节点** `display-name "香港 01 · BGP"` 声明人类可读展示名（UTF-8，上限 `512` 字节，禁止控制字符）。`display-name` 在脱糖期独立提取，不影响协议解析器，也不触发重载重启，直接透传至 HTTP 控制面 `/v1/groups`、`/v1/outbounds`、`/v1/mode`、`/v1/rules`、`/v1/connections`。
5. **策略组多参展开**：`members "hk-01" "hk-02"` 与 `use "sub-a" "sub-b"` 自动展开为逐条 `member` / `provider` 引用。
6. **单用户 VLESS 密钥简写**：单用户 `vless` 出入站支持直接写 `uuid-file "/path/uuid"`。

---

## 4. `inbounds` 入站参考

### 支持的 18 种入站类型

> 已移除过时弱安全协议 `SOCKS4` / `SOCKS4a` 与 `smux-v1`，配置中不再接受。

| 入站类型 | 方向 / 承载 | 关键特性与专有字段 | 编译特性 |
| --- | --- | --- | --- |
| `socks5` | TCP + UDP ASSOCIATE | `listen`、可选 `users` 用户名/密码认证（回环允许显式无认证） | 基础图 |
| `mixed` | SOCKS5 + HTTP/1.1 | 单端口同时处理 SOCKS5（TCP/UDP）与 HTTP CONNECT / 正向代理 | 基础图 |
| `http` | HTTP/1.1 / H2 / H3 | 明文 H1 或启用 `tls` 升级为现代 H2 / H3（含 `connect-udp`），支持 Basic 认证与 16 KiB 头上限 | 基础图 / `naive` |
| `fixed-tcp` | 固定目的 TCP | `listen`（支持 TCP 或 Unix Socket `unix-path="/..."` / `"@abstract"`）、`target` | 基础图 |
| `fixed-udp` | 固定目的 UDP | `listen`、`target`、`udp-timeout-ms` | 基础图 |
| `vless` | TCP + XUDP | 多用户 `users`（UUID）、`tls` / `reality`、`flow "xtls-rprx-vision"`、传输层 `httpupgrade` / `ws` / `grpc` / `xhttp`、`multiplex`（`smux-v2`/`h2mux`） | `vless` / `grpc-vless` / `xhttp-vless` |
| `shadowsocks` | TCP + 原生 UDP + UoT v2 | 仅 SS-2022（`2022-blake3-{aes-128-gcm,aes-256-gcm,chacha20-poly1305}`）、单密钥或多用户 EIH、`udp-over-tcp "v2"`、`multiplex` | `ss2022` |
| `trojan` | TCP + 流内 UDP | 密码认证、`tls`、传输层 `ws` / `httpupgrade` / `grpc`、`fallback` / `masquerade` | `trojan` |
| `anytls` | TCP + 子流复用 | 密码认证、`tls`、支持叠加 `ws` / `httpupgrade` / `grpc` | `anytls` |
| `hysteria2` | QUIC TCP + UDP | 密码认证、`obfs "salamander"`、`brutal` 带宽上限、`masquerade` | `hy2-cli` |
| `snell` | Snell v5 TCP + UDP | `psk-file`、可选 `obfs` | `snell` |
| `masque` | HTTP/3 `CONNECT-UDP` + `CONNECT-IP` | `authority`、`authentication { bearer-file ... }`、`allow`、可选 `connect-ip { interface-name; local-address; client-address; allow-ip; }` | `masque-cli` / `masque-ip-server` |
| `naive` | H2 / H3 `CONNECT` + `CONNECT-UDP` | Basic 认证、`tls`、双向 `padding` 抗流量分析填充 | `naive` |
| `shadowtls` | ShadowTLS v3 TCP | 外层伪装 TLS 握手（`handshake` cover 服务）+ 内层载荷透传 | `shadowtls-proxy` |
| `tuic` | TUIC v5 QUIC | UUID + 密码认证、原生数据报或流式 UDP、`congestion-control` | `tuic` |
| `redirect` | Linux 透明 TCP | 基于 `SO_ORIGINAL_DST` 获取原始目的地址 | 基础图（Linux） |
| `tproxy` | Linux 透明 TCP + UDP | `IP_TRANSPARENT`，设置 `udp #true` 开启透明 UDP（支持源/网关 MAC 与 DSCP 识别） | 基础图 / `tproxy-udp` |
| `tun` | 用户态 L3 TUN | 详见 [§8 `tun` 虚拟网卡与透明路由](#8-tun-虚拟网卡与透明路由) | `tun-inbound` |

### 共享入站监听、TLS 与用户配额选项

- **共享监听选项**：`bind-interface`、`routing-mark`、`netns`、`tcp-fast-open`、`multipath-tcp`、`reuse-addr`、`udp-fragment`、`udp-timeout-ms`、`detour`、`tcp-keepalive`。
- **共享服务端 TLS 选项**（`tls { ... }`）：`certificate-file`、`private-key-file`、`certificate-provider`（绑定 `services.acme` 自动证书）、`ech-key-file`（服务端 ECH HPKE 私钥）、`alpn`、`cert-hot-reload`（证书变更自动热加载）。
- **单用户限流与配额（`user-limits`）**：在支持多用户认证的入站上可配置 `user-limits { connections <n>; streams <n>; byte-quota <bytes>; bytes-per-second <bps>; burst-bytes <bytes>; }`，运行期可通过本地 IPC `user-usage <listener>` 观测。

---

## 5. `outbounds` 出站与策略组参考

### 19 种叶出站类型

| 出站类型 | 传输与核心能力 | 关键专有字段 | 编译特性 |
| --- | --- | --- | --- |
| `direct` | 原生 TCP/UDP 直连 | `network strategy="require\|prefer\|fallback\|hybrid"`、多接口/绑定/mark/`netns`/`protect-path` | 基础图 |
| `block` | 终止连接（黑洞/拒绝） | 无必填字段，可直接写 `block` | 基础图 |
| `vless` | TCP + UDP（`xudp` / `packetaddr` / `fixed`） | `server`、`uuid-file`、`tls` / `reality`、`flow "xtls-rprx-vision"`、uTLS `fingerprint`、`ech-config-file` / `ech-dns`、`tls-fragment`、传输 `ws`/`httpupgrade`/`grpc`/`xhttp`、`packet-encoding`、`multiplex` | `vless` / `grpc-vless` / `xhttp-vless` |
| `shadowsocks` | SS-2022 TCP + 原生 UDP / UoT v2 | `server`、`method`（`2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`）、`password-file`、`identity-key-file`（EIH）、`udp-over-tcp "v2"`、`udp-mode "native"`、`multiplex` | `ss2022` |
| `trojan` | TLS TCP + 流内 UDP | `server`、`password-file`、`tls`、可选 `ws` / `httpupgrade` / `grpc` | `trojan` |
| `anytls` | TLS 子流池复用 | `server`、`password-file`、`tls`、`max-sessions`、`min-idle`、`idle-timeout-ms`、`check-interval-ms` | `anytls` |
| `hysteria2` | QUIC TCP + UDP | `server`、`password-file`、`obfs "salamander"`、`up-mbps` / `down-mbps`、端口跳跃（`ports` / `hop-interval-ms` / `hop-interval-max-ms`）、`lazy-tcp-response`、`connection-reuse`、`quic` 窗口、`tls`（含 ECH） | `hy2-cli` |
| `tuic` | TUIC v5 QUIC | `server`、`uuid-file`、`password-file`、`udp-over-stream`、`congestion-control`、`zero-rtt-handshake`、`heartbeat-ms`、`tls`（含 ECH） | `tuic` |
| `naive` | H2 / H3 `CONNECT` + 双向 padding | `server`、`username`/`password-file`、`protocol "h2"\|"h3"\|"both"`、`padding #true`、`extra-header`、`tls` | `naive` |
| `snell` | Snell v4 TCP + UDP | `server`、`psk-file`、`obfs`、`reuse`、`multiplex` | `snell` |
| `shadowtls` | ShadowTLS v3 TCP 承载 | `server`、`password-file`、`strict-tls13`、`tls`（常作为下层 `detour`） | `shadowtls-proxy` |
| `socks5` | SOCKS5 TCP + UDP | `server`、可选认证、`udp #true` | 基础图 |
| `http-connect` | HTTP/1.1/2/3 CONNECT | `server`、可选 Basic 认证、`http-version`、`tls` | 基础图 / `http-connect-tls` |
| `masque` | HTTP/3 `CONNECT-UDP` / `CONNECT-IP` | `mode "connect-udp"\|"connect-ip"`、`server`、`authority`、`protocol`、`path`、`header`、`authentication { bearer-file ... }`、`local-address`、`mtu`、`tls`（含 ECH 与独立 SPKI 公钥固定 `remote-public-key`） | `masque-outbound` / `masque-ip-endpoint` |
| `wireguard` | 用户态 WireGuard / WARP | `private-key-file`、`local-address`、`mtu`、多 `peer { endpoint; public-key; preshared-key-file; allowed-ips; reserved; keepalive-seconds; }`、`on-demand`、`idle-timeout` | `wireguard-outbound` |
| `ssh` | SSHv2 `direct-tcpip` 多路复用 | `server`、`user`、`password-file` / `private-key-file`、`host-key-sha256`、`cipher` | `ssh` |
| `openvpn` | 用户态 OpenVPN L3 隧道 | `server`、`transport "udp"\|"tcp"`、`cipher`、`tls-auth-mode`、`static-key-file`、`client-cert-file`、`client-key-file`、`ca-file` | `openvpn` |
| `openconnect` | OpenConnect HTTPS/CSTP + DTLS | `server`、`dtls`、`dtls-fallback`、`group`、`cookie-file`、`dpd`、`keepalive`、`tls` | `openconnect` |
| `tailscale` | 用户态 Tailscale Mesh 出站 | `endpoint-file "/abs/path/tailnet.kdl"`（引用独立 Tailscale 端点配置，无需内核 TUN） | `tailscale-outbound` |

### 共享拨号、TLS 与多路复用（`multiplex`）选项

- **链式拨号（`detour`）**：任意出站可通过 `detour "<outbound-tag>"` 经由另一个具名出站或策略组转发底层流量（配置加载期检测循环引用）。
- **拨号选项**：`bind-interface`、`inet4-bind-address`、`inet6-bind-address`、`routing-mark`、`netns`、`protect-path`（Android VPN socket 保护）、`connect-timeout-ms`、`tcp-fast-open`、`multipath-tcp`、`tcp-keepalive`、`domain-resolver`（指定用于解析代理服务器域名的 DNS 视图/服务器）。
- **客户端 TLS 选项**：`server-name`、`ca-file`、`verify #true`、`certificate-sha256`（证书指纹固定）、`alpn`、`fingerprint`（uTLS 指纹，不隐式关闭证书校验）、`ech-config-file` / `ech-dns #true`（仅 QUIC/TLS 支持路径，遵循 RFC 9849）、`tls-fragment`。
- **MASQUE 独立 SPKI 公钥固定（`tls { remote-public-key "<PEM-or-Base64-SPKI>" }`）**：
  - 接受标准 PEM（`-----BEGIN PUBLIC KEY-----`）或原始 RFC 4648 Base64 编码的规范 SubjectPublicKeyInfo（SPKI）DER；原始输入文本（含 PEM 封装与空白）上限 16 KiB。支持 `rsaEncryption` RSA 2048–8192（奇数指数 `65537..2^33-1`，执行基本退化校验，不包含 RSA-PSS 限制型 SPKI；所固定公钥的生成安全性由配置方作为信任锚保证）、规范未压缩点编码的 ECDSA P-256/P-384/P-521、曲线上非扭转 Ed25519 及非退化 ML-DSA-44/65/87 公钥。
  - 仅通过恒定时间比对验证服务端叶证书 SPKI 公钥，跳过 WebPKI CA 链与 SNI/SAN 域名校验（适用于自签证书与自定义 SNI 的 MASQUE 端点），自动在 ClientHello 中声明匹配该公钥的签名算法，并严格保留 TLS 1.3 `CertificateVerify` 与 `Finished` 校验。
  - 与 `ca-file`、`certificate-sha256` 及 ECH（`ech-dns` / `ech-config-file` / `ech-query-server-name`；因 ECH 回退重试依赖 WebPKI 外部证书校验）互斥，且仍须配置 `verify #true` 与 `server-name`；启用后自动禁用 QUIC 会话票据恢复。
- **多路复用（`multiplex`）**：仅支持现代协议 **`smux`**（别名 `smux-v2`）与 **`h2mux`**（`smux-v1` 已彻底移除）：

```kdl
multiplex {
    protocol "smux-v2"   // 或 "h2mux"
    max-connections 4
    min-streams 4
    padding #true
}
```

### 4 种策略组（`selector` / `fallback` / `url-test` / `load-balance`）

| 策略组类型 | 调度语义 | 专有字段 |
| --- | --- | --- |
| `selector` | 手动选择指定成员（通过控制面切换，可持久化至 `selector-state-directory`） | `selected "<tag>"`、`interrupt-exist-connections #bool` |
| `fallback` | 按声明顺序选用第一个健康（`up`）成员；支持通过控制面临时手动覆盖及 `--auto` 恢复 | 共享探活参数 |
| `url-test` | 选用最低有效延迟的健康成员，避免抖动切换 | `tolerance-ms <ms>` + 共享探活参数 |
| `load-balance` | 在健康成员间均衡分发新会话 | 共享探活参数 |

**策略组共享字段：**

- 成员引用：`member "<tag>"` / `members "a" "b"`（静态成员），`use "<provider-name>"`（动态引用 `proxy-providers` 提供的节点，可搭配过滤正则）。
- `display-name`：属性或子节点均可。
- **自动组探活参数**（仅 `fallback` / `url-test` / `load-balance` 合法）：
  - `probe-url "https://www.gstatic.com/generate_204"`
  - `probe-mode "http"|"h2-ping"`
  - `probe-expected-status 204`
  - `probe-ca-file "/path/ca.pem"` / `probe-server-name "..."`
  - `probe-interval-ms`（`500..3600000`）
  - `probe-timeout-ms`（`100..10000`）
  - `idle-timeout-ms`（`0..86400000`，空闲超时暂停探活节省流量与电量）
  - `probe-concurrency`（`1..1024`）

```kdl
outbounds {
    auto-detect-interface #true

    direct
    block

    vless "hk-01" display-name="香港 01 · BGP" {
        server "203.0.113.10:443"
        uuid-file "/etc/nexus/hk01.uuid"
        flow "xtls-rprx-vision"
        tls { server-name "edge.example.com"; verify #true; }
    }

    url-test "proxy-auto" display-name="自动优选" {
        members "hk-01"
        use "airport-sub"
        probe-url "https://www.gstatic.com/generate_204"
        probe-interval-ms 60000
        probe-timeout-ms 5000
        tolerance-ms 50
    }

    selector "proxy" display-name="主代理" {
        members "proxy-auto" "hk-01" "direct"
        selected "proxy-auto"
    }
}
```

---

## 6. `routing` 路由与规则集

`routing` 块严格聚焦流量分发，不承载拨号默认项或 HTTP 客户端定义。

> **核心不变量（零隐式 DNS 查询）**：流量路由求值遵循三态逻辑（真 / 假 / 未知）。**除非显式配置 `action="resolve"` 规则，否则路由引擎绝不隐式发起任何 DNS 网络请求**。未解析出目标 IP 的域名遇到 `ip-cidr` / GeoIP 规则时返回 `unknown` 并继续向下匹配；`dns.reverse-mapping` 仅执行零 I/O 的纯内存反向查表。

### 顶层字段

| 字段 | 说明 |
| --- | --- |
| `final "<tag>"` | **必填**。未命中任何规则时的默认出站或策略组标签。 |
| `global-outbound "<tag>"` | 可选。控制面将运行模式切换为 `global` 时的默认全局出站/策略组标签（省略时回退至默认策略组或 `final`）。 |
| `find-process #bool` | 开启 Linux 本机回环连接进程路径/名称查询（仅在规则引用 `process-path`/`process-name` 时按需执行，受 20ms 预算保护）。 |
| `default-http-client "<tag>"` | 远程规则集的默认具名 HTTP 客户端（位于顶层 `http-clients` 中，单条规则集可覆盖）。 |
| `rulesets { ... }` | 声明具名规则集，支持 `local`、`remote`、`inline` 三种来源；支持格式：`kdl`、`beve`、`srs`（需 `srs` 特性）、`nxmm`、`json`、`domain-list`、`ipcidr-list`、`classical`、`adguard`。 |
| `sub-rule "<name>" { - ... }` | 定义可复用的命名子规则块，供主 `rules` 中通过 `- sub-rule "<name>"` 调用。 |
| `rules [sniff-timeout-ms=300] [unknown="skip"\|"pause"] [udp=#true] { - ... }` | 按声明顺序自上而下求值的路由规则列表。 |

### 路由动作（`action`）与常用谓词

| 动作 | 语法示例与语义 |
| --- | --- |
| `route` | `- rule-set="gfw" to="proxy"`（`to="..."` 为 `action="route" outbound="..."` 的简写） |
| `bypass` | `- ip-is-private=#true action="bypass"`（直连放行） |
| `reject` | `- rule-set="ads" action="reject" method="default"\|"drop" [no-drop=#bool]`（`default` 回复 TCP RST / ICMP Unreachable 加速 Happy Eyeballs；`drop` 静默丢弃） |
| `sniff` | `- inbound="tun" action="sniff" [timeout-ms=300]`（嗅探 TLS SNI / HTTP Host / QUIC SNI 供后续规则使用） |
| `resolve` | `- inbound="tun" action="resolve" [server="dns-direct"] [strategy="prefer_ipv4"]`（显式解析目标域名填充 IP 上下文） |
| `route-options` | `- domain-suffix="example.org" action="route-options" tls-record-fragment=#true`（附加连接级选项如 TLS Record 分片、TCP 分段） |
| `hijack-dns` | `- protocol="dns" action="hijack-dns"`（将发往 53 端口的 DNS 流量劫持至内置 DNS 引擎） |
| 特殊条目 | `- sub-rule "<name>"`（调用子规则）、`- final "<tag>"`（块内兜底） |

支持的主要匹配谓词（均可在条目标记 `invert=#true` 取反，且 `not` 保留三态 `unknown`）：`inbound`、`network`（`tcp`/`udp`/`icmp`）、`protocol`（嗅探协议）、`domain`、`domain-suffix`、`domain-keyword`、`domain-wildcard`、`domain-regex`、`ip-cidr`、`ip-is-private`、`ip-version`、`source-ip-cidr`、`source-ip-is-private`、`port`、`port-range`、`source-port`、`source-port-range`、`auth-user`、`source-uid`、`process-path`、`process-name`、`process-path-regex`、`source-interface`、`dscp`、`source-mac`、`gateway-mac`、`rule-set`（支持 `ip-cidr-match-source=#true`）。详细语法与边界见 [KDL 与 BEVE 规则集说明](rule-sets.md)。

---

## 7. `dns` 域名解析与 FakeIP

`dns` 块管理内置 DNS 解析器、协议传输、视图分流、FakeIP 池、持久化乐观缓存与被动反向域名映射。

### 支持的 10 种上游服务器类型（`dns.servers`）

| 服务器类型 | 说明 | 所需编译特性 |
| --- | --- | --- |
| `local` | 调用操作系统解析器 | 基础图 |
| `hosts` | 静态域名到 IP 映射表（支持多条记录与覆盖） | 基础图 |
| `udp` / `tcp` | 传统 UDP/53 或 TCP/53 上游，可配置 `detour` | 基础图 |
| `tls` | DNS over TLS（DoT，RFC 7858） | `dns-tls` |
| `https` | DNS over HTTPS（DoH H1.1 / H2，RFC 8484） | `dns-https` |
| `quic` | DNS over QUIC（DoQ，RFC 9250，支持 1-RTT 恢复） | `dns-quic` / `dns-quic-resumption` |
| `https3` | DNS over HTTP/3（DoH3） | `dns-https3` |
| `dhcp` | 通过 DHCP 动态发现局域网上游 DNS | `dns-dhcp` |
| `mdns` | 多播 DNS（`.local` 局域网发现） | `dns-mdns` |

### 核心配置项与规则动作

- **默认与视图**：
  - `default "<server>"`：拨号阶段默认解析器（如用于解析代理服务器域名，避免循环依赖）。
  - `final "<server>"`：未命中任何 DNS 规则时的兜底服务器。
  - `view "<name>" final="<server>" { ... }`：定义独立 DNS 视图（如供不同出站或 ECH 查询使用，最多 64 个）。
  - `listen host="127.0.0.1" port=5353`：可选对外暴露本地 UDP/TCP DNS 监听端点。
- **FakeIP（需 `dns-fakeip` 特性）**：
  - `fake-ip server="fakeip-pool" ipv4-pool="198.18.0.0/15" ipv6-pool="fc00::/18" ttl-seconds=60`
  - 声明虚拟服务器名后，可在 `dns.rules` 中按域名/规则集路由至 `to="fakeip-pool"`。
- **策略与缓存**：
  - `strategy "prefer_ipv4"|"prefer_ipv6"|"ipv4_only"|"ipv6_only"`
  - `optimistic-cache-seconds`（`1..3600`）：乐观缓存窗口，过期时先返回旧结果并后台静默刷新。
  - `disable-cache #bool` / `independent-cache #bool` / `edns #bool` / `cache-flush-interval-ms`（`1000..3600000`）。
  - `reverse-mapping #bool`：纯内存零 I/O 被动记录最近 DNS 应答 IP→域名映射，使无 FakeIP 的透明 TUN 流量也能命中域名路由规则。
- **DNS 规则（`dns.rules`）动作**：
  - `route`（简写 `to="<server>"`）：分发给指定上游或 FakeIP。
  - `reject` / `predefined`（如 `query-type="HTTPS" action="predefined" rcode="NOERROR"` 快速返回空应答）。
  - `route-options`（覆写 `client-subnet`、`rewrite-ttl`、`timeout-ms`）。
  - `evaluate` + `match-response=#true`（需 `dns-response` 特性）：先请求探测上游，再按答复中的 A/AAAA/HTTPS IP 提示二次分流；支持 `race` / `speculative` 并发竞速与 `mode="logical" logic="and"|"or"` 复合逻辑规则。

---

## 8. `tun` 虚拟网卡与透明路由

在 `inbounds` 中声明 `tun ["<name>"] { ... }`（需 `tun-inbound` 特性）。支持两种模式：标准 **Routed L4 TUN**（用户态 TCP/UDP 转发）与 **MASQUE CONNECT-IP L3 TUN**（由 `connect-ip-outbound` 触发，二者互斥）。

### 核心字段

| 分组 | 字段与说明 |
| --- | --- |
| **设备与地址** | `interface-name "nexus0"`、`device-mode "system"\|"bridge"`、`inet4-address "198.19.0.1/32"`、`inet6-address "fd00:19::1/128"`、`mtu`（通常 `1280..9000`）。 |
| **外部接管 FD** | `device-fd <fd> ownership="borrow"\|"adopt" skip-ioctl=#bool`（供 Android `VpnService` / Apple `NEPacketTunnelProvider` 等外部宿主直接传入 TUN FD）。 |
| **策略路由与 DNS** | `auto-route #true`、`strict-route #true`、`host-dns "resolved"`（Linux 联动 `systemd-resolved`，需 `tun-host-dns`）、`route-address`、`route-exclude`、`route-exclude-private #true`、`route-address-set`、`route-exclude-address-set`。 |
| **Linux 原生 TCP 重定向** | `auto-redirect #true`（要求 `auto-route #true` 且隐式启用 `strict-route`；通过专属 `NETLINK_NETFILTER` nftables 表拦截本机与转发 TCP）、`auto-redirect-input-mark` / `auto-redirect-output-mark` / `auto-redirect-port`、`exclude-mptcp #true`。 |
| **精细过滤** | `include-routing-mark` / `exclude-routing-mark`（支持 `mask=`）、`include-mac-address` / `exclude-mac-address`、`include-uid` / `exclude-uid`、`include-android-user`、`include-interface` / `exclude-interface`、`include-package` / `exclude-package`。 |
| **L4 栈与性能** | `tcp-flows`、`tcp-buffer`、`udp-idle-ms`、`socket-mark`（防环回 mark）、`endpoint-independent-nat #bool`、`dns-hijack-tcp #bool`、`udp-reply-fragment #bool`、`udp-filtering`、`udp-reject`、`multi-queue #bool`（`IFF_MULTI_QUEUE`）、`gso` / `vnet-hdr`。 |
| **MASQUE L3 模式** | `connect-ip-outbound "<masque-tag>"`、`connect-ip-route "<cidr>"`（1..16 条；使用对端动态分配 IP，不可与静态地址/`auto-route` 混用）。 |

> **Linux 网关转发提示**：在网关设备上启用 `auto-redirect #true` 时，宿主机需自行开启 `net.ipv4.ip_forward=1`（及 IPv6 `forwarding=1`），Nexus 不会修改全局内核转发参数。

---

## 9. `state` 持久化状态与缓存预算

```kdl
state {
    directory "/var/lib/nexus"
    cache-directory "/var/cache/nexus"
    fakeip-crash-mode "range-reserve"   // 或 "per-mapping"
    dns-cache-max-bytes 4194304         // 4096..1GiB，默认 4 MiB
    ruleset-cache-max-bytes 67108864    // 4096..1GiB，默认 64 MiB
}
```

| 字段 | 说明 |
| --- | --- |
| `directory` | 持久化状态根目录（存放 FakeIP 状态与目录锁，受独占文件锁保护）。 |
| `cache-directory` | 可随时安全清理的持久化缓存目录（DNS 消息缓存、远程规则集 ETag 缓存）。 |
| `fakeip-crash-mode` | 异常崩溃恢复策略：`"range-reserve"`（高吞吐、低闪存磨损，按段预留）或 `"per-mapping"`（逐条落盘）。 |
| `dns-cache-max-bytes` | DNS 持久化缓存字节预算，范围 `4096..1073741824`（默认 `4 MiB`）。 |
| `ruleset-cache-max-bytes` | 远程规则集持久化缓存字节预算，范围 `4096..1073741824`（默认 `64 MiB`）。 |

---

## 10. `log` 结构化日志与环形缓冲

```kdl
log {
    level "info"
    ring-level "debug"
    ring-capacity 2048
    format "text"              // "text" 或 "jsonl"
    timestamp "rfc3339"        // "rfc3339" | "monotonic" | "none"
    privacy "redacted"         // "redacted" | "verbose"
    sink "file" path="/var/log/nexus/nexus.log" max-size-mib=64 max-files=5
    domain-levels {
        dns "warn"
        route "info"
    }
}
```

| 字段 | 可选值与说明 |
| --- | --- |
| `level` | 落地日志最低级别：`trace`、`debug`、`info`、`warn`、`error`、`fatal`、`off`。 |
| `ring-level` | 常驻内存环形日志缓冲（供 `/v1/logs` 与 `nexus control logs` 查询）的采集级别。 |
| `ring-capacity` | 内存环形缓冲容量，范围 `0..16384`（设为 `0` 关闭环形缓冲）。 |
| `format` | `"text"` 或 `"jsonl"`。 |
| `timestamp` | `"rfc3339"`、`"monotonic"` 或 `"none"`。 |
| `privacy` | `"redacted"`（默认脱敏敏感目标/元数据）或 `"verbose"`。 |
| `sink` | 输出目标：`"stderr"`、`"journald"`（需 `log-journald` 特性）、`"off"`，或带路径轮转属性的文件输出 `sink "file" path="..." [max-size-mib=1..4096] [max-files=1..128]`。 |
| `domain-levels` | 按模块覆盖级别，支持域：`core`、`net`、`tls`、`quic`、`dns`、`route`、`tun`、`proxy`、`control`、`state`。 |

---

## 11. `control` 本地 IPC 与 HTTP 控制面

```kdl
control socket="/run/nexus/control.sock" \
        read-uid=1001 \
        selector-state-directory="/var/lib/nexus/selectors" \
        http-listen="127.0.0.1:9090" \
        bearer-token-file="/etc/nexus/control.token" \
        metrics=#true \
        dashboard-root="embedded" {
    cors-allow-origin "http://127.0.0.1:5173"
}
```

| 字段 | 说明 |
| --- | --- |
| `socket` | 本地 IPC 端点路径：Linux/macOS 为 Unix Domain Socket 路径；Windows 为 Named Pipe 名称（如 `\\.\pipe\nexus-control`）。详见 [本地 IPC 参考](../reference/ipc.md)。 |
| `read-uid` | （仅 POSIX）授权一个独立只读 UID 观测脱敏聚合状态与事件。 |
| `selector-state-directory` | 持久化保存策略组手动选择的私有目录（原子写入 `selectors.state`）。 |
| `http-listen` | HTTP/1.1 + SSE + WebSocket 控制面监听地址（如 `"127.0.0.1:9090"` 或 `"[::1]:9090"`）。非回环地址强制要求 `bearer-token-file`。详见 [HTTP 控制面参考](../reference/control-api.md)。 |
| `bearer-token-file` | 私有令牌文件路径（内容 `16..512` 字节，自动忽略末尾单个 `\n`）。 |
| `metrics` | 布尔值；启用 `/metrics` OpenMetrics 端点（需 `metrics-openmetrics` 特性）。 |
| `dashboard-root` | 可选，默认关闭 Web UI（仅提供 `/v1/*`、`/metrics`、`/ssmapi/*`，非 API 路径返回 `404` JSON）；显式设为 `"embedded"` 时托管内置预压缩 Web 控制台（需启用 `control-http` 特性，否则启动 fail-closed）；设为绝对目录路径时托管自定义静态目录。 |
| `cors-allow-origin` | 允许跨源访问的精确 Origin 白名单（支持属性或重复子节点声明多条）。 |

---

## 12. `http-clients`、`proxy-providers`、`services` 与独立 `endpoint`

### 具名 HTTP 客户端（`http-clients`）

统一管理规则集下载、节点提供源同步与 ACME 使用的出站 HTTP 客户端池（最多 4096 个）：

```kdl
http-clients {
    default "direct-h2"
    direct-h2 {
        outbound "direct"
        http-version "2"          // "1.1" | "2" | "3" | "auto"
        timeout-ms 15000
        ca-file "/etc/ssl/certs/ca-certificates.crt"
    }
}
```

### 节点提供源（`proxy-providers`）

支持从本地文件或远程 HTTPS 订阅动态加载出站节点，并由策略组通过 `use "<name>"` 引用：

```kdl
proxy-providers {
    file "local-nodes" {
        path "/etc/nexus/nodes.kdl"
        format "auto"             // "auto" | "kdl" | "uri" | "base64" | "clash" | "sing-box" | "sip008"
    }
    http "airport-sub" {
        url "https://sub.example.com/profile"
        http-client "direct-h2"
        interval-seconds 3600
        tag-prefix "sub-"
        include "HK|SG|JP"
        exclude "Expired"
    }
}
```

### 后台与服务端运维服务（`services`）

| 服务节点 | 编译特性 | 用途 |
| --- | --- | --- |
| `memory-watchdog` | `memory-budget` | 周期监测 RSS 水位并在高压时主动收缩缓存/触发低内存自保 |
| `ssmapi` | `ssmapi` | 在 HTTP 控制面挂载 Shadowsocks 2022 多用户与流量配额管理接口（`enabled=#true prefix="/ssmapi"`） |
| `sni-demux` | `sni-demux` | 无解密四层 TLS SNI 同端口多路复用转发 |
| `acme` | `acme` | 自动 ACME（HTTP-01 / TLS-ALPN-01 / DNS-01）证书签发与续签，供入站 `certificate-provider` 引用 |
| `reverse-tunnel` | `reverse-tunnel` | 无公网 IP 边缘节点的反向隧道接入 |
| `bridge` | `bridge` | 虚拟网络流量透明桥接至物理二/三层接口 |
| `tor` | `tor` | 对接本地外部 Tor 匿名路由进程的轻量封装 |
| `derp-server` | `derp-server` | 独立 Tailscale 兼容 DERP 中继服务端 |

### 独立 L3 端点文件（`nexus endpoint`）

用于 `nexus endpoint check/run --config <file.kdl>` 的精简配置文件格式，顶层声明 `schema-version 1`、`role "client"` 与 `endpoint "<name>" type="wireguard"|"tailscale" { ... }`（含 `interface-name`、`listen`、`private-key-file` / `auth-key-file`、`peer` 或 `control-url` / `control-key` / `derp`）。

---

## 13. 热重载与重启边界矩阵

当触发 `SIGHUP`、`nexus control <sock> reload` 或 `POST /v1/reload` 时，内核按变更差集自动选择**最轻量安全切换路径**，并在遇到不可热换代字段时拒绝应用、保留旧运行时，同时返回 `409 Conflict`（`restart_required: true` + `restart_reasons[]`）：

| 重载级别 | 触发的变更范围 | 运行时行为与连接影响 | HTTP `POST /v1/reload` |
| --- | --- | --- | --- |
| **零中断 1ms 原子快照切换**（`restart_required: false`） | • `display-name` 修改（重载不变式）<br>• `log` 级别调整与日志文件重开<br>• 策略组 `selected` 变更<br>• 规则集内容更新、非 TUN 与 Routed TUN 的内联 `routing` 规则 / `rule-sets` / `global-outbound` 及 DNS 规则切换（`RouteSnapshot` / `DnsRuntimeSnapshot` 原子指针交换） | 新建连接立即采用新代次规则，**0 断连**，存量活跃会话保持原代次不受干扰。 | `200 OK` / `202 Accepted`（`restart_required: false`） |
| **统一监听器换代（`ListenerReload`，`restart_required: false`）** | 对可换代 TCP / SS-UDP / DNS 配置（**不依赖 `proxy-providers` 也可触发**）：<br>• 增删或修改可换代监听端口与入站参数<br>• 增删或修改出站节点、凭据密钥、策略组成员<br>• DNS 绑定与解析配置更新 | 预建并绑定新一代监听与出站拓扑 → 原子翻转接入权 → 旧代次存量连接在 `shutdown-grace-ms`（重载默认 `5000` ms）内优雅排空后释放。 | `200 OK` / `202 Accepted`（`restart_required: false`） |
| **需重启进程边界**（`restart_required: true`） | 涉及下列任一原因码：<br>• `workers`（工作线程数变更）<br>• `control`（`socket` / `http-listen` / `bearer-token-file` / `read-uid` / `selector-state-directory`）<br>• `state`（状态或缓存目录变更）<br>• `ntp`、`services`、`direct-network`<br>• `process-options`（`shutdown-grace-ms` / `sessions-per-listener` / `tcp-splice-pipes`）<br>• `log`（更改 `sink` 类型/路径、`format`、`timestamp`、`privacy`）<br>• `tun`（增删或修改 TUN 设备参数）、`tun-strict-route-dns-hijack`、`tun-route-sets`（内核路由更新失败）<br>• 非可换代/TUN 配置下的 `dns-listen` / `dns-fakeip` / `dns-reverse-mapping` / `dns-root` / `dns-response-rules` / `outbound-bootstrap` / `outbound-credentials` / `listeners`（如 MASQUE/QUIC/TUN 监听变更） | **保留旧配置继续服务**，记录 `restart_required=true` 与具体 `restart_reasons[]`；可通过 `GET /v1/health`、`GET /v1/status` 或 `GET /v1/operations/{id}` 观测，待运维或宿主重启进程后生效。 | `409 Conflict`（返回 `state: "restart_required"` 与 `restart_reasons[]`） |

---

## 14. 完整配置示例

### 14.1 最小可运行客户端配置

```kdl
schema-version 1
role "client"

inbounds {
    mixed "local" {
        listen "127.0.0.1:7890"
    }
}

outbounds {
    direct
    block
    vless "edge" display-name="主力节点" {
        server "203.0.113.10:443"
        uuid-file "/etc/nexus/edge.uuid"
        flow "xtls-rprx-vision"
        tls {
            server-name "edge.example.com"
            verify #true
        }
    }
}

routing {
    global-outbound "edge"
    final "edge"
    rules {
        - ip-is-private=#true to="direct"
    }
}
```

### 14.2 生产级独立内核配置（含 TUN、DNS/FakeIP、控制面与策略组）

```kdl
schema-version 1
role "client"
workers "auto"
shutdown-grace-ms 5000

log {
    level "info"
    ring-level "info"
    ring-capacity 2048
    format "text"
    timestamp "rfc3339"
    privacy "redacted"
    sink "stderr"
}

state {
    directory "/var/lib/nexus"
    cache-directory "/var/cache/nexus"
    fakeip-crash-mode "range-reserve"
    dns-cache-max-bytes 4194304
    ruleset-cache-max-bytes 67108864
}

control socket="/run/nexus/control.sock" \
        selector-state-directory="/var/lib/nexus/selectors" \
        http-listen="127.0.0.1:9090" \
        bearer-token-file="/etc/nexus/control.token" \
        metrics=#true \
        dashboard-root="embedded"

http-clients {
    default "direct-h2"
    direct-h2 {
        outbound "direct"
        http-version "2"
        timeout-ms 15000
    }
}

dns {
    servers {
        local "sys"
        https "remote-doh" {
            server "1.1.1.1:443"
            server-name "cloudflare-dns.com"
            path "/dns-query"
            detour "proxy"
        }
    }
    fake-ip server="fakeip" ipv4-pool="198.18.0.0/15" ipv6-pool="fc00::/18" ttl-seconds=60
    default "sys"
    final "remote-doh"
    strategy "prefer_ipv4"
    optimistic-cache-seconds 300
    reverse-mapping #true
    rules {
        - domain-suffix="lan" to="sys"
        - query-type="A" to="fakeip"
        - query-type="AAAA" to="fakeip"
    }
}

inbounds {
    mixed "local-mixed" {
        listen "127.0.0.1:7890"
    }
    tun "system" {
        interface-name "nexus0"
        inet4-address "198.19.0.1/32"
        inet6-address "fd00:19::1/128"
        mtu 1500
        auto-route #true
        strict-route #true
        route-exclude-private #true
    }
}

outbounds {
    auto-detect-interface #true
    direct
    block

    vless "hk-01" display-name="香港 01" {
        server "203.0.113.10:443"
        uuid-file "/etc/nexus/hk01.uuid"
        flow "xtls-rprx-vision"
        tls { server-name "hk01.example.com"; verify #true; }
    }

    hysteria2 "sg-01" display-name="新加坡 Hy2" {
        server "203.0.113.20:443"
        password-file "/etc/nexus/sg01.pass"
        up-mbps 100
        down-mbps 500
        tls { server-name "sg01.example.com"; verify #true; }
    }

    url-test "auto" display-name="自动优选" {
        members "hk-01" "sg-01"
        probe-url "https://www.gstatic.com/generate_204"
        probe-interval-ms 60000
        probe-timeout-ms 5000
        tolerance-ms 50
    }

    selector "proxy" display-name="主代理组" {
        members "auto" "hk-01" "sg-01" "direct"
        selected "auto"
    }
}

routing {
    find-process #true
    global-outbound "proxy"
    final "proxy"
    rulesets {
        cn-domains path="/etc/nexus/rules/cn-domains.beve" format="beve"
        cn-ip path="/etc/nexus/rules/cn-ip.beve" format="beve"
    }
    rules sniff-timeout-ms=300 {
        - protocol="dns" action="hijack-dns"
        - inbound="system" action="sniff"
        - ip-is-private=#true to="direct"
        - rule-set="cn-domains" to="direct"
        - rule-set="cn-ip" to="direct"
    }
}
```
