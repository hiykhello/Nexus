# 协议矩阵与内核能力演进蓝图

更新：2026-12-03。本文在既有架构决策（见 [ADR 0008](../decisions/0008-protocol-priorities-and-vmess-deprecation.md)）与当前生产支持矩阵（见 [proxy-kernel-support-matrix.md](proxy-kernel-support-matrix.md)）基础上，记录 Nexus 已落地的协议覆盖范围、明确排除边界，以及十二项内核增强能力、Wave 4 现代协议/端点统一重构与四端同步架构的落地状态。

---

## 1. 当前协议基线与排除边界

### 1.1 已完成生产覆盖

- **核心与透明入口**：`direct`、`block`、`dns`、`socks`（SOCKS5 TCP/UDP）、`http`（HTTP/1.1 CONNECT + 正向代理 + 上游 TLS + 现代 H2/H3 代理）、`mixed`、`fixed-tcp`、`fixed-udp`、`redirect`（Linux TCP）、`tproxy`（Linux TCP/UDP）、`tun`（Routed L4 TUN + 外部 FD + 严格路由 + `auto-redirect` + `udp-mapping`/`udp-filtering` + `exclude-mptcp` + `multi-queue`）。
- **现代代理协议与顶层 7 类 `endpoints`**：`shadowsocks`（SS-2022 TCP/UDP/UoT）、`vless`（TLS / REALITY / Vision / XUDP / WS / gRPC / HTTPUpgrade / XHTTP H1/H2/H3）、`trojan`（含 WS / HTTPUpgrade / gRPC）、`anytls`（含 WS / HTTPUpgrade / gRPC）、`hysteria2`（Salamander / Brutal / 端口跳跃）、`tuic`（v5）、`masque`（`CONNECT-UDP` 代理 + 顶层 `masque-client`/`masque-server` `CONNECT-IP` 端点）、`naive`（双向 H2/H3 `CONNECT`、HTTP/3 `CONNECT-UDP` 与双向 padding）、`ssh`（SSHv2 `direct-tcpip` 多路复用出站）、`snell`（出站 v4/v6、入站 v5/v6、v6 流量整形 `mode`、TLS 混淆与多用户 `users`）、`shadowtls`（v3）、顶层 `endpoints`（`wireguard`、`tailscale` 零静态 pin 自动引导与多实例、`openvpn-client`/`openvpn-server` + `.ovpn` 直接导入、`openconnect` mTLS + DTLS + TOTP/HOTP、`masque-client`/`masque-server`）、`reverse-tunnel`、`bridge`、`tor`、`group`（`selector` / `url-test` / `fallback` / `load-balance`）。
- **DNS、证书提供者、运维服务与规则引擎**：13 类 DNS 服务器（`local`、`hosts`、`udp`、`tcp`、`tls`、`https`、`https3`、`quic`、`dhcp`、`mdns`、`tailscale`、`openvpn`、`openconnect`）、`fakeip`、`predefined`、`resolved`、乐观缓存、被动 `dns.reverse-mapping`、`dns-server-address`/`dns-search-domain` 谓词、路由 `action="bypass"`、持续时间 `fallback-delay`、并发竞速（`evaluate`/`race`/`speculative`）、超大规则集 $O(\log N)$ 索引，以及顶层 `certificate-providers`（`tailscale`）、`acme`、L4 `sni-demux`、独立 `derp-server`、`ssmapi`、`ntp`、`memory.watchdog`、HTTP 控制面 `/v1/*` 与 OpenMetrics `/metrics`。

### 1.2 明确排除范围（保持架构克制）

1. **过时或弱安全协议**：VMess、SOCKS4/SOCKS4a、`smux-v1`、经典 Shadowsocks AEAD/旧流加密与 SSR、旧版插件接口与明文混淆（`sip003`/`simple-obfs`）、Hysteria v1、已废弃的旧版 QUIC/仅 H2 私有传输。
2. **已有原生替代或非核心杂项**：第三方兼容控制面 API（Nexus 统一使用原生 `/v1/*` + OpenMetrics `/metrics` + 本地 UDS）、与代理转发无关的外设/AI 凭据代理服务。

---

## 2. 协议矩阵分梯队落地清单

| 梯队 | 协议 / 能力 | 状态与特性开关 | 方向与核心特性 |
| --- | --- | --- | --- |
| **P1 · 已落地** | **既有协议收口与 Snell v6** | 已落地（基础图 / `trojan` / `anytls` / `snell`） | 固定目的 UDP 入站（`fixed-udp`）；Trojan / AnyTLS 叠加 WS / HTTPUpgrade / gRPC 传输；Snell 出站 v4/v6、入站 v5/v6（TCP/UDP、HTTP/TLS 混淆、v6 `mode` 与多用户 `users`） |
| **P1 · 已落地** | **SSH 隧道（`ssh`）** | 已落地（`ssh`） | 出站；SSHv2 传输层、`curve25519-sha256`、`aes-gcm`/`chacha20-poly1305`、`ed25519`/ECDSA/密码认证、严格 HostKey 指纹校验、`direct-tcpip` 多路复用 |
| **P1 · 已落地** | **现代 HTTP 代理（H2/H3）与 NaiveProxy（`naive`）** | 已落地（`naive`） | 出站 + 入站；HTTP/2 & HTTP/3 `CONNECT` 多路复用（H2 自动回落 H1.1）、HTTP/3 `CONNECT-UDP`、双向 `padding` 抗流量分析填充 |
| **P2 · 已落地** | **ACME 自动证书（`acme`）与 L4 SNI 分流** | 已落地（`acme` / `sni-demux`） | HTTP-01 / TLS-ALPN-01 / DNS-01 自动签发续签 + 无解密四层 SNI 同端口多路复用分发 |
| **P2 · 已落地** | **DNS 传输补齐（`dhcp` / `mdns`）** | 已落地（`dns-dhcp` / `dns-mdns`） | `dhcp` 动态发现上游 DNS；`mdns` 解析局域网 `.local` 服务与主机名 |
| **P2 · 已落地** | **服务端运维与内存守护** | 已落地（`derp-server` / `ssmapi` / `memory-budget`） | 独立 DERP 中继服务（`derp-server`）、SS-2022 多用户管理接口（`ssmapi`）与低内存水位自保看门狗（`memory.watchdog`） |
| **P3 · 已落地** | **OpenVPN（`openvpn-client` / `openvpn-server`）** | 已落地（`openvpn`） | 顶层 L3 端点（用户态/`system` TUN）；mTLS + `AES-256/128-GCM`/`ChaCha20-Poly1305` + `tls-crypt-v2` + `SOFT_RESET` 轮换 + `.ovpn` 导入 + 专属 VPN DNS |
| **P3 · 已落地** | **OpenConnect（`openconnect`）** | 已落地（`openconnect`） | 顶层 L3 端点（用户态/`system` TUN）；mTLS + HTTPS/CSTP / DTLS 1.2 自动回退 + `group`/cookie/TOTP/HOTP + 专属 VPN DNS |
| **P3 · 已落地** | **反向穿透入站 & L3 物理桥接（`bridge`）** | 已落地（`reverse-tunnel` / `bridge`） | 无公网 IP 边缘隧道反向接入；虚拟流量透明桥接至物理二/三层接口 |
| **P4 · 已落地** | **Tor 匿名分流出站** | 已落地（`tor`） | 对接外部本地匿名路由进程的轻量封装（SOCKS/Control 桥接），保持主二进制体积与审计面收敛 |

---

## 3. 十二项内核增强能力（均已落地）

结合桌面端、移动端与小内存 VPS 服务端的一线部署实践，以下 12 项核心增强能力已全部接入内核：

> **核心不变量约束（零隐式 DNS 活动）**：无论新增何种规则集、IP 条件或 `dns.reverse-mapping`，流量路由匹配阶段始终严格坚持“**除非显式配置 `action = "resolve"`，否则绝不隐式发起任何 DNS 网络查询**”（详见 [routing-dns-and-state.md](../design-principles/routing-dns-and-state.md)）。`dns.reverse-mapping` 严格限于纯内存零 I/O 被动查表；缺失 IP 的域名目标在遇到 `ip_cidr` / GeoIP 规则时按三态逻辑静默跳过，绝不阻塞或泄漏本地 DNS 查询。

| 编号 | 领域 | 增强项 | 落地要点 |
| --- | --- | --- | --- |
| **K1** | **DNS / 路由** | **`dns.reverse-mapping` 被动反向域名映射** | 配置层与运行时已完整打通，纯内存零 I/O 被动索引既有 DNS 应答，在纯透明 TUN（不依赖 FakeIP）场景下按真实域名命中路由规则 |
| **K2** | **规则集与三级 HTTP 客户端** | **三级 `http-clients` 架构 + 托管式 `inline`/`local`/`remote` 规则集** | 确立顶层 `http-clients` 实体池、`route.default-http-client` 与单规则集微观覆盖三级模型；内置远程规则集持久化缓存、后台 `ETag 304` 与原子路由快照热切换 |
| **K3** | **可观测与排障** | **常驻内存环形日志缓冲（`log-ring`）与单连接全链路详情查询** | 生产常驻低噪级别时仍保留有界 FIFO 环形日志；控制面提供 `/v1/logs`（快照/实时流/级别与关键词过滤）及 `/v1/connections/{id}` 全链路详情 |
| **K4** | **部署与 CLI 运维** | **工作根目录 `-D <dir>`、`-C <dir>` 目录加载与重载硬排空护栏** | `-D <dir>` 对齐服务数据目录支持原生相对路径；`-C <dir>` 加载目录内 `*.kdl`；校验重载硬排空上限；`nexus rule explain` 支持 DNS+路由一体化交互断言 |
| **K5** | **移动弱网与多接口容灾** | **多接口并行容灾拨号与移动续航护栏** | 单接口零开销直通；多接口弱网切换触发并行回退并维持快速记忆窗口；支持按出站配置 `tcp-keep-alive`、`connect-timeout` 与移动端 `exclude-package` |
| **K6** | **TUN / nftables** | **Linux TUN `exclude-mptcp` 与配置化 `multi-queue`** | Linux `auto-redirect` nftables 支持放行 MPTCP 子流；`multi-queue`（`IFF_MULTI_QUEUE`）已在配置与内核层开放 |
| **K7** | **路由 `reject` 策略** | **精细 `reject` 模式（`default` RST/ICMP vs `drop`）与 `no-drop` 防风暴限流** | 支持面向纯 IPv4 出口对 IPv6 瞬时回发 TCP RST / ICMP Unreachable 加速 Happy Eyeballs，默认提供防风暴限流并可显式 `no-drop` |
| **K8** | **DNS 缓存与记录过滤** | **全场景持久化 DNS 缓存 + `AAAA`/`HTTPS`/`SVCB` 空 `NOERROR` 快捷过滤** | `message-cache-directory` 支持有界写缓冲以降低闪存磨损；支持 `query-type` 符号名（含 `HTTPS(65)`/`SVCB(64)`）与零记录 `predefined rcode="NOERROR"` |
| **K9** | **抗干扰数据面** | **`route-options` 轻量 TLS Record 分片（`tls-record-fragment`）、TCP 分段与 `tcp-prefix`** | 在自研 TLS 写入层对 ClientHello 执行可配置 Record 分片，零外部依赖应对基础明文 SNI 过滤 |
| **K10** | **TLS 信任与同端口复用** | **全协议 `certificate-sha256` 固定、顶层 `certificate` 信任库热重载与 L4 SNI 无解密分流** | 证书 SHA-256 固定覆盖全部 TLS/QUIC 协议并统一 CA 根库热更新；搭配 ACME 与只读静态托管支持单端口多服务承载 |
| **K11** | **时钟健壮性** | **内置轻量 SNTPv4 时钟偏移校准服务（`ntp`）** | UDP SNTPv4 维护单调偏移量，保护无 RTC 路由器与时钟漂移环境下的 SS-2022（30s 时间窗）与 TLS 有效期校验 |
| **K12** | **资源、网关与弱网优化** | **协议感知 UDP NAT 自适应超时、Endpoint `on-demand`、Hy2 端口跳跃、网关规则与 `dashboard-root`** | 协议感知 NAT 超时、Endpoint 空闲自动休眠、Hy2 周期端口跳跃、`source-mac-address` ARP 邻居查询、声明式 `network-namespaces` 与只读 `dashboard-root` 静态托管 |

---

## 4. 跨平台内核原语与四端 GUI 同步架构

跨平台 OS 原语与四端 GUI 统一复用 `/v1/*` HTTP 控制面、`/metrics` 与本地 IPC，严格维持外壳与 C++26 内核进程隔离：

| 端侧 / 层次 | 载体与工程目录 | 已落地基线 | 持续深化方向 |
| --- | --- | --- | --- |
| **Desktop GUI（Linux / Windows）** | `desktop/`（Slint + C++26 `import std;` + CMake） | 接入 `/v1/logs`、`/v1/connections/{id}`、概览速率折线、`Rule Explain`、`CoreSupervisor` `-D` 托管、原生托盘、全协议/7 类 L3 端点编辑器、`.ovpn` 导入与零遗留 Workspace v2 Schema | Windows Wintun / 系统服务安装器、Linux `systemd --user` 联动、可视化规则集与 DNS 规则编辑器、安装包签名与自动更新 |
| **Android GUI & Bridge** | `android/`（Kotlin + Jetpack Compose Material3 + `:core-bridge`，零 JNI） | `AndroidKdlBuilder` / `NexusVpnService`（KDL 2.0、Captive Portal 放行）、`/v1/logs` 与连接详情、全协议/L3 端点编辑与 `.ovpn` 导入、自适应布局、`TileService` + `ScreenStateMonitor` 续航联动 | `aarch64-linux-musl` 自动化 APK 打包校验、离线规则集状态卡片、低电/计费网策略切换面板 |
| **Apple GUI & Bridge（macOS / iOS）** | `apple/`（Swift 6 + SwiftUI + `NexusCoreBridge` + `NexusSharedUI` + `NEPacketTunnelProvider`） | `HttpControlClient` 接入 `/v1/logs` 与 `/v1/connections/{id}`、macOS `LogsPane`、跨平台 `NodeEndpointEditorSheet` 手动代理节点与 L3 端点编辑器、`.ovpn` 导入、零遗留 v2 Schema、App Group `-D` 目录与 `NetworkPathWatcher` | Darwin `utun` 原生直通联调、Xcode Network Extension 签名工程模板、macOS `SMAppService` 后台守护一键管理 |
| **通用 Web Dashboard** | `web/`（pnpm + Vite + Lit，静态产物接入 `dashboard-root`） | 单页控制台（概览、策略组切换/测速、连接列表与详情、内存环形日志检索、端点/协议展示与只读诊断），由 `control-http` 静态沙箱托管 | 规则命中实时流视图、ACME 证书有效期与 `ssmapi` 多用户计量只读面板 |
| **跨平台核心 OS 原语** | `src/{logging,state,control_api,packet,platform}/`（`[target.'cfg(...)'.build] sources`） | Linux / Darwin / Win32 日志、状态锁、文件持久化、`platform.socket_fast_io`、控制面 HTTP、Named Pipe / UDS 与原生 TUN 适配器已落地 | 持续扩展多平台 CI 交叉编译与发布打包矩阵验证 |

---

## 5. 演进阶段总览

- **第一至四阶段（核心内核增强 + P1–P4 全协议矩阵 + 全端工具链统一，已完成）**：落地 **K1–K12**、**P1–P4 全部协议与服务**（`fixed-udp`、`ssh`、`naive`、`acme`、`sni-demux`、`dns-dhcp`/`dns-mdns`、`derp-server`、`ssmapi`、`memory.watchdog`、`openvpn`、`openconnect`、`reverse-tunnel`、`bridge`、`tor`），全端统一为 **Clang (`llvm@23.1.6`) + C++26 Modules（`libc++` 静态链接）** 与 `mcpp >= 2026.11.21.1` 多平台工程化。
- **第五阶段（去前缀收拢、遗产清理与全端存储/边界硬化，已完成）**：拆除过渡模块与历史前缀，淘汰 `SOCKS4`/`SOCKS4a` 与 `smux-v1` 等弱安全/历史兼容路径，统一全静态 `musl + mimalloc` 发行构建与 Apple 守护进程打包清单，确立 **Core 无数据库 + 客户端统一 SQLite 3（WAL）与 Workspace v2** 及 [四支柱配置边界](../architecture/config-boundary.md)。
- **第六阶段（现代协议彻底完善、`endpoints` 断代重构与能力对齐，已完成）**：全部 Wave 4A/4B/4C 工程落地——自研 TLS 1.3/1.2 客户端 mTLS 与服务端 TLS 1.3 mTLS、主配置顶层 7 类 `endpoints` 断代重构（收口至 `src/relay/endpoints/` 并彻底移除 `src/endpoint/` 与 `nexus endpoint`）、OpenVPN/OpenConnect/Tailscale（零静态 pin 自动引导与证书提供者）/MASQUE/Snell v6 补齐、废弃字段彻底清理（`endpoint-independent-nat`/`gso`/`independent-cache`/`download_detour`）、`platform.socket_fast_io` 跨平台解耦，以及 `.ovpn`/现代订阅导入与四端 GUI（含 Apple 手动节点/端点编辑器）贯通，详见 [protocol-parity-and-singbox-plan.md](protocol-parity-and-singbox-plan.md)。
