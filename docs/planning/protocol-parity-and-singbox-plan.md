# 现代协议完善、`endpoint` 统一重构与 `sing-box` v1.15 完整兼容规划

更新：2026-12-03。本文基于 [ADR 0008](../decisions/0008-protocol-priorities-and-vmess-deprecation.md)、[代理内核支持矩阵](proxy-kernel-support-matrix.md) 与当前最新 `sing-box`（`v1.14.7` / `v1.15.0-alpha.16` 源码与文档）逐项核对，沉淀下一阶段（Wave 4）的协议完善、`endpoints` 断代重构、废弃字段彻底清理及跨端贯通方案。

---

## 1. 范围边界、排除清单与必须删除的废弃字段

### 1.1 核心原则

- **纯现代协议栈闭环**：保留矩阵内的所有现代代理、L3 隧道端点与服务全部补齐至生产闭环（消除配置有字段但工厂未接通、需手填静态 pin/IP、内核已支持但转换器/GUI 未暴露三类断层）。
- **严格零历史包袱（Clean Breaking Cutover）**：尚处预发布阶段，凡新架构（主配置顶层 `endpoints`）与已废弃/计划废弃字段一律**直接断代切换并彻底删除**，不保留任何旧语法、旧命令入口或双轨兼容层；仓库示例、测试、文档与四端生成器同步迁移。
- **严格对齐 `sing-box` v1.15 现行模型**：直接对齐 `sing-box` 1.14/1.15 的现代顶层结构（`log`、`dns`、`ntp`、`certificate`、`certificate_providers`、`http_clients`、`network_namespaces`、`endpoints`、`inbounds`、`outbounds`、`route`、`services`、`experimental`），彻底拒绝历史版本与待移除字段。

### 1.2 明确排除协议（长期不引入）

- **过时/弱安全代理**：经典 Shadowsocks（AEAD-2017 / 流密码）、ShadowsocksR（SSR）、VMess、Hysteria v1、SOCKS4/SOCKS4a、Proxy Protocol。
- **小众或停更协议**：Juicity、Mieru。
- **历史 VPN 封装**：OpenVPN 历史 CBC 套件（`AES-*-CBC` / `BF-CBC`）、LZO/LZ4 压缩、L2 `tap` 模式。
- **非核心外设/专用云服务（不在本轮范围）**：`usbip-client`/`usbip-server`、`ccm`/`ocm`、`v2ray_api`（`cloudflared` 与 `tailcat` 留作独立可选评估项）。

### 1.3 必须直接删除并拒绝的 `sing-box` 已废除及计划废除字段

依据 `sing-box` v1.15 `docs/deprecated.zh.md`、`experimental/deprecated/constants.go` 与全部 `option/*.go` 中的 `schema:"omit"` 清单，以下所有已移除及计划在 1.16/1.17 移除的字段**全部删除，转换器遇到时显式报错拒绝（Nexus 自身 KDL 中对应的历史镜像字段同步清理）**：

| 版本阶段 | 必须直接删除的字段 / 行为 | 现行替代模型 |
| --- | --- | --- |
| **1.6–1.10 已移除** | `shadowsocksr`、`proxy_protocol` / `proxy_protocol_accept_no_header`、`route.geoip` / `route.geosite`、`rules[].geoip\|geosite\|source_geoip`、`rule_set_ipcidr_match_source`、`experimental.clash_api.{cache_file,cache_id,store_mode,store_selected,store_fakeip}`、TUN `inet4_*` / `inet6_*` 分栈字段 | `rule_set`、`rule_set_ip_cidr_match_source`、全局 `cache_file`、TUN 统一 `address` / `route_address` / `route_exclude_address` |
| **1.11（1.13 移除）** | 特殊出站 `outbounds[type="block"\|"dns"\|"wireguard"]`；入站 `sniff` / `sniff_override_destination` / `sniff_timeout` / `domain_strategy` / `udp_disable_domain_unmapping`；`direct` 出站 `override_address` / `override_port`；TUN `gso` 与 `endpoint_independent_nat`（**同步清理 Nexus `src/config/tun.cpp` 的 `endpoint-independent-nat` / `gso`**） | 路由 `action`（`reject`/`hijack-dns`/`sniff`/`resolve`/`route-options`）、顶层 `endpoints`、TUN `udp_mapping` + `udp_filtering` |
| **1.12（1.13/1.14 移除）** | 旧式 DNS 服务器格式（`address` / `address_resolver` / `address_strategy` / `address_fallback_delay`、顶层 `dns.fakeip` 块）；`dns.rules[].outbound`；出站/拨号 `domain_strategy`；缺省 `route.default_domain_resolver`；ECH 旧字段 `pq_signature_schemes_enabled` / `dynamic_record_sizing_disabled`；旧 `hysteria` `recv_window_*` / `max_conn_client` / `disable_mtu_discovery` | 显式 `type` 的 `dns.servers[]`（含 `type="fakeip"`）、`route.default_domain_resolver` 与 `domain_resolver` |
| **1.14 废弃（1.16 移除）** | 远程规则集 `download_detour`；远程规则集隐式默认 HTTP 客户端；内联 `tls.acme`；DNS 规则动作 `strategy`；DNS `rule_set_ip_cidr_accept_empty` 与无 `match_response` 的旧版 DNS `ip_cidr`/`ip_is_private`；`dns.independent_cache`（**同步清理 Nexus `src/config/dns.cpp` 的 `independent-cache`**）；`cache_file.store_rdrc` / `rdrc_timeout` | 显式 `http_clients` + `route.default_http_client` + 规则集 `http_client`；顶层 `certificate_providers`；DNS `match_response`；`cache_file.store_dns` |
| **1.15 废弃（1.17 移除）** | TUN `stack` 参数（`gvisor`/`mixed`/`system`）；路由规则动作中的数字格式 `fallback_delay` | 内置唯一自研 TCP/IP 栈（不接受 `stack`）；持续时间字符串（如 `"300ms"`） |

---

## 2. `endpoints` 抽象彻底重构（单轨唯一真相源，不向后兼容）

### 2.1 对齐 `sing-box` v1.15 的 7 类 L3 Endpoint 体系

`sing-box` v1.15 已将全部具备双向 L3 语义的 VPN/IP 隧道统一归入顶层 `endpoints[]`（共 7 类），并配套专属 VPN DNS 传输类型（`tailscale` / `openvpn` / `openconnect`）：

| Endpoint 类型 | 运行形态（`system` TUN vs 用户态 L3 栈） | 配套 DNS / 证书能力 |
| --- | --- | --- |
| `wireguard` | 支持用户态与系统 TUN；多 peer、WARP `reserved`、`on-demand` | — |
| `tailscale` | 支持用户态与系统 TUN；Noise TS2021、DISCO/STUN、DERP、Exit Node、Subnet、ACL | `dns` 类型 `tailscale`（MagicDNS）、`certificate-provider` 类型 `tailscale` |
| `openvpn-client` | 支持用户态与系统 TUN；UDP/TCP（含 `detour`）、多远端、mTLS、`on-demand` | `dns` 类型 `openvpn`（消费推送 DNS 与 search domain） |
| `openvpn-server` | 支持用户态与系统 TUN；多客户端接入、证书/口令认证、路由与 DNS 推送 | — |
| `openconnect` | 支持用户态与系统 TUN；HTTPS/CSTP + DTLS、mTLS、`on-demand` | `dns` 类型 `openconnect`（消费推送 DNS 与 search domain） |
| `masque-client` | 支持用户态与系统 TUN；CONNECT-IP（H1/H2/H3）、`advertise-routes`、`on-demand` | — |
| `masque-server` | 支持用户态与系统 TUN；CONNECT-IP 服务端（H1/H2/H3）、租约分配与路由广播 | — |

*(注：MASQUE `CONNECT-UDP` 仍是 HTTP/3 代理能力，归入 `http` 现代 H1/H2/H3 代理入出站或 `masque` UDP 出站；L3 `CONNECT-IP` 统一收口到 `masque-client` / `masque-server` 端点。)*

### 2.2 断代清理要求（零双轨包袱）

在主配置 `schema-version 1` 中确立与 `inbounds`、`outbounds` 并列的顶层 **`endpoints`** 块作为上述 L3 端点的**唯一配置与运行抽象**：

1. **彻底删除旧语法与独立双轨入口**：
   - 删除 `outbounds` 中的 `type="wireguard"`、`type="tailscale"`（含强制外置 `endpoint-file` 与单实例限制）、`type="openvpn"`、`type="openconnect"`；
   - 删除 `inbound "tun" { connect-ip-outbound ... }` 的间接 MASQUE L3 挂接及独立的 `nexus endpoint check|run` 子命令与孤立 `endpoint.kdl` 双套解析器；
   - 统一由主配置 `nexus check` / `nexus run` 校验、启动、排空与观测，并共享统一的 L3 Endpoint 公共字段（`system`、`interface-name`、`mtu`、`udp-mapping`、`udp-filtering`、`udp-nat-max`、`udp-timeout`、`on-demand`）。
2. **统一路由命名空间**：`endpoints` 中每个命名端点与 `outbounds` 共享唯一 tag 命名空间（禁止重名），可直接作为路由 `to` 目标、策略组成员或 `detour` 上游；同时允许同一份配置内联声明多个同类端点。
3. **热重载边界明确**：系统态 TUN 设备与内核路由变更归入 `restart_required`；纯用户态端点与 peer/规则刷新按安全热重载分级执行。

---

## 3. 自研 TLS 客户端 mTLS 握手（基础底座）

当前 `src/relay/openvpn_outbound.cpp` 与 `src/relay/openconnect_outbound.cpp` 均因缺少客户端 mTLS 握手而在工厂初始化阶段直接拒绝 `client-cert-file` / `client-key-file`。

自研 `src/tls/` 已有 `ServerCredential`（PEM 证书链与私钥加载及签名）和 `ClientAuth::client_finished(preceding)` transcript 接口，补齐路径清晰：

1. **凭据抽象（`src/tls/`）**：提炼共享凭据签名能力提供 `tls::ClientCredential`（支持 ECDSA P-256/P-384、Ed25519、RSA-PSS，析构执行 `crypto::cleanse`）；同步支持 PEM 内联与绝对路径文件加载。
2. **TLS 1.3 客户端 mTLS**：在 `src/tls/client_flight.*` 与 `client_handshake.*` 中解析服务端 `CertificateRequest`（type `13`），校验签名算法交集，在 `ClientFinished` 前发送客户端 `Certificate`（含 `certificate_request_context`；无匹配时按 RFC 8446 发送空链）与 `CertificateVerify`（`"TLS 1.3, client CertificateVerify"`），更新 transcript。
3. **TLS 1.2 客户端 mTLS**：在 `src/tls/tls12_client.*` 中处理 `CertificateRequest`，在 `ClientKeyExchange` 后、`ChangeCipherSpec` 前发送客户端 `Certificate` 与 `CertificateVerify`。
4. **全链路接入**：打通 `tls::ShapedClientProfile` 与各协议 TLS 客户端配置，并对齐 `sing-box` v1.15 的全量证书固定（`certificate-sha256` / `peer-fingerprint`）。

---

## 4. OpenVPN、OpenConnect、Tailscale 与 Snell 彻底完善

### 4.1 OpenVPN（`openvpn-client` & `openvpn-server` + `dns` `openvpn`）

1. **客户端端点（`openvpn-client`）**：
   - 接通 TLS 客户端 mTLS（支持 PKI 证书、口令及证书+口令双因素认证）；
   - **在线密钥轮换（`CONTROL_SOFT_RESET_V1`）**：握手后保留控制信道状态，支持双槽 `key_id` 平滑切换及 `reneg-sec` / `renegotiate-bytes` / `renegotiate-packets`，不中断 L3 活跃流；
   - **协议完备度**：补齐 `AES-128-GCM`、`tls-crypt-v2`（`CONTROL_HARD_RESET_CLIENT_V3` + `WKc`）、`auth-token`、`multi-remote`（`servers` + `remote-random`）、`mss-fix`、`pull-filters`、`explicit-exit-notify`、`system` TUN 与用户态双形态；
   - **`.ovpn` 直接导入**：在 `src/provider/` 新增 `.ovpn` 解析器（覆盖指令与 `<ca>/<cert>/<key>/<tls-auth>/<tls-crypt>/<tls-crypt-v2>` 内联块），转换为 Nexus `endpoints` KDL；
   - **推送 DNS 接入**：新增 `dns` 服务器类型 `openvpn`（绑定 `endpoint`，显式控制 `accept-default-resolvers` / `accept-search-domain`）。
2. **服务端端点（`openvpn-server`）**：复用 `src/openvpn/` 控制信道、TLS 服务端握手（支持 `verify-client-certificate: require|optional|none`）、`tls-auth`/`tls-crypt`/`tls-crypt-v2`、`DATA_V2` AEAD、`PUSH_REPLY` 下发与多客户端 IP 租约池，补齐服务端接入闭环。

### 4.2 OpenConnect（`openconnect` + `dns` `openconnect`）

1. 接通 TLS 客户端 mTLS（含 `peer-fingerprint` 与可选系统信任库控制）；
2. 加固 CSTP / DTLS 1.2 密钥轮换、DPD 超时自动回退、断线重建清理与 `on-demand`；
3. 补齐企业登录能力（`auth-group`、`cookie`、`form-entries`、TOTP/HOTP 令牌与严格日志脱敏），新增 `dns` 服务器类型 `openconnect`。

### 4.3 Tailscale（`tailscale` + `dns` `tailscale` + `certificate-provider` `tailscale`）

1. **零静态 Pin 开箱引导**：`control-url` 默认 `https://controlplane.tailscale.com`（支持任意 Headscale URL）；省略 `control-address` 时自动 DNS 解析、省略 `ca-file` 时使用系统信任库、省略 `control-key` 时自动请求 `GET /key?v=<capver>` 拉取公钥（显式 `control-key` 仍保留用于私有强固定）；
2. **动态 `DERPMap` 与自动监听**：省略静态 `derp` 时自动消费 `MapResponse` 下发区域与节点并探测选择 `home_derp`；`listen-port` 默认 `0` 自动绑定；用户态模式不要求系统 `interface-name`；
3. **生态闭环**：内联多实例进入顶层 `endpoints`；对接 `dns` 类型 `tailscale`（`accept-default-resolvers` / `accept-search-domain`）与 `certificate-provider` 类型 `tailscale`。

### 4.4 Snell（对齐 `sing-box` v1.15：v4/v5 + **Snell v6**）

依据 `sing-box` v1.15 `option/snell.go` 与文档：Snell v5 非 QUIC 线规与 v4 一致（故出站 v4 / 入站 v5 已经互通），**真正的新一代版本是双向 Snell v6**（以流量整形 `mode: default|unshaped|unsafe-raw` 替代旧式 HTTP 混淆，要求 12–255 字节 PSK）：

1. 补齐 **Snell v6 双向协议实现**（入站支持 `version 5|6`、出站支持 `version 4|6`，支持 `mode` 流量整形、`user-file` / 多用户 `users`、TCP/UDP 与 `reuse`）；
2. 为 v4/v5 补齐 `obfs-mode "tls"`（含 `obfs-host`）并与 `shadowtls` v3 链式组合做端到端回归测试。

### 4.5 其余现代协议与跨平台补齐清单

- **HTTP 代理与 MASQUE**：对齐 `sing-box` v1.15 的 HTTP/1.1 + HTTP/2 + HTTP/3 与 `CONNECT-UDP` 统一模型（出站默认 H2 自动回退 H1、可选 H3），并将 L3 `CONNECT-IP` 收口至 `masque-client` / `masque-server` 端点。
- **路由与 DNS 新特性对齐**：补齐 `dns_server_address` / `dns_search_domain` 路由与 DNS 规则匹配项、路由 `action="bypass"`、`route-options` 持续时间字符串 `fallback-delay`、以及 `cache_file.store_dns`（彻底移除 `store_rdrc` 与 `independent-cache`）。
- **其他现代协议逐项核验**：VLESS（REALITY / Vision / XUDP / `packetaddr` / WS / HTTPUpgrade / gRPC / XHTTP H1-H3）、Trojan、AnyTLS、SS-2022（TCP/UDP/UoT/EIH/`ssmapi`）、Hysteria 2（端口跳跃 / Salamander / Brutal）、TUIC v5、NaiveProxy（H2/H3）、WireGuard/WARP、SSH、ShadowTLS v3、Tor、DERP 服务端、`certificate_providers`（`acme` / `tailscale`）、`http_clients`。
- **Windows Core 编译守卫**：为 `src/relay/{session,session_direct_relay,session_http,session_redirect,http_forward,naive_inbound}.cpp` 与 `tuic_inbound_hooks.cppm` 中的 POSIX `<sys/socket.h>` / `<netinet/in.h>` / `MSG_DONTWAIT` 快路径补齐 `#if !defined(_WIN32)` 守卫，保证 `mcpp/windows-x64` 零错误编译。

---

## 5. `sing-box` v1.15 全量配置转换与四端 GUI 贯通

### 5.1 `sing-box` JSON 转换引擎（`src/provider/singbox_*.cpp`、`nexus convert-config`）

1. **直接清理现有遗留分支**：删除 `singbox_json.cpp` 中的 `outbounds[type="wireguard"|"block"|"dns"]` 与 `singbox_route.cpp` 中的 `geoip`/`geosite` 分支；凡命中 §1.3 所列 1.6–1.15 废弃/待移除字段，全部显式报错拒绝并给出目标替代字段名。
2. **全顶层块完整转换**：覆盖 `log`、`ntp`、`certificate`、`certificate_providers`、`http_clients`、`network_namespaces`、`endpoints`（全部 7 类）、`inbounds`（`mixed`/`socks`/`http`/`tun`/`redirect`/`tproxy` 及受支持现代代理入站）、`outbounds`（全部现代代理含 `shadowtls`/`snell` v4+v6/`tor`/`direct`/`selector`/`urltest`）、`route`（完整 `action`：`route`/`route-options`/`bypass`/`reject`/`hijack-dns`/`sniff`/`resolve`，`rule_set` 含 `http_client`、`default_http_client`、`default_domain_resolver`、`dns_server_address`/`dns_search_domain`）、`dns`（全部 typed servers 含 `local`/`udp`/`tcp`/`tls`/`https`/`quic`/`h3`/`dhcp`/`mdns`/`hosts`/`fakeip`/`tailscale`/`openvpn`/`openconnect`、`match_response`、`evaluate`/`respond`/`race`/`speculative`/`optimistic`）、`services`（`derp`/`resolved`/`ssm-api`）、`experimental.cache_file`（仅 `store_dns`/`store_fakeip`）。

### 5.2 构建档位与四端 GUI 闭环

- **`mcpp.toml` 与 `provider::ProxyNode` / `workspace_emit.cpp`**：扩展节点/端点模型以无损承载 `endpoints`（WireGuard / Tailscale / OpenVPN / OpenConnect / MASQUE）与 `shadowtls` / `snell`（v4/v6），统一接入 `.ovpn` 与 `sing-box` v1.15 导入。
- **四端 GUI**：Desktop / Android / Web 暴露新增协议、端点及 `.ovpn`/`sing-box` 导入；**Apple（macOS / iOS）**补齐手动节点与端点编辑器，实现四端能力对齐。

---

## 6. 分波次实施顺序与验收门禁

1. **前置收口（Wave 3 终态）**：合入 `w3-p4-core-quic-2` → Codex Pass-5 `VERDICT: CLEAN (0C/0H/0M)` → 推送 `origin/main` 并验证 8/8 GitHub Actions CI 全绿。
2. **Wave 4A · 底座与断代重构**：TLS 1.3/1.2 客户端 mTLS；主配置顶层 `endpoints` 统一重构并彻底删除旧 `outbound` VPN/WG 语法、`nexus endpoint` 双轨入口，以及 Nexus KDL 内的 `endpoint-independent-nat` / `gso` / `independent-cache`；补齐 Windows Core POSIX 守卫。
3. **Wave 4B · 协议与端点完善**：OpenVPN（Client + Server + `SOFT_RESET` + `AES-128-GCM` + `tls-crypt-v2` + `auth-token` + `.ovpn` 导入 + `dns` `openvpn`）、OpenConnect（mTLS + DTLS + `dns` `openconnect`）、Tailscale（自动控制面引导 + 动态 `DERPMap` + `dns`/`cert-provider`）、MASQUE（`masque-client`/`masque-server` 端点）、Snell v6 双向实现 + TLS obfs。
4. **Wave 4C · `sing-box` v1.15 全量转换与四端 GUI 贯通**：按 §1.3 严格拒绝全部已废弃/计划废弃字段，落地 `sing-box` v1.15 全块转换引擎、回归测试集及四端（含 Apple 手动编辑器）贯通。
5. **验收门禁**：全量 Core + 协议互通 + `sing-box` v1.15 转换 + ASan/UBSan + 四端测试通过；`./scripts/check-source-lines.sh` 0 违规；Codex 终审 `VERDICT: CLEAN (0C/0H/0M)`；全平台 CI 全绿。
