# 多内核上游对照与持续演进机制（Upstream Parity Watch）

为了在不引入历史包袱的前提下持续消灭边界缺陷并紧跟前沿抗封锁能力，Nexus 对主流开源代理 / VPN 内核建立**按领域分治、定期巡检、直接调研后直修复**的长期跟踪机制。

---

## 一、上游分域对照矩阵

| 上游内核 | 主责对照领域 | 对 Nexus 的核心价值 | 源码对应区域 |
| --- | --- | --- | --- |
| **sing-box** | 全平台 TUN（Linux / Darwin / Wintun / Android `VpnService` / iOS `NetworkExtension`）、FakeIP、DNS、Rule-Set、通用代理语义与防环回策略 | 跨平台系统网络栈与核心架构的主对照基线 | `src/net/tun/`、`src/net/dns/`、`src/net/rules/`、`src/relay/endpoints/` |
| **Xray-core** | VLESS / Vision / REALITY / XHTTP / XUDP、`FinalMask`（TLS 分片与流量遮罩）、`VLESS Encryption`（`mlkem768x25519plus`）、REALITY `ML-DSA-65` | 现代抗封锁协议原厂规范、后量子抗主动探测与 DPI 边界兼容性 | `src/protocols/proxy/vless/`、`src/net/tls/`、`src/net/transport/xhttp/` |
| **mihomo (Clash Meta)** | Clash YAML / Provider 订阅解析、URL-Test / 健康检查、Sniffer、REST / WS 控制面与桌面端系统代理兼容坑点 | 高频客户端日常体验与真实机场订阅 / 桌面操作系统边界兼容 | `src/app/provider/`、`src/app/control_api/`、`src/net/sniff/`、`src/base/platform/` |
| **Tailscale** | DERP 中继、MagicDNS、`MapResponse` 增量更新、网络切换漫游重连与 Exit Node 防环回 | Mesh VPN 在弱网漫游、NAT 穿透与动态路由下发下的稳定性 | `src/protocols/vpn/tailscale/`、`src/app/tools/tailscale_*` |
| **Hysteria 2** | QUIC 拥塞控制（Brutal/BBR）、Salamander 混淆与多端口跳跃（Port Hopping） | QUIC 高丢包弱网恢复与速率/连接生命周期边界 | `src/protocols/proxy/hysteria2/`、`src/net/quic/` |

---

## 二、三条准入红线（保持内核纯净）

每次对照上游 Release、Security Advisory 或关键 PR 时，仅吸纳满足以下三类之一的内容；**调研确认属于有效边界问题后直接排期/动手修复，不额外复制历史包袱**：

1. **互操作与安全缺陷修复**：握手状态机边界、密码校验、长度与重放限制、句柄/内存/协程泄漏、死锁与数据竞争。
2. **操作系统与弱网边角 Bug**：Linux / macOS / Windows / Android / iOS 的 TUN 创建与路由撤销、scoped IPv6、`DNS`/hosts 读取、`sleep/wake` 恢复与连接半开状态。
3. **高价值且正交的抗封锁能力**：例如 `Xray-core` 的混合后量子（`ML-KEM-768` / `ML-DSA-65`）握手扩展、TLS ClientHello 分片与正交遮罩层。

**明确拒绝项**：
- 绝不为了对齐而引入已淘汰弱密码套件（经典 SS、CBC/RC4、LZO/LZ4、VLESS 明文回退等）。
- 绝不为第三方内核历史配置语法保留核心解析分支或兼容开关（所有外部订阅差异统一隔离于 `src/app/provider/` 转换边界）。

---

## 三、首批上游对照台账

| 上游仓库 | 跟踪分支 | Round 1 水位 Commit | 已落地对照基线 | 待追踪候选项（验证稳定后直修接入） |
| --- | --- | --- | --- | --- |
| **SagerNet/sing-box** | `testing`（`v1.15.0-alpha.x` / dev） | `59097144`（2026-12-03） | 7 类顶层 `endpoints`、用户态与桌面全平台（Linux/macOS/Windows）`system #true` TUN（iOS/Android 走宿主 NetworkExtension / `VpnService`）、Snell v6、VLESS/Hy2/TUIC/MASQUE、TLS 证书固定 | 新版 Android/Apple NE 睡眠恢复、FakeIP 瞬时写入重试、HTTP/2&3 池化连接稳定性 |
| **SagerNet/sing-tun** | `dev` | `f1dd9d4d`（2026-11-30） | 全平台 TUN（Linux/Darwin/Wintun）、`ENOBUFS`/`ENOMEM` 退避、UDP NAT 续期 | `nftables` 掩码保留 `fwmark` 与端口 53 劫持规则顺序优化 |
| **XTLS/Xray-core** | `main` | `919d0ae8`（2026-11-30） | VLESS Vision/REALITY/XHTTP/XUDP、出站 TLS ClientHello 分片；底层已备 `ML-KEM-768` 与 `ML-DSA-44/65/87` 原语 | `FinalMask` 正交外层流量遮罩、REALITY `ML-DSA-65`、`VLESS Encryption`（`mlkem768x25519plus`） |
| **MetaCubeX/mihomo** | `Alpha`（当前 HEAD `faf5a5e0`） | `f7ec2b9a`（Round 1 已核验 `Meta` 至 `f7ec2b9a`；Round 2 起按 `f7ec2b9a..Alpha` 增量对照） | Clash YAML 导入、Provider 刷新、FakeIP 热重载保活、Sniffer、`/v1/*` 控制面与系统代理 | `Alpha` 分支增量、异常订阅容错与桌面代理绕过列表边角 |
| **tailscale/tailscale** | `main` | `945494e3`（2026-12-03） | 零静态 Pin `/key` 引导、动态 `DERPMap`、MagicDNS、DoQ IP-SAN、Exit Node | 漫游切换（Roaming）快速重绑定、多 Home DERP 抖动抑制 |
| **apernet/hysteria** | `master` | `383bf22f`（2026-11-28） | Salamander、`ngtcp2` / `nghttp3` 承载与端口跳跃 | TUN 多包 QUIC Initial 嗅探、直连 UDP 每会话域名缓存、MTU PMTU 边界 |

---

## 四、Round 1 实查与直修记录（2026-12-03）

针对上述 5 个上游截至 2026-12-03 的真实 bugfix 提交共抽取 **21 项高信号边界用例** 完成源码级比对：

### 1. 已确认安全（9 项，无需改动）
- `mihomo #3382` HTTP CONNECT 响应粘连首包尾字节不丢失（`tcp_proxy_handshake.cppm` / `naive_outbound_h2.cppm`）
- `mihomo #3316` 亚毫秒（`<1ms`）URL-Test / Probe 延迟不被误判为失败（`relay/types.cppm` +2 编码）
- `mihomo #3359` SOCKS5 255 字节域名长度无溢出与越界（`protocols/proxy/socks5/parse.cpp`）
- `Xray #7395 / #7413` HTTPUpgrade 与 XHTTP/3 建连失败时的 socket RAII 释放
- `Xray #7291` Linux MPTCP 严格 opt-in、默认关闭（`socket_options.cppm`）
- `Tailscale MagicDNS` MapResponse 增量更新通过不可变快照原子替换，无残留（`magic_dns.cpp`）
- `Hysteria2 v2.14.0` 规则端口 `0-100` / 端口 `0` 严格校验拒绝（`net/rules/validate.cpp`）
- `sing-box 4ad59e59` DHCP DNS 租约瞬时读取竞态保留旧有效服务器（`dhcp_upstream.cpp`）
- `sing-box b64f7fbc` OpenConnect 认证步骤、响应体积与 XML 嵌套上限（`openconnect_outbound.cpp`）

### 2. Round 1 确认缺陷并已直修（7 项）
1. **FakeIP 热重载共享 WAL 线程误停**（`mihomo #3283`）：`src/app/tools/dns_message_runtime.cpp` 退场时改为仅 `flush_store()`，由最终共享 `FakeIpStore` 析构统一停机。
2. **DoQ IP 字面量 SNI 与 IP-SAN 校验**（`Tailscale 0eac94f4`）：`quic_query_runtime.cppm` 对 IP 字面量省略 TLS SNI；`quic_query.cpp` / `quic_query_resumption.cpp` 按 IP vs DNS 正确传入 `PeerNameKind::ip`。
3. **WireGuard `on_demand` 空闲无法休眠**（`sing-box a4e074d0`）：`multi_peer_outbound.cpp` 仅在实际业务包非空或睡眠唤醒时刷新 `last_activity`，排除保活/handshake 干扰。
4. **TUN UDP NAT / 会话回包不续期**（`sing-tun d59a0b9a`）：为 `tun_udp_proxy.cppm`、`tun_fakeip.cppm`、`tun_udp.cppm` 补齐 `relaying = true` 与发送/回包 `touched` 刷新，并让 Tailscale `wireguard_tun.cpp` 在入站 UDP 回包命中时延长 reply 租期。
5. **TUN 写入 `ENOBUFS` / `ENOMEM` 误杀连接**（`sing-tun 385cb33b` / `e6d51516`）：将 `no_buffer_space`、`not_enough_memory` 与 `interrupted` 纳入 `masque_tun.cpp`、`wireguard_tun.cpp`、`masque_ip_server.cpp`、`packet/fd*.cppm` 及 `tun_pump_*.cpp` 的可恢复背压分支。
6. **AnyTLS `finish()` / `send()` 控制帧状态竞态**（`sing-box 2e86d2fa`）：`anytls/session.cppm` 在挂起发送 `Command::fin` 前先标为不可写并走有界写超时，`writer.cppm` 新增持锁后二次校验的 `data_if`。
7. **Naive H2/H3 池化死连接探活与退出排空**（`sing-box 14d7e9ce`）：`naive_outbound_h2/h3` 对复用连接 `open_connect` 设 3s 探活上限并在失败时主动销毁连接再重试；`H3Client` 补齐 `shutdown_and_drain()` 消除取消/提交失败路径上的 `std::terminate()`；`H2ClientStream` 在 `release()/cancel()` 触发 `notify_waiters()`。

### 3. Round 2 待跟进队列（已记录、纳入下轮独立 PR/修复）
- `[Hysteria2 #1693]` TUN UDP（`tun_udp_proxy.cppm` / `tun_fakeip.cppm`）接入多包 `sniff::QuicProbe` 重组队列，覆盖超过单包 MTU 的后量子 Chrome ML-KEM-768 QUIC ClientHello。
- `[Hysteria2 #1728]` `net::stream_datagrams::Server` 与 SOCKS5 `udp_ordered()` 增加有界按流 `(domain, port) -> UdpEndpoint` 缓存，避免关缓存场景下直连 UDP 每包重复解析。
- `[sing-tun bec2c394 / bd12fb60]` `nftables_encode.cpp` 调整端口 53 劫持与链路本地绕过/UID 规则顺序、`DhcpServerCache`/`DirectLocalLookup` 继承 `socket_mark`，并将 `set_meta_mark` 升级为 `NFT_EXPR_BITWISE` 掩码保留外部 `fwmark`。
- `[sing-box ce46d469]` `state/fakeip.cpp` 将瞬时 flush/compaction 失败从永久锁死改为将 `batch` 回滚至 `pending` 重试并向 `fakeip_state.cpp` 上报错误。
