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

| 上游仓库 | 跟踪分支 | 当前水位 Commit | 已落地对照基线 | 待追踪候选项（验证稳定后直修接入） |
| --- | --- | --- | --- | --- |
| **SagerNet/sing-box** | `testing`（`v1.15.0-alpha.x` / dev） | `10f38883`（2026-12-09 复核） | 7 类顶层 `endpoints`、全平台 `system #true` TUN、Snell v6、VLESS/Hy2/TUIC/MASQUE、FakeIP 瞬时写入重试与 TUN FakeIP UDP 代理、EDNS0 标准选项与并发双栈 DNS、`RuntimeRouteMode` 隔离、默认 PQ 浏览器指纹与 pin-only 叶证书验证、Windows Wintun 事件唤醒与即时关闭唤醒、Apple NE `sleep`/`wake` 与 Android Doze 退眠唤醒恢复 | Tailscale 重认证交互与后续增量 |
| **SagerNet/sing-tun** | `dev` | `95b95fdb`（2026-12-06） | 全平台 TUN、`ENOBUFS`/`ENOMEM`/`EINTR` 全链路可恢复读/写、`nftables` `NFT_EXPR_BITWISE` 掩码保留外部 `fwmark`、link-local 绕过与 `include_uids`/路由过滤优先于 53 端口劫持、禁止伪造 FakeIP ICMP 回包 | `strict_route` 禁用协议族不可达规则演进 |
| **XTLS/Xray-core** | `main` | `919d0ae8`（2026-12-09 落地） | VLESS Vision/REALITY/XHTTP/XUDP、出站 TLS ClientHello 分片、REALITY `ML-DSA-65` 后量子证书签名/验签（`mldsa65-seed-file`/`mldsa65-verify` + `nexus generate mldsa65`）、`VLESS Encryption`（`mlkem768x25519plus` 1-RTT/0-RTT/`native`/`xorpub`/`random` + `nexus generate vless-enc`）、`FinalMask` 正交 TCP/UDP 流量遮罩全协议接入（VLESS 入/出站、Trojan、AnyTLS、TUIC QUIC）与 Provider URI/Clash/sing-box/Workspace v2 适配 | Xray-core 后续 XHTTP / FinalMask / 后量子增量演进 |
| **MetaCubeX/mihomo** | `Alpha` | `88001617`（2026-12-04） | Clash YAML 导入、Provider 刷新、FakeIP 热重载保活、Linux `/proc` `ENOENT`/`ESRCH` 安全扫描、DERP WebSocket 101 严格校验、ShadowTLS v3 多记录 PQ ClientHello、TUIC ECH 重试、切网取消在途 DNS 查询 | `Alpha` 分支后续增量与桌面代理绕过边角 |
| **tailscale/tailscale** | `main` | `5bab2a00`（2026-12-09 落地） | 零静态 Pin `/key` 引导、动态 `DERPMap`、MagicDNS、DoQ IP-SAN、停机窗口拦截延迟 `MapResponse` / `Device::closed_` / 取消 `/key` 与退避定时器、DERP `CallMeMaybe` 与未知端点动态 NAT 穿透、多 Home DERP 抖动抑制（EWMA 平滑 + 最小绝对差值 + 驻留窗口）、ACME P-384 密钥与 CSR 轮换 | 后续 `tailscale/tailscale` 增量演进 |
| **apernet/hysteria** | `master` | `383bf22f`（2026-11-28） | Salamander、`ngtcp2` / `nghttp3` 承载、端口跳跃、TUN 普通/FakeIP UDP 多包 `QuicProbe` 重组队列、直连 UDP 按流有界域名缓存 | 后续 MTU/PMTU 上游演进 |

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

## 五、Round 2 实查与直修记录（2026-12-06）

针对 6 个上游截至 2026-12-06 的全部增量提交与 Round 2 待跟进队列共抽取 **28 项高信号边界用例** 完成源码级比对：

### 1. 已确认安全（10 项，无需改动）
- `sing-box 91d02ecc / 6c56164f` AnyTLS 控制帧写超时已在 `Writer::mutex_` 锁内通过 `corosio::timeout` 计算与执行（`anytls/writer.cppm`）
- `sing-box 30de5968 / 37e45026` Multiplex `min_streams` 与入站 h2mux/smux 并发上限（`1..1024` + `NGHTTP2_REFUSED_STREAM`）均已强制生效
- `sing-tun 5c21dcee` `strict_route` 仅对启用协议族安装规则且保留 `priority 0 lookup local`
- `sing-tun 52c86338 / 2e931e3a` TUN IPv4/IPv6 分片重组与发送 headroom 隔离安全
- `mihomo 2be2f089 / 53f61d42` XHTTP 全部使用单调 `steady_clock` 并在复用前清理过期/失败连接
- `mihomo fc3bd703` 规则编译与全部匹配路径均强制 ASCII 小写化域名
- `mihomo ba0cfd09` Hysteria 2 `UdpReassembler::feed` 对 `FragCount` 不一致立即 `discard` 并返回 `malformed`
- `mihomo faf5a5e0` 无动态 sniffer 负缓存 `skipList`，零字节 EOF 仅影响单连接
- `mihomo 100ff73a` 无硬编码默认 `fake-ip-filter` 拼写错误
- `sing-box 0163b13c`（ShadowTLS 部分）ShadowTLS 握手在建连阶段同步完成且受显式超时约束

### 2. Round 2 确认缺陷并已直修（18 项）
1. **FakeIP 瞬时 WAL/压缩失败回滚重试**（`sing-box 632c8dd4 / ce46d469`）：`state/fakeip.cpp` 移除永久 `failed_` 锁死与丢行回滚，截断回 `pre_wal_bytes` 并将 `flushing_count_` 回滚至 `pending_count_` 退避重试，`fakeip_state.cpp` 改为告警记录错误。
2. **切网取消在途 DNS 查询与连接池重置**（`mihomo 5807ee08`）：`MessageCache::cancel_and_clear()`、`dns_shared::FlightGroup`/`Coordinator` 非终止 `reset_network()` 及 DoT/DoH2/DoH3/DoQ 池主动重置接入 `Server::apply_memory_reclaim` 与 `DnsMessageRuntime::reset_network()`。
3. **DoH2 ALPN-h2 错退 HTTP/1.1 与 DoH3/Naive H3 初始化边界**（`sing-box 0ecc4544 / 367c7bf3`）：`doh_pool.cpp` 禁止 `multiplexed()` 流回落 `stream->fresh()`；`doh3_pool.cpp` 将握手前连接隔离在 `connecting_`；`naive_outbound_h3.cppm` 为 `commit()` 增加 RAII `retire_conn` 守卫防止 OOM 触发 `std::terminate()`。
4. **DHCP DNS 切网失效与接口/`socket_mark` 继承**（`sing-box 8a2d192c`、`sing-tun bec2c394`）：`DhcpServerCache::reset_network()` 清空保留状态立即重探；DHCP DNS 与 `DirectLocalLookup`/`LocalCoordinatedResolver` 继承 `SocketBinding`（含 `interface_name` 与 `socket_mark`）。
5. **Linux `/proc` 扫描 `ENOENT`/`ESRCH` 竞态**（`mihomo 0976eb6a`）：`src/relay/process_owner_linux.cpp` 在进程瞬时退出时仅跳过该 PID，不再提前 `return` 丢弃已收集归属。
6. **DERP WebSocket 101 头严格校验**（`mihomo 4ffa6eea`）：`svc_derp.cpp` 在回写 `101` 前强制校验 `HTTP/1.1`、拒绝非法/重复头、`Connection: Upgrade`、`Sec-WebSocket-Version: 13` 与精确 16 字节 Base64 `Sec-WebSocket-Key`。
7. **ShadowTLS v3 多记录 PQ `X25519MLKEM768` ClientHello**（`mihomo 7e73a944`）：新增 `ClientHelloAssembler` 重组跨 TLS 记录 ClientHello（入出站双向支持）。
8. **Snell v4/v5/v6 首次回复超时收敛**（`sing-box 0163b13c`）：暴露 `reply_pending()`，首包回复期改用 `profile.timeout` 替代 300s 空闲超时。
9. **TUIC ECH 密钥轮换重试**（`mihomo 88001617`）：`tuic::Client` 暴露 `ech_retry_configs()`，出站认证按 Hysteria 2 模式支持 2 次 ECH 重试。
10. **入站 UDP socket 缓冲区统一调优**（`sing-box ed616415`）：补齐 `open_and_bind_udp_listener`、TPROXY、HTTP/3、XHTTP/3、DNS UDP、SOCKS5 UDP 与修复 `tuic_inbound_hooks.cppm` 传 `, 0` 空操作及 Windows 句柄截断。
11. **设备地址变更强制清理活跃 UDP socket**（`sing-box 39d112d7`）：切网时触发 `Hysteria2`、`l3_tunnel`（WireGuard/OpenVPN/OpenConnect）、`TUIC`、`Naive H3`、`MASQUE` 主动关闭活跃过期 UDP 会话，`network-change` 控制命令同步下发至全部监听与端点。
12. **nftables 位掩码保留外部 `fwmark` 与规则顺序修正**（`sing-tun 52085130 / bac70f9e / 55804479 / ded7984c / f8032978 / bec2c394 / bd12fb60`）：`nftables_encode.cpp` 升级 `NFT_EXPR_BITWISE` 非零 XOR 读写保留外部 mark 位，新增源/目的 link-local 绕过，将 `include_uids` 与 `!output` 本地/排除网段规则前置到 53 端口劫持之前，并同步 `tun_default_policy.cppm` `FRA_FWMASK`。
13. **端点/服务端 TUN 可恢复读错误重试**（`sing-tun 64d6ac79`）：`endpoint_system_tun.cpp`、`openvpn_server_tun.cpp`、`masque_ip_server.cpp`、`tun_pump.cppm` 统一把 `EAGAIN`/`EWOULDBLOCK`/`EINTR`/`ENOBUFS`/`ENOMEM` 视为可恢复错误。
14. **禁止对不可转发的 FakeIP 伪造 0ms ICMP 回包**（`sing-tun 2b85095e`）：`tun_udp_proxy.cppm` 仅响应 TUN 本机地址 `matches_local` 的 ICMP Echo。
15. **TUN 普通与 FakeIP UDP 多包 `QuicProbe` 重组队列**（`Hysteria2 #1693`）：新增 `tun_udp_quic.cppm`（每流有界 8 包 / 256 KiB）与 `UdpAliasFlow::pending_packets` 覆盖多包后量子 Chrome `X25519MLKEM768` QUIC Initial 嗅探。
16. **直连 UDP 每流有界 `(domain, port)` 缓存**（`Hysteria2 #1728`）：新增 `net::UdpDomainCache`（16 项 LRU、30s TTL、路由/切网版本同步与发送失败失效），接入 `stream_datagrams::Server` 与 SOCKS5 `udp_ordered()`。
17. **Tailscale 停机窗口拦截与完整状态清理**（`Tailscale f1f5ef11 / 717ac8d7`）：`MapSink`/`control_application::run` 检查 `stopping`、`Device::closed_` 拒收停机后 `install`、`Runtime::cancel_all` 同步取消 `/key` 连接与退避定时器、失败唤醒待决 `/machine/set-dns`。
18. **Tailscale DERP `CallMeMaybe` 与未知端点动态 NAT 穿透**（`Tailscale 87e4d400`）：`discovery.cppm` 实现 `CallMeMaybe`（`0x03`）编解码并经 DERP 对端点未知的 peer 限速发送，`Device::deliver_relay` 拦截分发 Disco 帧，`Paths::receive` 先验签解密再接纳有效新源 Ping。

## 六、Round 3 全量比对与直修记录（2026-12-08）

对照 `SagerNet/sing-box` 全链路 DNS、TUN、路由模式、TLS 与代理协议边界完成第三轮实查并直修落地（提交 `5a1c165`、`5d46b67`、`ed6f9dd`）：

1. **DNS EDNS0、FakeIP、DoH 与双栈并发**（`5a1c165`）：响应校验与缓存放行常见标准服务端 EDNS0 选项（`COOKIE=10`、`PADDING=12`、`EDE=15`）及 `DO=1`（仍拒绝未知选项与错配 ECS）；本地合成传输（`hosts`/`mdns`/本地 `tailscale`）回显最小 OPT 记录；FakeIP 接受 `AD|CD`/下划线/`DO=1`/入站 EDNS0 并在未配 `ipv6-pool` 时对 `AAAA` 返回合成 `NOERROR/NODATA`；本地 hosts 跳过合法带作用域链路本地 IPv6；DoH 剥离 `Content-Type` 附加参数；`CoalescedDualResolver` 改用 `capy::when_all` 并发执行 `A`/`AAAA` 解析（实测 25ms RTT 场景冷解析延迟 `-49.3%`）。
2. **路由模式一致性、TUN FakeIP UDP 代理、嗅探与跨平台唤醒**（`5d46b67`）：`RuntimeRouteMode` 在 `select`/健康选路/在线 TUN 重载间保持单一共享指针并挂载至 `endpoint_server`，跨模式切换/重启保留显式 `global-outbound` 并在变更时清空 DNS 缓存，防止 `hijack-dns` 场景下规则级选项泄漏到 `global`/`direct` 模式；支持 IP 目标 TCP 的 `sniff`+`resolve`、纯 UDP 嗅探跳过 TCP 预读、服务端先发端口保留既有嗅探字段；补齐 `TunHost`/`TunFakeIp` 完整 FakeIP UDP 代理出站（含 UoT 封帧、回包地址重写、进程元数据与流量路由记录）与 `find-process` 生效；在 TCP worker、`TunHost`、`Hysteria2Host`、`TuicHost` 全量接入 `TrafficRegistry::set_close_wake` 即时关闭唤醒，并以 Wintun 读事件 + `capy::BoundWake<corosio::io_context>` 替代 Windows `TunEventWait` 空桩。
3. **默认 PQ 浏览器指纹、pin-only 叶证书验证与协议收口**（`ed6f9dd`）：浏览器/随机 uTLS 指纹未显式指定 `key-exchange` 时默认启用 `X25519MLKEM768`，HTTP CONNECT 与 Naive TLS 尊重配置的 `key-exchange`；`certificate_trust.cpp` 支持自签/无锚叶证书的 pin-only 叶证书/SPKI SHA-256 验证并强制校验有效期（拒绝过期、错钉与仅中间证书命中）；修正固定 UDP 入站与 H3 `CONNECT-UDP` 的 UoT 请求封帧、Mux/H2Mux 停机排空屏障、TUIC/MASQUE/OpenVPN 多候选端点遍历及 Hysteria 2 物理/分层双层静默检查，并统一接入 `WorkerEpoch`/`reap_context`/`pinned_egress` 同时裁剪 22 组死隧道存根。

## 七、Round 4 实查与直修记录（2026-12-09）

完成 Xray-core 后量子与正交遮罩全协议收口，以及 Tailscale / ACME / 移动端睡眠唤醒剩余候选项清零：

1. **Xray-core 后量子与 `FinalMask` 全协议落地**：
   - REALITY `ML-DSA-65` 后量子证书签名/验签（`mldsa65-seed-file` / `mldsa65-verify` / `nexus generate mldsa65`）；
   - `VLESS Encryption`（`mlkem768x25519plus` 1-RTT/0-RTT、`native`/`xorpub`/`random`、零 TLS 与 TLS 叠加、`nexus generate vless-enc`）；
   - 正交 `net.finalmask` 覆盖 VLESS 入/出站、Trojan、AnyTLS（`UnifiedConnector` TCP 分片/`tlshello`/HTTP 头）与 TUIC QUIC（`FinalMaskDatagramPort` 保留无遮罩 UDP GSO 批处理零退化，支持 Salamander + 6 类 UDP 头 + Noise）；
   - `src/app/provider/` 补齐 URI（`pqv`/`encryption`）、Clash YAML、sing-box JSON 与 Workspace v2 编解码与零 TLS KDL 输出，并通过双进程全链路 6 场景 E2E（`tests/vless_pq_finalmask_e2e.py`）与 `tests/provider_pq_vless_unit.cpp` 验证。
2. **Tailscale 多 Home DERP 抖动抑制**（`src/protocols/vpn/tailscale/derp_selector.{cppm,cpp}`）：新增 EWMA RTT 平滑（`rtt_ewma_alpha = 0.35`）、最小绝对延迟差值门槛（`home_hysteresis_min_delta = 5ms`）与健康驻留窗口（`home_min_dwell = 15s`），同时在当前 Home 故障或控制面下发 `HomeParams`/`DERPMap` 变更时立即清零驻留确保秒级切换。
3. **ACME P-384 密钥与 CSR 轮换**（`src/protocols/service/acme/`、`src/app/config/services.cpp`、`src/app/tools/svc_acme.cpp`）：`EcAccountKey` 与 `generate_csr` 全面支持 `KeyType::p256`（`ES256`）与 `KeyType::p384`（`ES384`），支持 KDL `key-type "p256"|"p384"` 配置及 PEM 自动曲线识别。
4. **Apple NE & Android Doze 睡眠唤醒恢复**：`NexusPacketTunnelProvider.swift` 重写 `sleep()`（休眠前 `clearCache()`）与 `wake()`（同 SSID 唤醒主动触发 `notifyNetworkChange` 与内存水位检查）；`NexusVpnService.kt` 在退出 Android Doze（`wasIdle && !idle`）时主动触发 `notifyNetworkChange` 清理半开 socket 与过期 DNS 池。
