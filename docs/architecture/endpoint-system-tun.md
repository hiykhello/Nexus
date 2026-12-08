# 7 类顶层 `endpoints` 跨平台系统态 TUN（`system #true`）架构规范

本文定义主配置顶层 7 类 `endpoints`（`wireguard`、`tailscale`、`openvpn-client`、`openvpn-server`、`openconnect`、`masque-client`、`masque-server`）在 Linux、macOS 与 Windows 上创建并接管操作系统原生 TUN 网卡（`system #true`）的统一抽象、防环回策略、热重载边界与实机验收清单。

---

## 1. 全端点跨平台支持矩阵

全部 7 类端点在支持对应构建特性的前提下（默认 `profile-sidecar` 默认仅包含客户端代理与 `wireguard` / `masque-cli` 用户态；完整开启全部 7 类及原生 `system #true` 需启用 `tailscale-outbound`、`openvpn`、`openconnect`、`masque-ip-server` 等特性）均支持用户态 L3 栈（`system #false`，默认）与系统态 OS TUN（`system #true`）：

| Endpoint 类型 | Linux (`LinuxTun` + Netlink) | macOS (`DarwinTun` `utun`) | Windows (`WindowsTun` Wintun + IP Helper) | Android (`aarch64-linux-musl`) / iOS |
| --- | --- | --- | --- | --- |
| `wireguard` | 支持 | 支持 | 支持 | 显式失败（Android 侧车及 iOS 均由系统 VPN 宿主托管） |
| `tailscale` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `openvpn-client` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `openvpn-server` | 支持 | 支持 | 支持 | 显式失败（仅宿主服务端） |
| `openconnect` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `masque-client` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `masque-server` | 支持 | 支持 | 支持 | 显式失败（仅宿主服务端） |

---

## 2. 核心抽象：`EndpointSystemTunDevice`（`packet.endpoint_tun`）

位于 `src/net/tun/`（模块 `packet.endpoint_tun`，实现置于 `src/net/packet/endpoint_tun_{plan,linux_net,linux_nonet,darwin,windows,stub}.cpp`），由 `[target.'cfg(...)'.build]` 按目标平台条件编译，零业务层宏污染：

```text
EndpointConfig ─▶ RoutePlan (地址/包含路由/排除路由)
                      │
         ┌────────────┼────────────┐
         ▼            ▼            ▼
    Linux Backend  Darwin Backend  Windows Backend
   LinuxTun+Netlink utun+RouteCmd  Wintun+IpHelper
         │            │            │
         └────────────┴────────────┘
                      ▼
             EndpointTunPort（统一异步就绪 + 批量收发 + 动态重配）
```

### 接口与不变量

1. **零休眠 OS 就绪与唤醒（`wait_readable` + `wake`）**：
   - Linux：`eventfd(EFD_NONBLOCK | EFD_CLOEXEC)` + `poll({tun_fd, wake_fd})`；
   - macOS：非阻塞自管道 + `poll({utun_fd, wake_fd})`；
   - Windows：手动重置 Win32 `Event` + `WaitForMultipleObjects({wintun_read_event, wake_event})`；
   - 严禁在等待/排空路径使用 `sleep_for`。
2. **批量零分配收发**：每次唤醒最多连续非阻塞读取 `32` 个三层 IP 包，复用预分配包缓冲，避免按包堆分配；`write_packet` 直接注入内核/驱动。
3. **原子动态重配置（`reconfigure(EndpointTunConfig)`）**：
   - 响应 `openvpn-client` 的 `PUSH_REPLY`、`openconnect` 的 CSTP 协商下发、`tailscale` 的 `MapResponse` / Exit Node 变更及 `masque-client` 的 `CONNECT-IP` 地址租约更新；
   - Linux 通过 `TunNetworkLease::replace` 原子切换，macOS/Windows 执行新配置应用失败回滚，绝不破坏宿主原有默认路由。
4. **RAII 确定性撤销**：`close()` 与析构严格先 `wake()` 并等待收发循环完全排空退出，随后反向撤销本实例添加的所有路由、地址与网卡句柄。
5. **非特权闭环测试替身**：同模块提供 `LoopbackEndpointTunDevice`，供所有单元测试在无特权下完整验证路由规划、`PUSH_REPLY` 重配与双向 IP 转发。

---

## 3. 配置约束与防环回路由规则

1. **命名与唯一性校验（`src/app/config/`）**：
   - 省略 `interface-name` 时赋予协议级默认值（`wg0`、`ts0`、`ovpn0`、`ovpns0`、`oc0`、`masque0`、`masques0`；macOS `utun` 由内核分配并回写真实接口名）；
   - 同份配置中所有 `system #true` 端点及路由式 `tun` 入站禁止出现重复的非空 `interface-name`。
2. **外层载体与 `detour` 自动排除（防自环）**：
   - 自动将当前已解析的隧道外层对端 IP（WireGuard peer、OpenVPN remote、OpenConnect gateway、MASQUE authority/server、Tailscale control/DERP）及非 L3 `detour` 下一跳主机的 `/32` 或 `/128` 纳入 `exclude_routes`，同时尊重用户显式 `route-exclude` 列表；
   - `masque-client system #true` 不允许经 L3 隧道端点（`wireguard` / `tailscale` / `openvpn-client` / `openconnect` / `masque-client`）再做无效 L3 嵌套 `detour`。
3. **DNS 协同**：`openvpn-client`、`openconnect` 与 `tailscale` 的系统态运行时仍将对端推送 DNS 与搜索域同步发布至 `VpnDnsRegistry`（附带 `config_generation` 与 `executor_id`）。

---

## 4. 运行时装配、热重载边界与控制面观测

1. **运行时托管（`src/app/tools/`）**：
   - `EndpointSystemTunRuntime`（`cli.endpoint_system_tun`）统一托管客户端系统态端点（`wireguard`、`tailscale`、`openvpn-client`、`openconnect`）；
   - `MasqueTunRuntime` 与 `MasqueIpServer` 升级至 `EndpointSystemTunDevice`，消除 Linux 独占限制；MASQUE 与 OpenVPN 出站拨号按解析候选顺序遍历全部端点（MASQUE 同时复用连接池）；
   - `OpenVpnServerRuntime`（`openvpn-server system #true`）通过 `OpenVpnServerHost::send_ip_to_dest` 与租赁池按目的 IP O(1) 查找并跨三平台驱动系统 TUN；
   - `Tailscale` 后台网络工作线程 `TunApplyWorker` 基于 `EndpointSystemTunDevice` 实现，移除 Linux `netlink`/`epoll` 硬绑定。
2. **统一重载兼容性契约（`system_endpoints_reload_compatible`）**：
   - 配置中任何 `system #true` 端点（7 类任一）或 `masque-server` 发生新增、删除、重排、参数变更、下级 `detour` 链变更或相关密钥轮换（`system_endpoint_secrets_fingerprint`），热重载接口明确拒绝并返回 `409 restart_required`；
   - 纯 `system #false` 端点（含用户态 `openvpn-server`）维持安全热重载与双槽轮换能力。
3. **控制面可观测性（`/v1/endpoints` 与 `/v1/health`）**：
   - 每一行独立反映其自身 `system`（`true`/`false`）、`interface_name`、运行态与独立健康状态（单个实例故障不影响同类型健康实例的指标报告）。

---

## 5. 合入后 macOS / Windows 实机特权验证清单

Core 单元测试已在无特权环境下完整覆盖规划、状态机与内存环回转发。代码合入且双端构建产物就绪后，需在真机管理员权限下逐项完成以下实机验证：

- **Windows 11/10 (x64, Wintun + 管理员终端)**：
  1. 确认同目录存在签名版 `wintun.dll`，分别以 `system #true` 启动 7 类端点；
  2. 验证 `Get-NetAdapter` 可见对应适配器及正确 MTU/IPv4/IPv6 地址，`route print` 可见目标/排除路由且外层服务器 `/32` 绕行生效；
  3. 触发 `openvpn-client` `PUSH_REPLY` / `openconnect` CSTP 路由下发与 `tailscale` Exit Node 切换，确认动态重配生效且业务连通无环回；
  4. 分别执行正常 `Ctrl+C`/`nexus stop` 与强制终止恢复，确认 `route print` 中本实例路由与 Wintun 适配器完全消失、宿主默认网络无残留污染。
- **macOS (arm64/x64, `sudo` CLI `utun` 场景)**：
  1. 以特权运行独立 Core CLI 启动 7 类 `system #true` 端点，确认内核自动分配 `utunN` 且 `ifconfig utunN` 与配置 MTU/IP 一致；
  2. 检查 `netstat -rn` 确认目标前缀、`redirect-gateway`（覆盖双半段 `/1` 路由）及外层对端排除主机路由准确；
  3. 验证动态路由下发（OpenVPN/OpenConnect/Tailscale/MASQUE）后实测流量互通与 DNS 解析；
  4. 验证安全退出与控制面 `409 restart_required` 契约后，`netstat -rn` 与 `ifconfig` 无残留 `utun` 路由条目。
