# Nexus 源码结构与五层包边界规范

本文定义 Nexus 仓库的五层 `src/` 目录架构、mcpp 工作区子包划分、C++26 无前缀命名模块依赖边界与跨平台源拆分规范。

---

## 一、仓库顶层结构

```text
Nexus/
├── mcpp.toml                  # 根工作区与主二进制/核心库包（nexus）
├── include/nexus/core_c_api.h # Thin C ABI 头文件（Apple Extension / 嵌入式宿主）
├── 3rdparty/                  # 第三方无前缀 C++26 模块（modules/）、补丁与本地包索引
├── src/                       # 五层核心内核工作区（src/mcpp.toml + 分层子目录）
│   ├── base/                  # Layer 1：基础库、容器、密码与平台抽象
│   ├── net/                   # Layer 2：传输基础、TLS/HTTP/QUIC、DNS、包栈与规则
│   ├── protocols/             # Layer 3：按家族组织的状态机与线规实现
│   ├── relay/                 # Layer 4：统一转发内核与 L3 Endpoints 运行时
│   └── app/                   # Layer 5：配置、订阅/Workspace 转换、控制面与 CLI/C ABI
├── tests/                     # 单元/夹具/E2E 验证套件与 mcpp 隔离测试
├── mcpp/                      # 目标平台视图与嵌入式消费者包
├── scripts/                   # 行数门禁、代码生成、Web 嵌入与多端打包脚本
├── desktop/                   # Linux/macOS/Windows Slint C++26 桌面端（零虚派发 / 零 Pimpl / 零 OS 宏）
├── android/                   # Android App 与 Kotlin CoreBridge
├── apple/                     # macOS/iOS Swift 6 Package 与 MenuBar/Tunnel App
├── web/                       # Web 控制台前端工程
└── docs/                      # 权威架构、配置、多平台与规划文档
```

---

## 二、`src/` 五层目录与工作区子包

### Layer 1 · `src/base/`（基础设施与平台原语）
- **独立 mcpp 叶子包**：
  - `src/base/containers/`（`containers`）：`inplace_vector`、`byte_ring`、`ring_queue`、`swiss_group`、`flat_hash_map`（`FlatHashMap` / `FlatStringMap`）、`flat_hash_set`、`flat_id_map`、`lru_slab`、`cache_index`、`containers::erase`。
  - `src/base/functional/`（`functional`）：`function_ref`、`move_only_function`、`copyable_function`。
  - `src/base/utility/`（`utility`）：`atomic_shared_ptr`、`scope_exit`、`secure_zero`、`tls_fingerprint`。
  - `src/base/encoding/`（`encoding`）：`base64`、`base64_key`、`endian`、`hex`、`json`。
  - `src/base/crypto/`（`crypto`）：BoringSSL `libcrypto` 原语封装。
  - `src/base/platform/`（`platform`）：`ip_address`、`os_fs`、`process_owner`、`socket_fast_io`、`unix_socket`、`netlink_*`、`resolved_bus` 与 OS 进程/控制台/网络原语。
- **核心附属目录**：`src/base/coro/`、`src/base/logging/`、`src/base/memory/`、`src/base/state/`。

### Layer 2 · `src/net/`（传输、协议底座、DNS 与包栈）
- **核心传输与安全模块**：`src/net/socket/`（原 `src/net/`）、`src/net/tcp/`、`src/net/udp/`、`src/net/tls/`（自研 TLS 1.3/1.2 + uTLS + mTLS）、`src/net/http/`、`src/net/http2/`、`src/net/quic/`、`src/net/transport/`（`grpc`/`httpupgrade`/`mux`/`websocket`/`xhttp`）、`src/net/packet/`、`src/net/sniff/`、`src/net/rulefile/`。
- **同级独立 mcpp 工作区子包（严禁互相嵌套）**：
  - `src/net/udp-shared/`（`dns-group-udp`）与 `src/net/udp-runtime/`（`ss-udp-runtime`）保持兄弟关系。
  - `src/net/dns-shared/`（`dns-group-core`）与 `src/net/dns/`（`dns`）保持兄弟关系。
  - `src/net/tun/`（`tun`）：编排 `../packet`、`../tcp`、`../udp`，含跨平台 `EndpointSystemTunDevice`（`endpoint_tun*.cpp`）。
  - `src/net/rules/`（`policy`）：规则编译与 `RouteProgram` 引擎。

### Layer 3 · `src/protocols/`（协议状态机，按家族内聚）
由 `src/mcpp.toml`（`protocols` 包）按特性按需裁剪编译，内部无任何跨层反向依赖：
- **`src/protocols/proxy/`**：`socks5/`、`shadowsocks/`、`uot/`、`trojan/`、`anytls/`、`shadowtls/`、`naive/`、`snell/`、`ssh/`、`hysteria2/`、`tuic/`，以及 `vless/`（其私有子协议内聚于 `vless/reality/`、`vless/vision/`、`vless/xudp/`）。
- **`src/protocols/vpn/`**：`wireguard/`、`tailscale/`（含跨平台 `TunApplyWorker`）、`openvpn/`、`openconnect/`、`masque/`。
- **`src/protocols/service/`**：`acme/`、`ntp/`。

### Layer 4 · `src/relay/`（转发内核与 L3 Endpoints）
- 保持于 `src/relay/`（独立 `relay-runtime` mcpp 包，单向依赖 `tun`、`dns`、`policy`、`protocols`、`platform` 与 `base/*`）。
- `src/relay/endpoints/` 统一承载 7 类 L3 端点状态机（`wireguard`、`tailscale`、`openvpn-client`、`openvpn-server`、`openconnect`、`masque-client`、`masque-server`）、`vpn_dns_registry` 与系统态 TUN 原生包桥接契约。

### Layer 5 · `src/app/`（应用装配、配置、控制面与宿主入口）
- `src/app/config/`：主配置 KDL 2.0 解析与严格校验（`schema-version 1`）。
- `src/app/provider/`：外部订阅转换（`sing-box` JSON / `.ovpn`）与四端 Workspace v2 合成与端到端加密同步。
- `src/app/control_api/`：本地 `NEXUS/1` IPC、`/v1/*` HTTP REST/SSE/WebSocket 控制面、OpenMetrics `/metrics` 与嵌入式 Web 控制台资源。
- `src/app/tools/`：CLI 子命令、C ABI 导出（`core_c_api.cpp`）、多后端运行时编排（`proxy_run.cppm`）、跨平台 TUN 公共运行态与事件唤醒（`tun_device_runtime_common.cppm`、`tun_event_wait_{linux,posix,windows}.*`）、`OpenVpnServerRuntime` 与统一 `EndpointSystemTunRuntime`。

---

## 三、模块解耦与跨平台约束

1. **严格单向依赖 DAG**：`base/*` → `net/*` → `protocols/*` → `relay` → `app/*`；下层绝不反向包含或导入上层（注：`src/net/rules/mcpp.toml` 中 `policy` 包目前过渡性共同编译配置与订阅/OVPN 解析实现单元，与总清单严格锁定校验保持一致）。
2. **禁止 `nexus.`/`thirdparty.` 历史模块前缀与内部直含**：所有包间交互通过 `mcpp.toml` 声明的命名模块接口完成，禁止相对路径跨包直采实现源码。
3. **跨平台文件分拆（零业务层 `#ifdef _WIN32`）**：OS 差异统一通过 `[target.'cfg(...)'.build]` 在对应 `mcpp.toml` 中按 `*_linux.cpp` / `*_darwin.cpp` / `*_windows.cpp` / `*_posix.cpp` / `*_stub.cpp` 分拆编译；业务逻辑与协议代码只调用窄平台/TUN 模块接口，禁止散落条件宏或原语头文件。
4. **构建与行数门禁**：任何源文件严格遵守 `./scripts/check-source-lines.sh`（硬上限 `500` 行）；所有 `mcpp.toml` 路径与构建锁定由静态校验、`mcpp --locked` 与 `tests/mcpp_sidecar_isolation.py` 守卫。
