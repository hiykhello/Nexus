# Nexus 源码结构与包边界说明

本文描述 Nexus 仓库当前的目录组织、mcpp 工作区划分与 C++26 模块依赖约束。

---

## 一、顶层目录结构

```text
Nexus/
├── mcpp.toml                 # mcpp 根工作区与根二进制/核心库包（nexus）配置
├── include/nexus/core_c_api.h # 面向 Apple Extension / 嵌入式宿主 Thin C ABI 头文件
├── 3rdparty/
│   ├── modules/              # 第三方 C++26 无前缀模块封装（capy/corosio/glaze/boringssl/blake3/nghttp2/ngtcp2/nghttp3）
│   ├── patches/              # 固定上游补丁（capy / corosio / boringssl / ngtcp2）
│   └── mcpp-index/           # 本地 mcpp xpkg 包索引覆盖（Linux / macOS / Windows 多平台元数据与固定 SHA-256）
├── src/                      # 内核工作区源码与叶子基础包（均无 namespace = "nexus" 前缀）
│   ├── containers/           # containers（containers.*：inplace_vector/byte_ring/ring_queue/flat_hash_map/flat_id_map/lru_slab/cache_index）
│   ├── functional/           # functional（functional：function_ref/move_only_function/copyable_function）
│   ├── utility/              # utility（utility：atomic_shared_ptr/scope_exit/secure_zero/tls_fingerprint）
│   ├── encoding/             # encoding（encoding.base64 / base64_key / endian / hex / json）
│   ├── platform/             # platform（OS 文件、IP、socket_fast_io 非阻塞快路径、进程归属、Unix Socket、Netlink/resolved 等）
│   ├── crypto/               # crypto（BoringSSL libcrypto 原语封装）
│   ├── rules/                # policy（配置映射、规则集与 RouteProgram 路由引擎）
│   ├── dns/                  # dns（DNS 视图、UDP/TCP/DoT/DoH/DoQ/DoH3/VPN DNS 查询与 FakeIP 支持）
│   ├── dns-shared/           # dns-group-core（共享 DNS 缓存核心与视图协调器）
│   ├── tun/                  # tun（包栈、TCP/UDP 与 TUN 驱动）
│   ├── relay/                # relay-runtime（入站/出站分发、会话接管与服务端运行时）
│   │   └── endpoints/        # 统一 7 类 L3 端点运行时（WireGuard/Tailscale/OpenVPN/OpenConnect/MASQUE、vpn_dns_registry 与引导装配）
│   ├── udp-runtime/          # ss-udp-runtime（SS-2022 UDP 入站生命周期管理）
│   ├── udp-shared/           # dns-group-udp（UDP 运行时共享 DNS 适配）
│   └── ...                   # 各协议、传输、provider、service、状态、日志、TLS/QUIC 与 CLI/C ABI 工具子目录
├── tests/                    # 核心单元/夹具源码、test.* 测试模块、deps-tests（tests/deps/）及验证脚本
├── mcpp/                     # 独立构建视图与多平台消费者包（linux-musl-mimalloc/host-consumer/android-arm64/darwin-arm64/ios-arm64/windows-x64）
├── scripts/                  # 代码行数检查、QUIC/BoringSSL/nghttp2/Corosio 生成、Web 控制台嵌入、XCFramework 与构建打包脚本
├── desktop/                  # Linux/macOS/Windows 桌面端与 Slint UI、C++ 桥接及 Desktop CTest
├── android/                  # Android App 与 Kotlin CoreBridge
├── apple/                    # macOS/iOS Swift 6 Package（NexusCoreBridge、NexusSharedUI、NexusMenuBarApp 手动节点/端点编辑器与测试）
├── web/                      # Web 控制台前端工程
└── docs/                     # 架构、配置、构建、开发规范与规划文档
```

---

## 二、工作区基础包与模块层次

工作区成员按叶子包到上层运行时逐级单向依赖：

1. **第三方封装模块（`3rdparty/modules/`）**：`blake3.cppm`、`boringssl.cppm`、`capy.cppm`、`corosio.cppm`、`glaze.cppm`、`nghttp2.cppm` 与由 `scripts/mcpp-quic-modules.py` 生成的 `ngtcp2.cppm` / `nghttp3.cppm` 直接导出同名无前缀命名模块及命名空间（`blake3`、`boringssl`、`capy`、`corosio`、`glaze`、`nghttp2`、`ngtcp2`、`nghttp3`）；C++ 测试辅助模块导出 `test.*`。
2. **通用容器、函数对象与工具叶子包**：
   - `containers`（`src/containers/`）：提供 `containers.inplace_vector`（定长内联顺序容器与 `containers::erase`/`erase_if`）、`containers.byte_ring`、`containers.ring_queue` 与 `containers.cache_index`。
   - `functional`（`src/functional/`）：基于 `proxy.v4` 提供 `functional::{function_ref, move_only_function, copyable_function}`（后两者为 32B SBO）。
   - `utility`（`src/utility/`）：提供 `utility::atomic_shared_ptr`、`utility::scope_exit` 与跨平台常量栅栏擦除原语 `utility::secure_zero`。
   - `encoding`（`src/encoding/`）：提供 `encoding.base64`、`encoding.base64_key`、`encoding.endian`、`encoding.hex` 与 `encoding.json`，供规则、WebSocket、配置与代理会话统一导入。
3. **平台抽象包（`platform`，`src/platform/`）**：提供 `platform.ip_address`、`platform.os_fs`、`platform.process_owner`、`platform.socket_fast_io`（跨平台非阻塞套接字探测与快路径收发，按 `socket_fast_io_posix.cpp` / `socket_fast_io_windows.cpp` 条件编译，消除业务层对 `<sys/socket.h>` / `MSG_DONTWAIT` 的直接依赖）、`platform.unix_socket`（非 Windows 条件编译）、Netlink/resolved（`platform.netlink_abi` / `platform.dbus_wire` / `platform.resolved_bus`）与各平台 TUN/批量 UDP 后端适配。
4. **核心运行时与协议目录**：
   - 协议与基础设施模块（归属 `src/`，`protocols` 包）：`anytls/`、`config/`（含 `endpoints*.cpp` 7 类端点与 `certificate-providers` 解析）、`control_api/`、`coro/`、`http/`、`http2/`、`hysteria2/`、`logging/`、`masque/`、`memory/`、`naive/`、`net/`、`openconnect/`（CSTP/DTLS/mTLS/TOTP/HOTP）、`openvpn/`（AEAD/`tls-crypt-v2`/`SOFT_RESET` 双槽轮换/服务端/`ovpn_parser`）、`packet/`、`provider/`、`quic/`、`reality/`、`rulefile/`、`service/`（ACME/NTP/DERP 等）、`shadowsocks/`、`shadowtls/`、`snell/`（v4/v5/v6 + TLS obfs + 多用户）、`sniff/`、`socks5/`、`ssh/`、`state/`、`tailscale/`（零静态 pin 自动引导、动态 `DERPMap`、MagicDNS 与证书提供者）、`tcp/`、`tls/`（含 TLS 1.3/1.2 客户端 mTLS 与 TLS 1.3 服务端 mTLS）、`tools/`、`transport/`（`grpc/`、`httpupgrade/`、`mux/`、`websocket/`、`xhttp/`）、`trojan/`、`tuic/`、`udp/`、`uot/`、`vision/`、`vless/`、`wireguard/`、`xudp/`。
   - 上层引擎与装配：`crypto`、`policy`、`dns`、`tun`、`relay-runtime`（含 `src/relay/endpoints/` 统一 7 类 L3 端点运行时与 `vpn_dns_registry`，单向依赖 `tun`）、`ss-udp-runtime` 与 `src/tools/`（含 `core_c_api.cpp`）。原独立 `src/endpoint/` 包已彻底移除并收口至 `src/relay/endpoints/`。

---

## 三、模块解耦保障

1. **依赖单向化**：叶子基础包（`containers`、`functional`、`utility`、`encoding`）仅向 `platform`、核心域包与测试单向输出；`crypto` 仅被 `tls` 和协议内部依赖，不向上泄漏底层头文件或宏定义。
2. **禁止跨包直含内部源码**：各子包通过各自 `mcpp.toml` 声明的命名模块接口交互，禁止通过相对路径直接将其他目录的 `.cppm`/`.hpp` 加入 `sources` 或使用 `#include`。
3. **平台条件编译隔离（拒绝业务层 `#ifdef` 蔓延）**：Windows/Darwin/iOS/Linux 专属实现统一通过 `[target.'cfg(...)'.build]` 在 `src/platform/mcpp.toml`、`src/dns/mcpp.toml`、`src/crypto/mcpp.toml`、`src/relay/mcpp.toml` 与根 `mcpp.toml` 中按平台分拆源文件（`*_posix.cpp` / `*_linux.cpp` / `*_darwin.cpp` / `*_windows.cpp`），上层业务与转发模块只调用窄平台模块接口，禁止在业务逻辑中散落 `#ifdef _WIN32` / `#include <sys/socket.h>` 污染跨平台代码。
4. **构建与依赖锁定守卫**：依赖变更后通过原生 `mcpp --locked` 与 `tests/mcpp_sidecar_isolation.py` 验证固定归档、模块接口、生成源码列表与 `profile-sidecar`/`profile-embedded` 特性隔离边界。
