# mcpp 工作区与构建参考

Nexus 使用 `mcpp`（`>= 2026.11.21.1`）多包工作区统一组织所有 C++26 Modules、跨平台构建视图、特性裁剪与离线锁定依赖。包边界和可选 API 约定见[模块与可选功能](../development/module-feature-policy.md)，源码目录结构见[源码目录规划](../architecture/source-tree.md)。

## 1. 工具链与编译优化档位

- **统一工具链**：Clang（`llvm@23.1.6`）+ 静态链接 `libc++` + C++26 Modules（`import std;`），零 `-freflection`。
- **优化档位**（`mcpp.toml` 与全部 6 个 `mcpp/*/mcpp.toml` 一致）：
  - `[profile.release]` / `[profile.size]`（默认发布档）：`opt = "z"`（`-Oz`）、`lto = true`、`strip = true`；官方发行构建进一步叠加两阶段 LLVM PGO（`scripts/build-core-pgo.sh` / `scripts/build-core-pgo.ps1` + `scripts/pgo-train-loopback.py`），同步兼顾极致二进制体积与热路径吞吐。
  - `[profile.speed]`：可选吞吐档（`opt = 3`, `lto = true`, `strip = true`）。
  - `[profile.ci]`：CI 回归构建档。
- **工作区工程配置**：启用 `[build] target_budget = "24GiB"`、`[workspace.profile.dev] bmi_cutoff = "ignore-locations"`、共享 PGO 构建插件 `mcpp/pgo-plugin/`（`nexus.mplugin.pgo`，`host-module = true`）、`[target.'cfg(...)'.build] sources` 跨平台源码路由、`[target.'cfg(not(os = "linux"))'.test]` 平台测试裁剪、`module :private;` 高频模块私有分片、隔离测试夹具包 `tests/fixtures/`（`nexus-fixtures`）与 `[pack]` 发行资产打包。

## 2. 发布 Profile 与跨平台构建入口

### 聚合特性 Profile

| Profile | 定位与覆盖 |
| --- | --- |
| `profile-embedded` | 精简现代客户端（面向移动端扩展 / 低内存路由器） |
| `profile-sidecar` | 跨端非 root 客户端侧车（Android / Darwin / Windows 默认消费） |
| `profile-client-only` | 精简桌面侧车档（不含服务端入站与重型运维组件） |
| `profile-linux-uring` | Linux 旗舰全功能配置（唯一 Linux 聚合 Profile，编译启用 `io_uring`，运行期默认自动探测 `io_uring -> epoll` 回退，支持 `NEXUS_IO_BACKEND=auto\|io_uring\|epoll` 覆写） |

各单项协议与子系统特性（`crypto`、`tls`、`ktls`、`vless`、`ss2022`、`trojan`、`anytls`、`http2`、`http2-tls`、`hy2-cli`、`tuic`、`masque-*`、`wireguard-*`、`tailscale-*`、`tun-inbound`、`dns-fakeip`、`srs`、`control-http`、`metrics-openmetrics`、`test-bins` 等）均可独立按需组合，完整支持范围见[代理内核支持矩阵](../planning/proxy-kernel-support-matrix.md)与[QUIC 依赖边界](quic-dependencies.md)。

### `mcpp/` 独立跨平台构建入口（6 个）

- `mcpp/linux-musl-mimalloc`：全静态 `x86_64` / `aarch64` Linux `musl + mimalloc` 发行产物
- `mcpp/android-arm64`：Android `aarch64-linux-musl` 侧车与核心库
- `mcpp/ios-arm64`：iOS `arm64` Network Extension 静态核心库
- `mcpp/darwin-arm64`：macOS `aarch64-macos` 核心库与侧车
- `mcpp/windows-x64`：Windows `x86_64-windows-msvc` 核心库与可执行文件
- `mcpp/host-consumer`：独立外部消费者嵌入校验入口（验证 `relay.host` 与 `TunHost`）

## 3. 常用构建与测试命令

离线验证要求本地缓存已包含 `mcpp.lock` 锁定的全部依赖归档：

```sh
# 最小基础图构建与模块图校验
MCPP_VERIFY_MODGRAPH=1 mcpp --offline --locked build --target x86_64-linux-gnu --strict

# Linux 旗舰全功能构建（生产产物与测试夹具二进制）
mcpp --offline --locked build --target x86_64-linux-gnu --features profile-linux-uring nexus
mcpp --offline --locked build --target x86_64-linux-gnu -p nexus-fixtures --features profile-linux-uring,test-bins

# 运行核心单元与子包测试
mcpp --offline --locked test --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p protocol-tests --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p dns-tests --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p http2-tests --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p tls-tests --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p tun-tests --target x86_64-linux-gnu --strict
```

## 4. 依赖锁定与精确补丁

第三方源码描述符、归档 SHA-256 与补丁均集中维护于 `3rdparty/mcpp-index/`、`3rdparty/patches/` 与 `mcpp.lock`，由 `mcpp --locked` 与 `tests/mcpp_sidecar_isolation.py` 强制校验：
- **BoringSSL `libcrypto`**、**`nghttp2`**、**`ngtcp2`**、**`nghttp3`**、**`BLAKE3`**、**`argon2`**、**`mimalloc`**、**`glaze-kdl`**、**`ngcpp/proxy`**、**`capy`** 与 **`corosio`** 全部经固定源码归档与精确补丁离线构建；各上游保留补丁清单与复验要求见[上游问题与补丁边界](../development/upstream-issues.md)。
- 第三方接口统一经 `3rdparty/modules/` 封装为无前缀命名模块导出，见[第三方模块封装](third-party-modules.md)。

## 5. 工作区成员与隔离测试图

| 工作区成员 | 职责与测试范围 |
| --- | --- |
| 根包 `nexus`（`src/tools/`） | CLI（`nexus`）、Thin C ABI（`include/nexus/core_c_api.h`）与 HTTP/UDS 控制面 |
| 基础叶子包（`containers` / `functional` / `utility` / `encoding`） | 固定容量容器、SBO 函数包装、安全擦除与编解码 |
| 核心子包（`platform` / `crypto` / `protocols` / `policy` / `dns` / `dns-shared` / `tun` / `relay-runtime` / `udp-runtime` / `udp-shared` / `endpoint`） | 平台抽象、密码原语、各代理协议、路由程序、多视图 DNS 与 FakeIP、用户态 TUN、转发调度与 L3 端点 |
| 常规测试包（`nexus-fixtures` / `deps-tests` / `protocol-tests` / `dns-tests` / `tls-tests` / `http2-tests` / `tun-tests` / `ss-udp-tests` / `fakeip-tests`） | 独立测试夹具二进制、CPO/帧对齐/密码向量、协议编解码、DNS/FakeIP、TLS 1.3/1.2 与 OpenSSL/Go 互通、HTTP/2 预算、双栈 TUN 与 SS UDP |
| 隔离故障注入图（`proxy-fault-tests` / `proxy-preload-tests` / `ss-udp-owner-fault-tests` / `uot-client-tests` / `chain-client-tests`） | 独立 feature 门控的启动异常回滚、会话抛异常、allocator 边界、`LD_PRELOAD` 系统调用故障、连接放弃析构顺序与 `--wrap` 链接期故障注入（`scripts/mcpp-link-faults.py`） |

**测试图隔离纪律**：所有故障注入回调、`LD_PRELOAD` shim 与测试夹具单元均严格隔离在专用测试包或测试 feature 下，绝不编入生产构建图；网络测试驱动通过命令行参数、`NEXUS_TEST_BINARY` / `NEXUS_TEST_FIXTURE_DIR` 或 `MCPP_BIN_<NAME>` 显式接收匹配产物路径。增量模块重建由 `python3 tests/mcpp_module_incremental.py` 持续回归。
