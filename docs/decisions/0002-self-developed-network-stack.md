# 0002：自研 TUN 网络栈与 TLS 指纹引擎

状态：已采纳（密码学底座部分由[决策 0007](0007-boringssl-libcrypto-and-ktls.md)修订）。

## 背景

通用第三方网络栈与 `libssl` 难以在二进制体积、零拷贝数据面、精确 ClientHello 指纹编排及协议边界控制上同时满足代理平台要求。

## 决策

- **自研用户态 TUN 网络栈**：独立实现双栈 IPv4/IPv6 包层、用户态 TCP 状态机与 UDP 映射桥接，不引入重型第三方通用网络栈。
- **自研 TLS 协议状态机与指纹引擎**：独立实现 TLS 1.3 状态机、uTLS 浏览器指纹编排、REALITY 与会话恢复，仅静态链接 BoringSSL `libcrypto` 作为底层密码学原语底座（见[决策 0007](0007-boringssl-libcrypto-and-ktls.md)），不引入第三方 `libssl`。
- **架构边界**：遵循[核心架构原则](../design-principles/core-architecture.md)与[性能与数据面原则](../design-principles/performance-and-datapath.md)，保持组件注册分离、分阶段生命周期、统一流量上下文、规则预判、设备与协议栈解耦及有界内存预算。

## 影响

- TUN 的设备适配、系统网络管理、用户态 TCP/IP/UDP 状态机与代理转发运行时清晰解耦，支持内存包设备无特权测试。
- TLS 状态机、证书与身份校验、uTLS profile 与异步流适配保持独立边界；发布产物仅链接静态 BoringSSL `libcrypto`，避免第三方 TLS 协议栈通过传递依赖混入。

参见：[组件模型](../architecture/component-model.md)、[自研 TUN 栈](../architecture/tun.md)、[自研 TLS 与指纹](../architecture/tls.md)、[uTLS 指纹引擎](../architecture/utls-engine.md)。
