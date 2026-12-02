# 0007：BoringSSL libcrypto 密码底座与 Linux kTLS

状态：已采纳。

## 背景

自研 TLS 状态机与现代代理协议需要经过充分审查、具备跨平台硬件汇编加速的密码学原语，同时必须严格避免引入第三方 `libssl` 协议栈；在 Linux 数据面上，还需要能够在合适条件下利用内核 TLS 记录层卸载以降低用户态加解密与拷贝开销。

## 决策

本决策修订[决策 0002](0002-self-developed-network-stack.md)中完全排除 BoringSSL 的条款：

- **静态 BoringSSL `libcrypto` 底座**：通过 `3rdparty/mcpp-index` 与 `mcpp.lock` 固定上游提交与源码校验和，仅编译并静态链接 `crypto` 原语目标，供自研 TLS、证书校验、QUIC 加密与协议密码学复用；严格禁止链接 BoringSSL/OpenSSL `libssl`、系统动态 OpenSSL 或其他第三方 TLS 协议栈。
- **补充独立原语**：BoringSSL 未内置的专项原语（如 SS-2022 所需 `BLAKE3`、口令派生 `argon2`）通过独立锁定的轻量源码包接入，不引入第二套完整密码库。
- **Linux kTLS 记录层卸载**：由自研 TLS 状态机完成完整握手、证书校验并派生 traffic key、IV 与记录序列号后，在满足内核算法与条件时通过 `SOL_TLS`（`TLS_TX` / `TLS_RX`）将记录层收发交接给内核，为条件性 `splice()` 零拷贝数据面提供基础。

## 影响

- 自研 TLS 拥有完整握手状态与密钥生命周期，密码原语统一收口在 `libcrypto` 模块边界内；上游安全更新通过显式更新锁定提交与校验和跟进。
- kTLS 接管与回退具备严格状态边界：尚未修改内核状态前安装失败可安全回退用户态记录层；一旦部分方向已接管或遭遇无法安全恢复的 `KeyUpdate`/状态错误，则直接关闭连接而不做静默降级。
- 是否启用 kTLS 受 feature 开关（`ktls`）与运行时内核能力探测控制，不假定所有内核或网卡均支持硬件卸载。

参见：[BoringSSL libcrypto 底座](../architecture/boringssl-libcrypto.md)、[自研 TLS](../architecture/tls.md)、[Linux kTLS 设计](../architecture/ktls.md)。
