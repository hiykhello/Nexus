# 0003：显式错误处理，优先使用 expected 与 optional

状态：已采纳。

## 背景

网络代理涉及大量可预期失败（配置校验、解析错误、连接超时、取消、协议错误与背压），需要可组合、低开销且在签名中一目了然的错误传播机制。

## 决策

- 业务流程与可预期失败不使用异常控制流，统一通过显式结果类型返回。
- 优先使用 `std::expected<T, Error>` 表达成功或有原因的失败，无返回值操作使用 `std::expected<void, Error>`。
- 优先使用 `std::optional<T>` 表达正常语义下的值缺失，不以空值掩盖错误原因。
- 各子系统定义强类型域内错误码（`enum class ...Error`）或结构化失败类型，OS 与 socket 边界使用 `std::error_code`；异步操作在 `capy::task` 边界显式传播 `capy::results` 或 `std::expected`。
- 保留编译器异常支持以配合标准库（`libc++` / `import std;`）、Capy 协程运行时与第三方依赖；不启用全局 `-fno-exceptions`，普通堆分配失败（OOM）导致进程终止为预期语义。

## 影响

- 可失败函数标注 `[[nodiscard]]`，调用方在检查状态后解引用，避免隐式异常路径与重复日志。
- `noexcept` 仅在整条调用链满足约束时标注，不因返回 `std::expected` 而盲目添加。
- 第三方仅通过异常报错的 API 在适配边界转换为子系统错误码。

详细规范见[C++ 编码与错误处理规范](../development/cpp-guidelines.md)。
