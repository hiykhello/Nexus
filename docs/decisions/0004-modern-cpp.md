# 0004：现代 C++26 能力与基础库边界

状态：已采纳。

## 背景

Nexus 以单一现代工具链构建核心引擎，旨在利用 C++26 模块化、静态约束与零开销抽象能力提升代码清晰度与热路径性能，同时避免依赖尚未稳定的实验编译开关。

## 决策

- **工具链基线**：全仓统一采用 **Clang（`llvm@23.1.6`）+ 静态链接 `libc++` + C++26 Modules**（`import std;`）。
- **语法与静态约束**：
  - 函数优先使用后置返回类型（`auto fn(...) -> Type`）。
  - 非静态成员函数优先使用显式对象参数（`this Self& self`）。
  - 模板约束统一采用命名 `concept` 与 `requires`，编译期检查使用 `static_assert`，运行期内部不变量使用 C++26 `contract_assert`（不启用函数级 `pre`/`post` 说明符）。
- **零实验反射开关**：不启用 `-freflection` / `<meta>`；配置与规则集序列化及元数据分发统一采用显式静态表与 `glaze-kdl` 标准路径（`GLZ_REFLECTION26 = 0`）。
- **多态与回调**：自有动态多态接口统一使用 `ngcpp/proxy`（`proxy.v4`），禁止自有虚接口继承；函数包装按借用/仅移动/可复制需求优先选用 `functional::function_ref`、`functional::move_only_function` 与 `functional::copyable_function`，不默认使用 `std::function`。
- **基础叶子包**：固定容量就地容器、有界队列、扁平哈希表、LRU Slab 与函数包装收拢在独立叶子包 `containers`、`functional` 与 `utility` 中。

## 影响

- 跨模块接口保持清晰边界与高增量构建效率，消除文本 `#include` 宏污染。
- 概念约束、契约断言与 `std::expected` 业务错误各司其职，不互相混用。

规范细节见[C++ 编码与错误处理规范](../development/cpp-guidelines.md)与[C++26 数据结构与容器规范](../development/cpp26-data-structures.md)。
