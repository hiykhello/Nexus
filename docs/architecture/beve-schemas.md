# BEVE 规则集与状态逻辑模型

本文说明 Nexus 在规则集与 Core 持久状态中采用 BEVE 编码时的逻辑模型与序列化约束。实际规则集容器封装见[规则集二进制格式](rule-set-format.md)与[规则集转换说明](../configuration/rule-sets.md)，Core 四层持久化实现与存储边界见[缓存与持久状态](state-and-cache.md)与[持久化对象清单](persistence-inventory.md)。

## 1. 规则语义模型与索引分离

规则文件保存有序规则、谓词条件、逻辑组合（`and` / `or` / `not`）与必要版本元数据，确保 KDL 与 BEVE 可双向无损还原逻辑结构；运行时匹配使用的有序区间表、域名后缀索引或 `NXMM` 只读映射表均在校验后独立编译，不替代可逆规则源。

```cpp
// 逻辑模型示意（非直接按内存布局序列化的 wire DTO）
struct IpPrefix { AddressFamily family; ByteArray address; unsigned prefix_length; };
struct DomainPredicate { MatchType type; std::string pattern; };
struct OrderedRule { RuleId id; Condition condition; Action action; };
```

序列化不变量：
- 字段语义由显式字段名与稳定类型标识确定，不依赖 C++ 结构体对齐、平台端序、指针布局、enum 底层整数或容器下标作为跨版本 wire 协议。
- `glaze-kdl` 仅对显式数值连续数组存在批量编码优化，不得假设任意 `std::vector<结构体>` 等价于 `memcpy` 或可直接 `mmap` 为 C++ 对象；需零拷贝映射的场景统一走显式定界校验的 `NXMM` 格式。
- 解析后先执行范围、前缀、域名合法性、嵌套深度与体积预算校验，再编译执行索引，首命中语义由[路由引擎](routing-engine.md)保障。

## 2. Core 状态记录的逻辑字段约束

Core 侧所有持久文件均遵守版本化头、完整性校验（如 BLAKE3 / 魔数边界）与同目录原子替换约束：

- **FakeIP 状态（`state.fakeip`：`fakeip.meta` + `fakeip.wal` + `fakeip.ckpt`）**：记录地址族、池范围与保留段、实例 owner 与配置代次、规范化域名与查询视图、最后对外发布到期界限、隔离保护期及分配游标。支持按段预留（`range-reserve`）与逐条落盘（`per-mapping`）两种崩溃恢复策略，见[Fake-IP 专题](dns-fakeip-engine.md)。
- **DNS 磁盘缓存**：独立于 FakeIP 状态管理，记录问题名、查询类型、解析视图语义指纹、原始 TTL 与绝对取得/到期时间；恢复时校验时钟可信度并按停机经过时间扣除剩余 TTL，不将递减后的 TTL 或乐观 stale 应答回写为新原始值。
- **策略组手动选择（`selectors.state`）**：紧凑原子快照（`NXSEL2` + `NXST01`/BLAKE3 校验封装），与自动健康探测状态严格分离，提交确认后再发布至运行态。

## 3. 持久性边界

临时文件写入加 `rename` 仅保证路径切换的可见原子性，不单独等价于掉电持久化；需强持久保证的路径统一执行文件 `fsync` → 原子 `rename` → 父目录 `fsync`，并对同步失败与损坏文件执行显式报错与隔离，绝不静默清空关键状态。
