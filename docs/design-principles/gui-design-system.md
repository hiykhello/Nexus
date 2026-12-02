# GUI 设计系统与交互工程原则

本文沉淀 Nexus 跨平台图形客户端（Desktop Slint、Android Compose、Apple SwiftUI 与 Web 控制台）的产品边界、信息架构、哑光视觉规范、渲染与内存红线及四端统一基线。

## 1. 产品边界：裸核 CLI vs GUI 客户端

Nexus 同时服务高阶运维场景与日常图形代理场景，二者在抽象层级与用户心智模型上严格分界：

| 维度 | 裸核 CLI（`nexus`） | GUI 客户端（桌面 / 移动 / Web） |
| --- | --- | --- |
| **面向概念** | 声明式配置文件、路径、控制端点、信号与自动化脚本 | 节点（`Outbounds`）、策略组（`Groups`）、订阅（`Subscriptions`）、路由方案（`Routing Schemes`）、规则集（`Rule-Sets`）、DNS 与入站、出站模式、活动连接与实时日志 |
| **文件与路径管理** | 用户显式指定配置、状态目录与凭据路径；系统服务与 CLI 占用独立 `nexus` 命名空间 | 独立 GUI 命名空间（与裸核零冲突）静默自管理；日常功能视图零路径暴露，路径查看/目录覆盖与缓存管理仅收口于「设置 → 存储」 |
| **变更方式** | 编辑配置文件或调用 CLI / API 重载 | Workspace v2 统一编译下发 + 实时控制面 1ms 热切 |

GUI 客户端必须遵守以下硬性产品边界：

- **应用私有目录静默自管理与双端零冲突隔离**：客户端自动在严格独立于裸核 `nexus` 的平台命名空间内管理内核、本地工作区数据库（`nexus-client.db`）、运行时编译产物与受保护凭据文件（POSIX `0600` / Windows 私有 DACL / Android Keystore / Apple Keychain）——Linux 为 `$XDG_*_HOME/nexus-desktop`，Windows 为 `%APPDATA%\NexusDesktop` / `%LOCALAPPDATA%\NexusDesktop`，macOS 为 `~/Library/*/NexusDesktop` 或 App Group `group.org.nexus.apple`，iOS 为 `group.org.nexus.apple`，Android 为 `filesDir/nexus-app/{data,logs}` 与 `cacheDir/nexus-app`（完整查找顺序、迁移规则与各平台设置项边界详见[跨平台核心二进制与标准路径矩阵](../platform/cross-platform-os-boundaries.md#3-standardized-cross-platform-core-binary--path-matrix)）。**日常功能视图严禁展示数据库文件名、Socket 路径或内部文件路径，也严禁要求用户手动填写目录**；桌面非沙盒端仅在「设置 → 存储」提供解析路径查看、打开目录、核心/数据/日志路径覆盖与「恢复默认」，移动沙盒端（iOS / Android）仅提供存储统计、清理缓存与备份导入/导出，**严禁暴露外部核心二进制路径输入框**。
- **单一真源与单一控制通道**：
  - **配置单一真源**：所有客户端配置编辑（节点、策略组、订阅、路由方案、DNS、宿主入站开关）统一写入 `Workspace v2` 本地工作区，并经由共享 Core 编译器（参见[四支柱配置边界](../architecture/config-boundary.md)）生成全量校验后的运行配置；**严禁旁路文本拼接或正则注释块修补配置文件**。
  - **运行态单一控制面**：状态轮询、实时速率与连接流、出站模式切换（规则 / 全局 / 直连）、策略组切点（`PUT /v1/groups/{tag}`）、批量探活、缓存清理与日志流统一走本机回环 HTTP + SSE 控制面，并支持平滑演进至多路复用 RFC 6455 WebSocket（`GET /v1/ws`：原生客户端走 `Authorization: Bearer` 请求头鉴权，浏览器客户端走首帧鉴权，完整协议与内置 Web 控制台托管契约参见[原生控制面与 IPC](../architecture/control-api.md)）；**严禁将 Bearer 令牌经 URL query 传参或落入日志**；流式连接断线重连后必须经快照接口重建一致视图。

### 1.1 KDL 无感与原始配置隔离边界（KDL-Unaware Normal UX）

- **日常视图零底层术语与内部 ID 暴露**：正常业务流程（`仪表盘 Dashboard`、`代理 Proxies`、`订阅 Subscriptions`、`路由 Routing`、`DNS 与入站 DNS & Inbounds`、`连接 Connections`、`日志 Logs`）的可见文案、标签、按钮、占位符、空状态与错误提示中**严禁裸露 `KDL`、`Raw Config`、`custom_kdl`、`SQLite`、`WAL`、`/v1/*`、`BEVE` 以及 `ob_xxx` / `grp_xxx` 内部标识符**。Web 控制台渲染 `/v1/groups` 与 `/v1/connections` 时优先展示 `display_name`，仅在缺失时回退 `tag`。
- **原始配置严格收口于「设置 → 高级」**：面向极少数高阶用户的完整原始配置导入、编辑与预览仅存在于 **`设置 → 高级`（`Settings → Advanced`）**，不得污染「代理」或「路由」主视图。
- **条件式顶栏原始配置指示条**：仅当用户显式激活某份原始配置文件（`active_config_mode == "raw_config:<id>"`）时，在主工作区顶部渲染显式的 **`原始配置 · <名称>`（`Raw Config · <Name>`）+ `退出`（`Exit`）**顶栏状态条，明确提示当前已旁路工作区「代理 / 路由 / DNS」；未激活时零痕迹隐藏。

### 1.2 极简工具型文案铁律（Minimalist Tool-Style Copy Iron Law）

- **2–4 词工具型短标签**：四端（Desktop Slint、Android Compose、Apple SwiftUI、Web Lit）的每一个表单标签、页签、列头、开关、按钮、状态徽标与空状态，必须采用**中英双语同等利落的 2–4 词工具型短语**（例如 `Name / 名称`、`Strategy / 策略`、`Members / 成员`、`Detour / 前置代理`、`Routing Scheme / 路由方案`、`Default Target / 默认出站`、`Sub Filter / 订阅筛选`、`Include Regex / 包含正则`、`No groups / 暂无策略组`、`Disconnected / 未连接`）。
- **零教学、零解释、零说教文案**：**严禁任何多从句解释、新手引导说教、营销修辞或居高临下的空状态长段落**（禁止 `"Select a profile to..."`、`"Enable this option if you want to..."`、`"这里是用来..."` 等句式）。空状态只给出 2–4 词客观状态与至多 1 个明确主动作按钮。

| 界面位置 | 规范写法 Do（EN / ZH） | 严禁写法 Don't（机械拦截） |
| --- | --- | --- |
| **表单字段** | `Name` / `名称` · `Strategy` / `策略` · `Members` / `成员` · `Detour` / `前置代理` | `"Enter a display name to identify this node"` / `"请为该节点输入一个便于区分的名称"` |
| **路由与筛选** | `Routing Scheme` / `路由方案` · `Default Target` / `默认出站` · `Sub Filter` / `订阅筛选` · `Include Regex` / `包含正则` | `"Choose the fallback outbound when no rule matches"` / `"这里是用来按正则筛选订阅节点的规则框"` |
| **功能开关** | `TUN` / `TUN 接管` · `System Proxy` / `系统代理` · `Allow LAN` / `局域网共享` · `Auto Update` / `自动更新` | `"Enable this option if you want all device traffic routed via TUN"` / `"开启此选项后会将系统全部流量转发至虚拟网卡"` |
| **空状态** | `No groups` / `暂无策略组`（+ `新建`） · `No outbounds` / `暂无节点`（+ `导入订阅`） · `No connections` / `暂无连接` | `"Select a profile or add a subscription below to get started with proxying."` / `"当前还没有可用策略组，请点击下方按钮添加订阅并开始使用"` |
| **运行状态** | `Disconnected` / `未连接` · `Connected` / `已连接` · `Empty group` / `空策略组` · `Detour missing` / `前置缺失` | `"Core is stopped. Click the start button above to establish a connection."` / `"核心未运行，请点击上方按钮启动服务"` |
| **错误反馈** | `Auth failed · Retry` / `鉴权失败 · 重试` · `Invalid regex` / `正则无效` · `Port in use` / `端口被占用` | `"KDL reload failed at /v1/reload: ob_1a2b3c4d WAL commit error"` / `"底层 KDL 写入 SQLite WAL 失败"` |

### 1.3 Workspace v2 标准术语表（Canonical Terminology）

四端 UI 文案与设计文档严格统一至以下 `Workspace v2` 实体命名，并彻底淘汰旧版 v1 概念：

| 实体概念 | 规范英文（EN） | 规范中文（ZH） | 边界与禁用词约束 |
| --- | --- | --- | --- |
| **物理叶节点** | `Outbounds`（移动端紧凑 Tab 可用 `Nodes`） | `节点` | 对应 `outbounds[]` 物理拨号器；替代旧 `profiles[]` 节点项；严禁暴露 `ob_xxx` |
| **出站策略组** | `Groups` | `策略组` | 对应 `groups[]`（`selector` / `url-test` / `fallback` / `load-balance`）；替代旧 `policy_group`；严禁暴露 `grp_xxx` |
| **远程订阅源** | `Subscriptions`（紧凑 Tab 可用 `Subs`） | `订阅` | **严禁称作 `Groups` / `分组`**；以 `Nodes`（`节点`）/ `Full`（`完整`）徽标区分类型 |
| **命名路由方案** | `Routing Schemes` | `路由方案` | 对应 `routing_schemes[]` 命名规则表，与 `规则 \| 全局 \| 直连` 模式**严格正交**；替代旧 `routing_profiles`（不再内置重复的 `global`/`direct` 预设） |
| **运行态出站模式** | `Mode`（`Rule \| Global \| Direct`） | `模式`（`规则 \| 全局 \| 直连`） | 对应 `PUT /v1/mode` 1ms 瞬时覆盖，与「路由方案」正交解耦 |
| **规则集资产** | `Rule-Sets` | `规则集` | 路由方案与 DNS 共用的域名/IP 规则集资产 |
| **前置代理链** | `Detour` | `前置代理` | 原生叶节点 `detour_target` 链式出站；替代旧 `proxy_chain` 独立类型 |
| **原始完整配置** | `Raw Config` | `原始配置` | **仅「设置 → 高级」可见**（对应 `raw_configs[]`）；替代旧 `full_custom_kdl` / `full_template`；仅激活时显示顶栏指示条 |

> **已淘汰的 v1 遗留概念**：`profiles[]`、`active_profile_id`、`full_custom_kdl`、`full_template` 与重复的 `global`/`direct` `routing_profiles` 均已退役，严禁出现在新版 UI 文案、导航与设计文档中。

## 2. 桌面端卡片控制台信息架构

桌面控制台以**信息密度均衡、零视觉噪音、标准视口一屏尽览**为第一原则（桌面与移动端最新设计令牌及 2×2 旗舰卡片控制台规范以根目录 [DESIGN.md](../../DESIGN.md) 为准）：

### 2.1 可折叠窄图标侧栏

- **收起宽度 `60px`（展开 `176–220px`，默认 `196px`）**：顶部放置品牌图标，中部保留 **Workspace v2 一级核心入口**——`仪表盘`、`代理`（左栏策略组 + 节点范围）、`订阅`、`路由`（路由方案 + 规则 + 规则集 + 模拟器）、`DNS 与入站`、`连接`、`日志`、`设置`；底部固定**「命令面板」**、**「亮 / 暗切换」**与**「展开 / 收起」**三个实用控件。当用户显式激活原始配置时，主内容区顶部呈现独立的「原始配置」状态条。
- **移除导航视觉噪音**：不显示分组副标题与常驻键盘快捷键角标；全局键盘快捷键仍完整保留，并在悬停 Tooltip 中提示功能名称与对应快捷键。

### 2.2 桌面端 2×2 卡片网格与紧凑堆叠

标准桌面视口（`1280×760`，宽 `>= 920px`）在仪表盘采用 **2×2 等高单层功能卡片网格**（`1.0 : 1.15` 列宽比），包含左上**运行与模式（一键启停 CTA、`规则 | 全局 | 直连` 模式切换、路由方案选择器、活跃代理状态与核心/系统代理/TUN 快捷开关）**、右上**实时速率（双轨 RX/TX 吞吐波形与事件刻度）**、左下**节点与策略组（待机直读 SQLite `Workspace v2` `groups[]`/`outbounds[]`，在线 1ms 热切与订阅配额条）**与右下**入站与连通性**；缩窄至 `< 920px`（最低 `780×560`）时平滑切换为单列滚动栈，确保零横向溢出、零文字截断。子页面成员与前置代理选择统一使用**可检索虚拟化选择器弹窗**，严禁使用非虚拟化的多百胶囊 `FlexboxLayout`。

### 2.3 明确禁止的反模式

- **禁止悬浮右下角 FAB**：全局动作统一收口至侧栏实用控件、主状态卡与子页标题栏，绝不以悬浮圆钮遮挡内容。
- **禁止概览页拖拽重排与自定义卡片开关模式**：坚持固定精调的网格结构，消除拖拽编辑铬框与布局配置状态膨胀。
- **禁止无节制阴影与装饰性光效**：不叠加多层卡片阴影或重玻璃模糊；外观设置收敛为**主题（跟随系统 / 曜石仪表 / 暖纸日光 / 精密琥珀）、强调色、语言、表面连续透明度（桌面 `40%–100%` + 可选系统背景模糊，Android `50%–100%`）**、**行为（托盘与开机自启）**、**网络与 TUN**、**快捷键**与**关于**（不提供应用级 Reduced Motion 开关，遵循操作系统无障碍设置）。

## 3. 克制哑光视觉语言与 GPU / 内存硬性红线

### 3.1 哑光扁平精密层次

摒弃高开销重玻璃拟态，采用**哑光扁平精密**视觉语言，依靠排版层级、克制留白、1px 精细描边与高对比语义色建立空间秩序：

| 语义角色 | 深色哑光（Dark） | 浅色纸感哑光（Light） | 用途与约束 |
| --- | --- | --- | --- |
| **窗口画布** | `#111317` | `#F5F6F8` | 全局主背景，低眩光底板 |
| **一级卡片面** | `#191C22` | `#FFFFFF` | Bento 卡片与主内容容器 |
| **次级控件 / 悬停面** | `#20242C` | `#ECEFF3` | 输入框、分段底槽、悬停态 |
| **1px 精细描边** | `#262A33` | `#E0E4EC` | 替代重阴影定义卡片与控件边界 |
| **主文本 / 次文本** | `#ECEFF4` / `#9AA3B2` | `#151820` / `#555E6E` | 严格满足 WCAG AA 对比度 |
| **语义强调色** | 强调蓝 `#3B82F6` · 健康绿 `#22C55E` · 警告琥珀 `#F59E0B` · 异常红 `#EF4444` | 强调蓝 `#1D4ED8` · 健康绿 `#15803D` · 警告琥珀 `#B45309` · 异常红 `#DC2626` | 仅用于主激活态、延迟分档与告警，避免大面积高饱和铺底 |

- **数字与排版基线**：所有实时数值统一启用等宽数字（`tabular-nums`）并配定宽数值槽防抖动（详见第 4.2 节）。
- **四档仪器主题与双信号色扩展**：在基础深/浅哑光体系上，四端统一的四档预设（`跟随系统`、`曜石仪表`、`暖纸日光`、`精密琥珀`）、活态链路 Signal Emerald 分工与全量 WCAG 2.1 AA 色阶基准见[GUI 旗舰设计与逐界面规范](gui-flagship-spec.md)第 1 节。
- **原生背景能力降级为静默可选**：桌面系统级窗口模糊仅在不损害正文对比度与显存预算的前提下可选启用，绝不成为层次成立的前提。

### 3.2 渲染性能与 GPU / 进程内存红线

- **严禁 `animate drop-shadow-blur`**：绝不允许对阴影模糊半径做过渡动画。在 Skia 等 GPU 加速后端中，逐帧变化的模糊半径会迫使管线为每一帧分配并缓存新的离屏高斯模糊纹理，导致普通标签切换与悬停交互即可触发百 MiB 级 PSS / `RssAnon` 暴涨。交互反馈一律改为动画化 `border-color`、`background` 或不改变模糊半径的纯色透明度。
- **严禁高频元素使用 `drop-shadow-blur`**：卡片、列表项、表格行、开关、胶囊按钮与输入框一律禁用 `drop-shadow-blur`，统一使用 1px 描边与哑光表面阶梯表达层次。
- **严禁装饰性离屏绘制与空闲帧空转**：禁止卡片顶边静态高光反射条（`GlassSpeculum`）、角落大面积环境光斑（`ambient-glow`）以及空闲期 60fps 常驻 `animation-tick()`；窗口隐藏至托盘或后台时暂停动态采样与动画，空闲 CPU 趋近 `0%`。
- **硬件渲染与全优化构建纪律**：坚持硬件加速渲染（绝不为掩盖渲染泄漏而回退 CPU 软渲染）；Slint C++ 构建坚持**完整 Release 优化级别（GCC/Clang `-O3`、MSVC `/O2`）**，不得为缩短编译时间而下调桌面端生成代码的优化级别，而是通过配置 `COMPILATION_UNITS` 并行拆 TU 与精简 UI 组件结构（杜绝冗余卡片与特效包装）同步兼顾运行效率、二进制体积与增量编译速度。

### 3.3 跨平台私有内存统计与空闲回收契约

- **真实私有工作集采集口径**（与操作系统任务管理器对齐，软件与内核进程各自独立采样）：
  - **Linux**：读取 `/proc/<pid>/smaps_rollup` 的 `Private_Dirty + SwapPss`（不支持时回退 `/proc/<pid>/statm` 私有页估算）；
  - **Windows**：读取 `PROCESS_MEMORY_COUNTERS_EX::PrivateUsage`；
  - **macOS / iOS**：读取 `proc_pid_rusage(..., RUSAGE_INFO_V4)` 的 `ri_phys_footprint`。
- **空闲与托盘主动回收**：窗口收进系统托盘、移动客户端切入后台或用户手动触发内存整理时，执行本地数据库 `PRAGMA shrink_memory; PRAGMA wal_checkpoint(PASSIVE);`，并按平台向操作系统归还空闲堆页（Linux glibc `malloc_trim(0)`、Windows `_heapmin()` / `SetProcessWorkingSetSize`、macOS `malloc_zone_pressure_relief`），杜绝交互峰值永久锁定驻留内存。

## 4. 精密交互工艺、动态克制与状态纪律

优秀的工具型客户端依靠数百个“不易察觉却处处准确”的细节建立工程质感，四端共享以下工艺硬约束：

### 4.1 按使用频次分级的动态克制（Frequency-Based Motion Restraint）

动态效果采取**举证倒置**：每一处动画都必须能明确回答目的（反馈、状态指示、空间连贯或避免突兀跳变），按用户日均触发频次分级克制：

| 交互频次与类别 | 动态预算 | 典型场景与硬性禁忌 |
| --- | --- | --- |
| **极高频 / 键盘触发**（日均 `100+` 次） | **0ms 零动画** | 快捷键切页、命令面板开关、焦点跳转、侧栏导航切换、表格/波形定时刷新——任何过渡时长都会被感知为延迟 |
| **日常高频**（日均数十次） | **仅纯色/描边过渡，`<= 150ms` `ease-out`** | 列表行悬停、卡片聚焦、开关切换、分段控件、策略组胶囊——**严禁悬停放大/上浮、弹性弹簧与模糊半径动画** |
| **偶发浮层**（弹窗 / 抽屉 / Toast） | **`150–250ms` 强 `ease-out`（退出快于进入），`scale(0.95) + opacity` 起手** | 严禁从 `scale(0)` 凭空出现；严禁起步迟缓的 `ease-in`；锚定气泡从触发源缩放（居中模态窗保持中心缩放） |
| **按压与悬停细节** | **按下即响应（`pointer-down` / `:active`），`100–160ms`** | 按钮与主启停键按下即给细微反馈，绝不等到松手才亮；工具栏 Tooltip 首次轻延迟，连续滑过相邻项时跳过延迟与动画 |

- **合成层优先与可中断性**：仅对合成属性（`transform`、`opacity`）与必要背景/描边色做显式过渡，**严禁 `transition: all`**、严禁逐帧动画布局属性（`width`/`height`/`padding`/`margin`）或父容器继承变量；所有进行中的过渡必须支持随时中断并从当前视觉值平滑反向，绝不在过渡期间锁死输入。
- **拒绝装饰性噪声**：严禁功能性图表或统计数字在每次页面挂载/刷新时归零重绘；严禁对 `< 300ms` 完成的瞬时操作闪现加载转圈或骨架屏；严禁在常驻元素上运行无限循环呼吸/流光动效；删除冗余动画时须同步清理隐藏初始态（如 `opacity: 0`）与依赖动画结束回调的聚焦/卸载逻辑。

### 4.2 同心几何、光学对齐与数字防抖动

- **同心圆角定律**：嵌套容器严格遵循 `outer_radius = inner_radius + padding`（如 `16px` 卡片圆角配合 `8px` 内边距对应 `8px` 内嵌控件圆角；`12px` 卡片配合 `6px` 内边距对应 `6px` 胶囊），保证内外圆弧平行协调、无视觉挤压。
- **光学对齐与排版尺度**：图标与文字按视觉重心而非机械外框居中对齐；字距与行高随字号反向调节（大标题微收紧字距与行高，小字与正文保持清晰舒展）；优先采用平台系统字体族以获得原生光学字号与中英混排锐度。
- **`tabular-nums` + 定宽数值槽**：实时速率、延迟（`ms`）、内存（`MiB`）、CPU 百分比与连接计数不仅启用等宽数字，还必须配合右对齐或定宽数值槽，确保高频刷新时同行标签、单位与按钮**零水平抖动**；弹性容器内的长域名/路径子项须设置 `min-width: 0` + 省略截断与完整 Tooltip。
- **克制 1px 细线与选区边界**：容器边界统一使用单层 1px 细腻描边，**避免多层边框堆叠或发灰混浊阴影**；按钮/标签页/胶囊等纯控件禁用文本选中（`user-select: none`），但节点地址、域名、报错与日志等数据内容始终保持可选可复制。

### 4.3 零抖动状态流、乐观反馈与诚实错误纪律

- **刷新保活滚动与选区**：实时连接表、日志流与节点列表在增量更新或筛选重算时，严格保留用户当前的滚动偏移、选中条目与详情抽屉状态，绝不将视口弹回顶部或重置输入焦点；高条目列表采用虚拟化或有界窗口防止主线程掉帧。
- **乐观即时反馈与精确回滚**：切换出口节点、出站模式或代理开关时在**首帧立即反映目标态**，后台异步提交控制面或工作区；若提交失败，精确回滚至实际生效态并在操作原位给出**具体失败原因与一键重试/修复入口**（禁止模糊的孤立报错弹窗）。
- **极简空状态与克制确认**：每个空视图严格遵循第 1.2 节工具型短语规范，仅以 2–4 词客观标明状态并提供**唯一清晰主动作**（如「暂无策略组」+「新建」、「暂无节点」+「导入订阅」、「无匹配项」+「重置筛选」），严禁说教段落；仅对不可逆破坏性操作（清空全部缓存、断开全部连接、删除订阅）采用轻量二次确认或可撤销窗口，避免高频滥用确认框。
- **跨端输入与原生层打磨**：
  - **触控与指针按能力门控**：所有悬停样式限定于精确悬停指针（Web `@media (hover: hover) and (pointer: fine)`），彻底消除触屏点击后悬停粘滞；按钮与链接启用 `touch-action: manipulation`（消除点击延迟）并去除浏览器默认灰闪，移动端有意义的触觉反馈与状态变化同帧触发。
  - **视口、安全区与无障碍缩放**：Web / 移动界面采用动态视口（`100dvh`）、安全区适配（`viewport-fit=cover` + `env(safe-area-inset-*)`）与局部滚动防穿透（`overscroll-behavior: contain`）；输入框字号不小于 `16px` 防止移动浏览器自动放大页面（**严禁使用 `user-scalable=no` 或 `maximum-scale=1` 禁用缩放**）；暗/亮主题同步系统 `color-scheme` 与状态栏 `theme-color`。

## 5. 四端原生统一规范

四端共享同一产品语言、控制面协议与无障碍基线，同时尊重各自平台的原生导航与系统集成习惯：

| 维度 | Desktop（Slint v1.19+ C++26） | Android（Jetpack Compose M3 Adaptive） | Apple（Swift 6 + SwiftUI） | Web（Lit 3 + Vite + TS） |
| --- | --- | --- | --- | --- |
| **定位与托管** | Linux / Windows 主力桌面客户端（Skia 硬件渲染 + 原生托盘） | 免 Root `VpnService` 移动主力客户端（`:bg` 守护进程隔离） | macOS 菜单栏快控 + 主窗口 & iOS 原生客户端 | Core 内置静态托管的远程/本机运行态监控与诊断面板 |
| **导航结构** | 可折叠 `60px` / `196px` 侧栏（仪表盘、代理、订阅、路由、DNS 与入站、连接、日志、设置 + 条件顶栏原始配置条 + 底部命令/主题/折叠） | 5 页签结构（概览 \| 代理[策略组/节点/订阅] \| 路由[方案/规则/DNS] \| 流量[连接/日志] \| 设置）；`<600dp` 底部栏，`600–839dp` Rail，`>=840dp` 永久侧栏 | macOS `MenuBarExtra` 快控 + 主窗口 `NavigationSplitView`；iOS 自适应 5 页签 `TabView` / 分栏（与 Android 同构） | 桌面侧栏 / 移动端折叠顶栏（概览、策略组、连接、规则与服务、日志、诊断）；优先展示 `display_name`（缺失回退 `tag`） |
| **自适应断点** | `>=920px` 2×2 卡片控制台；`<920px` 单列堆叠（最低 `780×560`） | Compact `<600dp` · Medium `600–839dp` · Expanded `>=840dp`，全链路 Edge-to-Edge 与 IME Insets | macOS 可调宽双栏 + 紧凑菜单栏浮窗；iOS 竖屏单栏 / 折叠屏与 iPad 分栏 | `>=1200px` 宽屏多列 · `900–1199px` 标准网格 · `<900px` 单列折叠 |
| **配置与存储** | 独立 GUI 命名空间（`nexus-desktop` / `NexusDesktop`）`Workspace v2` DB → Core `compose`；`0600` 凭据隔离；「设置 → 存储」支持查看/打开/覆盖与恢复默认（详见[标准路径矩阵](../platform/cross-platform-os-boundaries.md#3-standardized-cross-platform-core-binary--path-matrix)） | 私有目录 `filesDir/nexus-app/{data,logs}` + `cacheDir/nexus-app` → Core `compose`；Keystore 加密凭据；仅暴露存储统计/清缓存/导入导出，禁外部二进制路径 | `~/Library/*/NexusDesktop` 或 App Group `group.org.nexus.apple` → Core `compose`；Keychain 凭据；iOS 禁外部二进制路径，非沙盒 macOS 可选覆盖 | 无本地磁盘配置库；运行态直连控制面，严控浏览器存储边界 |
| **控制面与安全** | 回环 HTTP + SSE / 可升级多路复用 WS（请求头 Bearer，禁 URL 令牌） | 本机回环 HTTP + SSE / 可升级 WS（请求头 Bearer）+ 私有短路径 UDS `protect` | 本机回环 HTTP + SSE / 可升级 WS（请求头 Bearer）+ 私有短路径 UDS（`<104B`） | 同源 HTTP + SSE / 可升级多路复用 WS（SSE 走 `fetch` 请求头 Bearer、WS 走首帧鉴权，禁 URL 令牌）+ 严格 CSP（`script-src 'self'; object-src 'none'; frame-ancestors 'none'`） |
| **交互与快捷能力** | 全键盘导航、全局快捷键 + Tooltip、系统托盘收起零空转 | 单手拇指区主操作、Quick Settings 磁贴同步、预测性返回与触觉反馈 | 菜单栏一击切节点/模式、原生 `CommandMenu` 快捷键与窗口状态保持 | `/` 快速聚焦筛选、`Esc` 关闭抽屉、表格键盘焦点与完整 ARIA 语义 |

### 四端共同可访问性与诊断基线

- **触控与点击热区**：移动端所有可交互目标不小于 `48×48dp`；桌面指针端高频紧凑操作区保证清晰悬停态与键盘焦点环，杜绝“可点击卡片内嵌套按钮”导致键盘触发误切节点。
- **字体缩放与对比度**：全面支持系统 `200%` 字体缩放而不重叠截断；深浅双主题均满足 WCAG 2.1 AA（正文 `>= 4.5:1`，大字/图标/控件描边 `>= 3:1`），状态编码永不单一依赖颜色（同步辅以文字或图标语义）。
- **动态效果尊重**：严格读取并响应各平台 `Reduced Motion` / 系统动画缩放开关，关闭非必要过渡与波形动效。
- **统一 10 域日志与双语国际化**：四端日志筛选器严格对齐 Core 全部 **10 个日志域**（`core`、`net`、`tls`、`quic`、`dns`、`route`、`tun`、`proxy`、`control`、`state`），提供完整的简体中文 / English 双语切换，且所有面向用户的文案均严格遵守第 1.1–1.3 节「KDL 无感、2–4 词工具型短标签、零教学说教与 Workspace v2 标准术语」纪律。
- **旗舰交互与逐界面深化**：实时链路拓扑仪、全局 `Ctrl+K` / `⌘K` 命令与内联域名诊断面板、双轨事件刻度波形、策略组延迟光谱分布条及逐界面对齐矩阵与验收门禁详见[GUI 旗舰设计与逐界面规范](gui-flagship-spec.md)。
