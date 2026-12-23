# 密鸽 Pigeon — UI/UX 设计规范（Apple HIG 2026 融合版）

日期：2026-12-23  
状态：规范定稿（待分阶段实施）  
适用范围：密鸽全平台客户端（macOS / iOS / iPadOS / Windows / Linux / Android / HarmonyOS / Web PWA）  
参考基准：Apple Human Interface Guidelines（2026 中文版）+ 密鸽暖纸编辑风既有设计资产

---

## 1. 设计定位与核心铁律

密鸽是一款面向高隐私要求用户的端到端加密（OpenPGP + 抗量子混合加密）跨平台通信工具。本规范在**完整保留现有「暖纸编辑风」品牌辨识度**的基础上，系统吸收 Apple HIG 2026 的八项设计原则（目标感、能动性、责任感、熟悉感、灵活、简洁、匠心、愉悦感），建立跨桌面与移动端的统一工艺标准。

### 1.1 四条不可违背的红线（PR / Review 一票否决项）

1. **克制材质，拒绝毛玻璃堆砌与重阴影**
   - 保持背景干净、卡片极度克制，优先通过**充足留白 + 字号/字重阶差 + 轻微表面明度差**拉出信息层级。
   - 严禁为了追求“像苹果”而把侧栏、气泡、设置卡片、普通表单都套上 `backdrop-filter` 和厚重 `box-shadow`。
   - 仅允许在极少数强语义遮罩处克制使用轻度模糊（图片灯箱沉浸背景、文件拖拽覆盖层、或可选的顶部滚动边缘极轻渐隐），且在系统开启「降低透明度」或「增强对比度」时自动退回纯实色。
2. **严格控制视觉噪音，实行「一屏一主按钮」**
   - **同一视图或同一模态表单内，最多只允许出现 1 个高饱和陶土橙主按钮（Primary）**。
   - 其余所有操作均降级为**浅灰/暖纸底次按钮（Secondary）**或**纯文字轻量操作（Quiet）**。
   - 边框能省略（靠留白或表面层级区分）就不画；需要分隔时统一使用 **1px 极淡半透明发丝线**，严禁粗黑边框、重色描边与高密度卡片墙。
3. **物理阻尼动效与干脆触控反馈**
   - 弹窗、检查器、抽屉、按钮、开关**严禁使用生硬的 `linear` 线性过渡**。
   - 统一采用带阻尼感与轻微回弹的物理曲线（详见第 4 节），悬浮与点击态都必须给出干脆利落的微缩放反馈；同时全局无条件尊重 `prefers-reduced-motion: reduce`。
4. **安全与层级底线不动摇**
   - 严禁「弹窗叠弹窗」（Sheet 上叠 Sheet）；不可逆破坏性操作必须走统一确认 Alert 且禁止回车误触发；锁屏门禁页零信息泄露（不暴露昵称、头像、邮箱、指纹，不预加载数据）。

---

## 2. 色彩系统、表面层级与外观自适应

### 2.1 外观模式策略（HIG：深色模式 / 颜色）

- **默认跟随系统**：移除 [styles.css](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/styles.css#L39) 中硬编码的 `color-scheme: light`，改用 `color-scheme: light dark` 与 `@media (prefers-color-scheme: dark)` 自动适配系统浅色、深色及「自动」切换。不强制增设 App 内独立外观开关。
- **PWA / 浏览器顶栏同步**：在 [index.html](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/index.html) 中使用媒体查询双声明 `theme-color`：
  - 浅色：`#faf9f5`
  - 深色：`#171614`
- **禁止硬编码纯白与浅色色值**：组件与样式中现有的 `white` / `bg-white` 必须全部替换为语义表面令牌（`--surface-elevated` 等）。
- **深色模式双层深度（HIG Base / Elevated）**：深色模式不是浅色反色，而是采用「暖炭墨黑（Warm Charcoal Dark）」体系——底层工作区使用更沉静的 Base 色，上层浮层、输入框、来信气泡、模态表单使用微提亮的 Elevated 色，自然形成景深。

### 2.2 完整语义色彩令牌表（全部通过 WCAG 实测校验）

#### 表面与边界令牌

| 语义令牌 | 用途 | 浅色模式（Warm Paper） | 深色模式（Warm Charcoal） | 高对比度增强（`prefers-contrast: more`） |
| --- | --- | --- | --- | --- |
| `--surface-base` | 主对话区底色、着陆页、锁屏页 | `#faf9f5` | `#171614` | 浅 `#ffffff` / 深 `#0f0e0d` |
| `--surface-sidebar` | 侧栏、凹陷信息块、代码块底色 | `#f3f1ea` | `#1e1d1a` | 浅 `#f2f0e8` / 深 `#181715` |
| `--surface-elevated` | 卡片、来信气泡、输入框、Sheet 主体 | `#ffffff` | `#262420` | 浅 `#ffffff` / 深 `#22201c` |
| `--surface-elevated-2` | 弹出菜单、次级浮层、深色禁用底 | `#f3f1ea` | `#2f2c27` | 同上并强化 1.5px 边 |
| `--surface-hover` | 悬浮态、次按钮微按压底色 | `#eae7de` | `#312e29` | 提高明度差 |
| `--border-hairline` | 默认分隔线、轻微容器边界（1px 极淡半透明） | `rgb(20 20 19 / 8%)` | `rgb(243 241 234 / 9%)` | 浅 `rgb(20 20 19 / 36%)` / 深 `rgb(243 241 234 / 38%)` |
| `--border-control` | 输入框、次级按钮边界 | `rgb(20 20 19 / 15%)` | `rgb(243 241 234 / 16%)` | 浅 `rgb(20 20 19 / 55%)` / 深 `rgb(243 241 234 / 55%)` |
| `--border-control-hover` | 输入框/次按钮悬浮边界 | `rgb(20 20 19 / 26%)` | `rgb(243 241 234 / 28%)` | 同上加强 |
| `--shadow-sheet` | 仅用于悬浮 Sheet 与弹出菜单的克制投影 | `0 10px 36px rgb(20 18 14 / 8%)` | `0 12px 40px rgb(0 0 0 / 38%)` | 移除阴影，改用实边 |

#### 文本与品牌功能色令牌

| 语义令牌 | 用途 | 浅色值（实测对比度） | 深色值（实测对比度） |
| --- | --- | --- | --- |
| `--text-primary` | 标题、正文、联系人名 | `#141413`（17.50:1 on base） | `#f3f1ea`（16.00:1 on base / 13.71:1 on elevated） |
| `--text-secondary` | 辅助正文、摘要预览、图标默认色 | `#4b4942`（8.55:1 on base） | `#cbc7bc`（10.71:1 on base / 9.17:1 on elevated） |
| `--text-muted` | 时间戳、提示语、占位符 | `#66635b`（5.69:1 on base / 5.31:1 on sidebar） | `#a39e92`（6.77:1 on base / 5.80:1 on elevated） |
| `--accent-bg` | 唯一主按钮背景（Primary CTA） | `#d97757`（配 `#141413` 字 5.90:1） | `#df8464`（配 `#141413` 字 6.69:1） |
| `--accent-bg-hover` | 主按钮悬浮背景 | `#c86747`（配 `#141413` 字 4.82:1） | `#e89476`（配 `#141413` 字 7.84:1） |
| `--accent-ink` | 强调文字、激活 Tab 下划线、焦点环 | `#9c4327`（6.14:1 on base / 5.37:1 on tint） | `#f0a084`（8.67:1 on base / 6.94:1 on tint） |
| `--accent-tint` | 己方发出气泡底色、提醒条底色 | `#f6e7e0`（配 `--text-primary` 15.30:1） | `#352620`（配 `--text-primary` 12.82:1） |
| `--safe-dot` | 在线状态点 | `#637a49`（4.52:1 on base） | `#8fb06d`（7.40:1 on base） |
| `--safe-ink` | 已验证/抗量子/成功文字与图标 | `#3f582c`（7.54:1 on base / 7.00:1 on tint） | `#a5c982`（9.71:1 on base / 7.87:1 on tint） |
| `--safe-tint` | 安全徽章与成功提示底色 | `#eef2e8` | `#222b1e` |
| `--info-ink` | HTTP 同步节点、信息提示文字 | `#33587a`（7.07:1 on base / 6.66:1 on tint） | `#9ac4e8`（9.85:1 on base / 8.04:1 on tint） |
| `--info-tint` | 信息徽章底色 | `#edf3f8` | `#1e2934` |
| `--danger-bg` | 破坏性按钮背景（白字） | `#9e2c22`（配白字 7.40:1） | `#c23d32`（配白字 5.24:1） |
| `--danger-bg-hover` | 破坏性按钮悬浮背景 | `#87231a` | `#b03429` |
| `--danger-ink` | 错误文案、危险操作文字 | `#9e2c22`（7.03:1 on base / 6.34:1 on tint） | `#f5948b`（8.17:1 on base / 6.98:1 on tint） |
| `--danger-tint` | 危险警告条底色 | `#faeae8` | `#361e1c` |
| `--selection-bg` | 文本选中高亮底色 | `#f3cfbf` | `#5a3629` |

#### 头像色板与品牌图标深色适配（防夜间发光）

- **头像 6 色语义化**：替代 [common.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/common.tsx#L148) 的硬编码浅粉彩数组，改为 CSS 变量 `--avatar-1` ~ `--avatar-6` 与 `--avatar-ink`：
  - 浅色：`#eedacb`、`#e7dce6`、`#dce6d2`、`#e8dfc8`、`#dbe4ed`、`#f1d8d3` + 字色 `#464139`（均 ≥ 7.4:1）
  - 深色：`#403128`、`#3a313b`、`#2d3829`、`#3b3527`、`#293542`、`#422e2b` + 字色 `#f0ede4`（均 ≥ 10.4:1）
- **信鸽品牌图标**：[pigeon.js](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/icons/pigeon.js#L15) 中鸽身与翅膀的纯白 `#fff` 改为受控变量 `--pigeon-plumage`（浅色 `#ffffff`、深色 `#ebe7dc`），避免在深色锁屏与空态下产生刺眼白块。

---

## 3. 字体排印系统（衬线品牌 + 无衬线高频阅读）

### 3.1 字体栈与分工（HIG：字体排印 / 品牌）

移除未内嵌的 `Poppins` 与 `Lora` 声明，修正 `-apple-system` 优先级，确保 Apple 平台西文与数字原生走 **San Francisco / New York**，中文走苹方/系统首选字形：

```css
--font-sans: -apple-system, BlinkMacSystemFont, "SF Pro SC", "PingFang SC", "Hiragino Sans GB", "Noto Sans SC", "Microsoft YaHei", sans-serif;
--font-serif: ui-serif, "New York", Georgia, "Songti SC", "Noto Serif SC", "PingFang SC", serif;
--font-mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
```

- **衬线体（`--font-serif`）使用边界**：严格限定在**呼吸感与品牌叙事场景**——首次引导大标题、锁屏标题、空白会话寄语、欢迎页标语。
- **无衬线体（`--font-sans`）使用边界**：全量用于**高频交互与高密度阅读**——**聊天气泡正文（`.letter`）**、会话列表、导航栏、设置项、表单标签、按钮、状态提示。
- **等宽体（`--font-mono`）与等宽数字**：
  - 密钥指纹、60 位安全码、6 位配对码、密文块、环境变量与 CLI 命令使用 `--font-mono`。
  - 所有时间戳、未读计数、进度百分比、分片计数、倒计时、文件体积必须启用 `font-variant-numeric: tabular-nums`，杜绝数值刷新时的横向抖动。

### 3.2 `rem` 字号阶梯（支持动态字体缩放）

全局字号从硬编码 `px` 迁移为语义 `rem` 阶梯（基准 `1rem = 16px`，响应系统/浏览器字号缩放至 200%），**严禁出现小于 `0.6875rem`（11px）的文字**（遵循 Apple HIG iOS 最小 `11pt` 规范）：

| 令牌 | 尺寸（默认） | 字重 | 行高 | 适用场景 |
| --- | --- | --- | --- | --- |
| `--text-display` | `1.75rem` (28px) | 600 | 1.25 | 欢迎页 / 引导页主标题（衬线） |
| `--text-title` | `1.375rem` (22px) | 600 | 1.3 | 锁屏标题、移动端空态标题（衬线） |
| `--text-heading` | `1.0625rem` (17px) | 600 | 1.35 | 页头标题、Sheet 标题、设置分组标题 |
| `--text-subhead` | `0.9375rem` (15px) | 600 | 1.4 | 会话标题、卡片小标题、表单小节名 |
| `--text-message` | `0.9375rem` (15px) | 400 | 1.6 | **聊天气泡正文（无衬线）**；移动端视口 `1rem` (16px) |
| `--text-body` | `0.875rem` (14px) | 400 / 500 | 1.55 | 按钮、输入框、设置项正文、弹窗正文（移动端输入强制 `1rem` 防 iOS 缩放） |
| `--text-caption` | `0.8125rem` (13px) | 400 | 1.5 | 会话预览、表单提示 `.hint`、报错、次级描述 |
| `--text-micro` | `0.75rem` (12px) | 500 | 1.4 | 时间戳、徽章、状态标签、未读数（绝对下限 `0.75rem`；仅极少数紧凑元信息允许 `0.6875rem`） |

---

## 4. 动效与物理阻尼手感规范

### 4.1 物理缓动曲线与时长令牌（禁用 `linear`）

```css
--ease-out-damped: cubic-bezier(0.22, 1, 0.36, 1);     /* 主阻尼减速：弹窗、检查器、菜单、进度条 */
--ease-spring: cubic-bezier(0.34, 1.35, 0.64, 1);      /* 轻回弹：按钮释放、Switch 滑块、徽章弹出、复制成功 */
--ease-exit: cubic-bezier(0.32, 0, 0.67, 0);           /* 干脆退场：始终比入场快 25% */

--dur-press: 110ms;     /* 按压微缩放、颜色瞬态 */
--dur-control: 180ms;   /* 按钮回弹、Switch 切换、Hover 过渡 */
--dur-surface: 220ms;   /* Sheet / Inspector / 菜单入场 */
--dur-exit: 150ms;      /* 弹层与 Toast 退场 */
```

### 4.2 交互态与微缩放规则

| 元素类型 | Hover 态（仅 `@media (hover: hover)`） | Active 按压态（全端生效） | 说明 |
| --- | --- | --- | --- |
| Primary / Secondary / Destructive 按钮 | 柔和底色加深 + 极微 `translateY(-0.5px)` | `transform: scale(0.975)`，时长 `110ms` | 松手按 `--ease-spring` 弹回 `scale(1)`，手感干脆不拖泥带水 |
| Icon / Quiet / Copy 按钮 | 显现 `--surface-hover` 柔和底色 | `transform: scale(0.94)` | 复制成功切换对勾图标时带微缩放弹跳 |
| 会话列表项（`.conversation`） | `--surface-hover` 底色 | `transform: scale(0.992)` | 选中项仅以表面抬升与极淡发丝线标识，不跳动 |
| Switch 开关滑块 | 轨道微加深 | 滑块轻微拉长（拉伸 2px 触感）→ 切换位按 `--ease-spring` 弹到位 | 明确传达「即时生效」物理感 |
| 桌面 Sheet 弹层 | — | 入场：`opacity: 0; transform: translateY(8px) scale(0.975)` → `1`（`220ms var(--ease-out-damped)`） | 摒弃僵硬硬切与大幅飞入 |
| 移动端贴底 Sheet | — | 自底部 `translateY(100%)` → `0`（`240ms var(--ease-out-damped)`） | 支持手势跟手下拉阻尼关闭 |
| 右侧检查器（Inspector） | — | 宽屏平滑展开（`220ms var(--ease-out-damped)`） | 不盖遮罩、不阻断左侧聊天阅读 |

- **减弱动态效果兜底**：`@media (prefers-reduced-motion: reduce)` 下，将所有 `transform` 位移与缩放置零，禁用弹簧回弹，仅保留必要状态切换与 ≤ `80ms` 淡入淡出。

---

## 5. 跨平台布局与尺寸分类规范（HIG：布局 / 拆分视图 / 边栏）

采用 Apple HIG 推荐的**按可用空间（Size Classes）而非设备型号**决定布局形态：

### 5.1 三档响应断点

| 尺寸档位 | 宽度范围 | 布局形态 | 详情/检查器形态 | 弹窗 Sheet 形态 |
| --- | --- | --- | --- | --- |
| **紧凑态（Compact）** | `< 768px` | 单栏切换（会话列表 ↔ 对话/设置/等待页）；聊天页支持**左边缘右滑返回** + 左上角返回按钮 | 全屏子视图或贴底大号 Sheet | **贴底圆角 Sheet**（顶部居中 `36×4px` 控制柄 Grabber + 下滑关闭） |
| **常规双栏（Regular）** | `768px – 1199px` | 左侧可折叠边栏（默认 `300px`，可拖拽 `260px–380px`）+ 主视图 | 覆盖式右抽屉（带轻遮罩） | 居中圆角 Sheet（最大宽按任务 `460–600px`） |
| **宽屏三栏（Expanded）** | `≥ 1200px` | 左侧可折叠/可调宽边栏 + 主对话区 + **右侧非模态检查器（Inspector，`340px–368px`）** | **非模态三栏并列**（查看联系人指纹/安全码/群审批时不遮挡聊天记录） | 居中圆角 Sheet |

### 5.2 桌面端与移动端的边栏操作分位（人体工程学适配）

对照 Apple HIG《边栏 > macOS》（避免把关键操作放窗口底部以防窗口拖出屏幕下沿）与《针对 iOS 设计》（高频操作置底便于拇指单手触达）：

- **桌面宽屏（`≥ 768px`）**：
  - 边栏顶栏右侧集中放置高频动作：**`+` 新建/加入菜单**（点击或按快捷键展开轻量菜单：「加入加密房间」「新建房间 / 群聊」「添加联系人」）、锁定图标、设置图标、以及折叠边栏切换按钮。
  - 边栏底部仅保留极轻量的单行**私人中继状态条**（显示连接点 + 中继名称，点击打开私人中继配置）与必要时的待接收密文块提醒；释放底部空间给会话列表。
- **移动端窄屏（`< 768px`）**：
  - 保留底部拇指区快捷操作（加入房间 / 新建房间 / 添加联系人 + 私人中继状态行），确保单手操作可达。

### 5.3 macOS / 桌面窗口规范（[tauri.conf.json](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src-tauri/tauri.conf.json)）

- **支持靠边窄窗**：`minWidth` 从 `880` 放宽至 `420`（`minHeight: 540`），窗口缩窄到 `< 768px` 时自动无缝切换为紧凑单栏模式，像原生「信息」一样可以挂在屏幕一侧使用。
- **动态窗口标题**：遵循 HIG《工具栏》「不要将 App 名称用作窗口标题」——锁屏态显示 `密鸽`；解锁后随当前选中会话/视图动态更新（如联系人名、群名、`设置`），未选中会话时留空或仅显示 `密鸽`。
- **macOS 融合标题栏（P2 渐进）**：启用叠加式透明标题栏并在边栏左上角为系统红黄绿交通灯预留 `padding-top` 与安全拖拽区；配置原生系统菜单栏（密鸽 / 文件 / 编辑 / 显示 / 会话 / 窗口 / 帮助）。

---

## 6. 核心页面信息架构与交互规范

### 6.1 模态栈治理（彻底消除弹窗叠弹窗）

建立全局**单栈 Sheet 调度器（Modal Stack）**，替代分散在各组件内部私自渲染 `<ServerModal />` 的做法：

1. 同一时刻 DOM 中最多只挂载 **1 个任务型 Sheet**（确认型 `Alert` 可短暂覆盖在顶层，但绝不在 Sheet 上再叠 Sheet）。
2. 当用户在 `AddContactModal` 或 `CreateRoomModal` 内点击「连接 / 部署私人中继」时：
   - 调度器自动暂存原弹窗草稿并压栈；
   - 关闭原 Sheet 并打开 `ServerModal`；
   - `ServerModal` 完成连接或关闭后，自动恢复原 Sheet 及用户输入草稿。
3. **脏表单关闭保护**：在 `CreateRoomModal`、`JoinRoomModal`、`AddContactModal`、`EditEndpointPanel` 中，若用户已修改表单字段，点遮罩或按 `Esc` 时弹出轻确认「放弃未保存的输入？」，防止误点丢失长指纹或配置。
4. **长表单粘性底栏**：所有含主提交按钮的弹窗（`CreateRoomModal`、`ServerModal`、`JoinRoomModal`、`AddContactModal`）均采用三段结构（固定 `.sheet-heading` + 可滚动 `.sheet-body` + 固定 `.sheet-footer`），底部最多 1 个 Primary 按钮居右、`取消`/次操作居左。

### 6.2 会话列表（[Sidebar.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/Sidebar.tsx)）

- **未读计数与层级减噪**：
  - 为每个会话维护本地未读计数，未读会话标题加粗并在行尾展示柔和陶土色未读胶囊（或无打扰小圆点）。
  - 正常在线的默认「私人中继」会话**不再每行平铺高噪药丸底色块**；仅对差异态与异常态展示轻徽章：**独立单房间（CF / Vercel）**、**离线密文模式**、**节点断连/失败**、**待审批条数**，让视线第一秒落到「人名 + 预览 + 时间 + 未读」。
- **会话右键 / 长按上下文菜单**：支持「查看详情」「复制邀请链接（独立房间）」「重连节点」「标为已读」「退出/删除」。
- **纯键盘列表导航**：搜索框按 `↓` 进入会话列表，列表中支持 `↑`/`↓` 切换会话、`Enter` 打开、`Esc` 清空搜索。

### 6.3 聊天视图与消息气泡（[ChatView.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/ChatView.tsx) / [MessageBubble.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/MessageBubble.tsx)）

- **同发送者连续消息聚类（Message Grouping）**：
  - 同一发送者在 **3 分钟内** 连续发送的消息合并为一组：
    - **1v1 私聊**：不再在每条气泡旁重复渲染己方头像与双方昵称（页头已清晰展示对方身份），最大化阅读宽度与信纸留白感。
    - **群聊**：仅在组内第 1 条消息显示发送者头像与昵称，后续同组气泡左对齐头像列缩进。
  - 组内气泡间距收紧为 `4px`，不同发送者或跨时段组间距为 `18px`；同组相邻侧圆角由 `15px` 收束为 `6px` 表达视觉归属，时间与投递状态默认挂在组末气泡下（悬停/轻点可看单条精确时间）。
- **消息上下文菜单与桌面悬浮微动作**：
  - 桌面端鼠标悬停气泡一侧浮现极轻透明操作条（复制正文、查看加密与签名详情、重试[失败时]）；右键或移动端长按打开上下文菜单（复制正文 / 查看签名与算法 / 保存附件 / 复制密文块 / 重试 / 删除本机记录）。
- **写信栏按信道语境自适应**：
  - **在线模式（私人中继 / 独立房间在线）**：底栏保持极简——左侧 1 个「发送文件（回形针）」+ 1 个「更多密文工具（`…` 弹出菜单，收纳：粘贴密文块、导入 `.pigeon-file` 离线密文）」，右侧 1 个主发送按钮。
  - **离线密文模式**：主操作栏直接展开「粘贴密文」「导出密文文件」与主按钮「生成密文」，让高频动作零折叠直达。
- **顶部栏与滚动分离**：聊天页头保持克制高度与留白，当消息流上滚至页头下方时仅显现 1px 极淡半透明发丝线，不堆砌模糊与重投影。

### 6.4 设置页 5 分组重构（[SettingsView.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/SettingsView.tsx)）

将当前 1067 行单页平铺重整为 **5 个稳定分区**，桌面端在设置视图内提供左侧轻量分类导航（并记住上次查看的分区），移动端采用 iOS 风格分组列表进入二级子页：

| 分组 | 包含项 | 呈现规范 |
| --- | --- | --- |
| **1. 身份与备份** | 个人名片、OpenPGP 指纹、复制/导出公钥、导出完整加密备份、仅导出 `.asc`（折叠为次级选项） | 完整加密备份作为唯一主按钮；明文风险提示采用柔和暖桃条 |
| **2. 锁定与数据保护** | 修改/设置访问口令、无操作自动锁定、切后台立即锁定（**Switch**）、备用抹除口令、连续输错自动抹掉数据 | 保持 Apple 风格中性安全术语；修改高危阈值校验主口令 |
| **3. 设备与多端同步** | 多端同步状态、当前设备命名、同步 ≤ 2 MB 小图（**Switch**）、已连接设备列表、发起历史同步、移除设备 | 清晰标注本机/在线态，移除设备走统一确认 Alert |
| **4. 高级密码学与传输** | 抗量子长期身份锚与封装代次、滚动封装钥、组织信任链（建组织/签发证书）、吊销联系人、离线密文块大小 | 默认面向进阶用户；**「吊销联系人」强制补齐二次确认 Alert**；技术标识符退居次级单行等宽块 |
| **5. 版本与危险操作** | 当前版本与系统信息、解锁后自动检查更新（**Switch**）、检查更新、GitHub 仓库链接；底部独立分隔「危险操作」（立即锁定、自吊销身份、清空全部本机数据） | 所有危险项统一使用确认 Alert，绝不与常规保存按钮混排 |

### 6.5 引导、部署与详情面板减负

- **首次引导（[Onboarding.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/Onboarding.tsx)）**：
  - 「椭圆曲线（Curve25519 / P-256）」默认采用 `Curve25519` 并移入「高级选项」折叠区，首屏仅保留「昵称 + 邮箱（可选）+ 访问口令 + 确认口令 + 更多数据保护（可选）」。
  - 口令长度与一致性校验就近内联显示在对应字段下方，而非等到提交时在底部报错。
- **新建房间 / 部署中继（[CreateRoomModal.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/CreateRoomModal.tsx) / [ServerModal.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/ServerModal.tsx)）**：
  - **移除 `CreateRoomModal` 独立单房间流程中的第 1 步「打开 GitHub 仓库点 Star」**，将开源仓库入口统一归位到「设置 → 版本与关于」页。
  - 每个部署 Tab 内遵守「一屏一主按钮」：「一键部署到 Cloudflare / Vercel」与底部粘性「部署好了，去连接 / 加入」区分主次层级（例如外链按钮用次级白底/暖灰底配云朵图标，底部推进主流程按钮作为唯一 Primary；或按步骤态切换主次）。
- **联系人与群组详情检查器（[ContactDetail.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/ContactDetail.tsx) / [GroupDetail.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/GroupDetail.tsx)）**：
  - **移除底部全宽主色「完成」按钮**（顶部已有明确关闭按钮，桌面宽屏为常驻可收起非模态检查器），避免喧宾夺主，把视觉焦点还给「标记为已验证」「复制邀请链接」「审批入群」等核心操作。

---

## 7. 控件语义、反馈、快捷键、文案与无障碍规范

### 7.1 控件语义统一

1. **四级按钮层级**：
   - `Primary`（陶土橙底 + 深墨字）：每屏/每弹窗**严格 ≤ 1 个**，用于唯一推进动作。
   - `Secondary`（`--surface-elevated` 底 + 1px `--border-control`）：常规辅助动作（探测、重连、导出、取消）。
   - `Quiet`（无底无框，悬浮显 `--surface-hover`）：次要高频微操作（复制、刷新、重命名、折叠展开）。
   - `Destructive`（`--danger-bg` 白字用于最终确认；触发入口用 `Quiet/Secondary` + `--danger-ink`）：所有不可逆操作触发后必须进入统一 `<ConfirmDialog>`。
2. **Switch 开关 vs Checkbox 复选框（HIG：切换）**：
   - **即时生效的偏好开关**（切后台锁定、多端同步小图、解锁自动检查更新、在此中继隐藏我）：统一采用胶囊形物理 **Switch 开关**（右对齐，整行可点击）。
   - **随表单提交或多选清单**（建群选成员、白名单选项、开启审批入群、删群同时删记录）：继续使用标准 **Checkbox 复选框**。
3. **统一破坏性确认规范（HIG：提醒）**：
   - 覆盖场景：删除联系人、退出群组/服务端房间、移除设备、吊销联系人、自吊销本身份、关闭备用抹除口令、移除私钥口令、清空全部本机数据。
   - 按钮标题必须使用具体动词（「删除联系人」「吊销联系人」「清空数据」），绝不使用模糊的「确定/好」；**禁止给破坏性按钮设为默认 Enter 自动提交**；始终提供「取消」并支持 `Esc` / `⌘.` 取消。
4. **Toast 与加载反馈规范（HIG：反馈 / 进度指示符 / 无障碍）**：
   - Toast 改为**有界队列（最多同时展示 2 条，不静默吞掉前一条）**；`info`/`success` 停留 `3s`，**`error` 类延长至 `6s` 且支持悬停暂停与手动点击 `×` 关闭**（放开该条 Toast 的 `pointer-events: auto`），确保用户有充足时间阅读并排障。
   - 按钮与加载区域在执行异步任务（验证口令、加密发送、探测节点、拉取目录）时，统一显示柔和旋转的活动指示符（Spinner），取代静态纯文字。

### 7.2 全平台键盘快捷键表（HIG：键盘）

macOS 使用 `⌘`（Command），Windows / Linux 自动映射为 `Ctrl`：

| 快捷键 | 作用域 | 操作 |
| --- | --- | --- |
| `⌘,` | 已解锁全局 | 打开 / 切换设置页 |
| `⌘K` 或 `⌥⌘F` | 已解锁全局 | 聚焦侧栏搜索框 |
| `⌘F` | 聊天视图内（P2） | 页内查找当前会话消息 |
| `⌘N` | 已解锁全局 | 打开「新建房间」弹窗 |
| `⇧⌘J` | 已解锁全局 | 打开「加入加密房间」弹窗 |
| `⇧⌘L` | 已解锁全局 | 立即锁定私钥并清空内存态 |
| `⌘I` | 聊天视图内 | 打开 / 收起联系人或群组检查器 |
| `⌃⌘S` | 桌面端已解锁 | 显示 / 隐藏会话列表边栏 |
| `↑` / `↓` | 侧栏会话列表焦点 | 上下切换会话 |
| `Esc` / `⌘.` | 弹层 / 灯箱 / 搜索 | 按优先级逐层关闭或清空 |
| `Enter` / `⇧Enter` | 桌面写信框 | 发送消息 / 换行（触屏端需按钮或 `⌘Enter` 发送） |

### 7.3 统一中文文案与术语表（HIG：编写）

| 禁止混用 / 开发黑话 | 规范标准文案 | 说明 |
| --- | --- | --- |
| 经典中继 / 该服务器 / 中继服务端 | **私人中继** | 全站统一口径（含 [ChatView.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/ChatView.tsx#L107-L109) 与 [AddContactModal.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/AddContactModal.tsx#L419)） |
| 点击 / 点按（跨端通用提示） | **选择 / 选取**（或直接用动词如「重命名」「重置缩放」） | 适配触屏与键鼠，避免在 iOS 上出现“点击” |
| 直接把 `ALLOW_DIRECTORY=false`、`BundleV2`、`pqAnchor`、`自签 root` 放主句 | **人话在前，技术名退居次级或折叠** | 例：「此中继已关闭成员目录，可通过对方分享的指纹添加」「长期身份锚（抗量子）」 |
| 表单底部集中报错 | **字段下方就近内联提示** + 指导性修复语 | 例：「请设置至少 6 位访问口令」优于「口令无效」 |

### 7.4 无障碍硬性检查清单（HIG：无障碍）

- **色彩与形状双重编码**：状态圆点 `.dot` 补充形态差异——`online` 实心圆、`connecting` 柔和呼吸空心环、`error` 感叹号微标、`disconnected` 低饱和细环，确保色盲用户无需依赖颜色即可分辨。
- **全端触控热区 ≥ `44×44px`**：排查并修复 `@media (pointer: coarse)` 下遗漏的小热区——包括 [MessageBubble.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/MessageBubble.tsx#L313) 的 `.verified-shield-btn`（视觉保持紧凑，透明伪元素扩展热区至 `44×44`）、[CreateRoomModal.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/CreateRoomModal.tsx#L476) 已选成员移除 `×`、[ContactDetail.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/ContactDetail.tsx#L148) 裸文字动作按钮。
- **ARIA 与焦点闭环**：
  - [AddContactModal.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/AddContactModal.tsx#L270) 的 3 个 Tab 统一改用 `role="tablist"` / `role="tab"` / `aria-selected` + 方向键导航，与 `CreateRoomModal`、`ServerModal` 保持一致。
  - [ImageLightbox.tsx](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/components/ImageLightbox.tsx#L244) 改为原生 `<dialog>` 或实现显式焦点陷阱（Focus Trap）与关闭后焦点还原，杜绝 `Tab` 键穿透到底层页面。
  - 关键安全状态提示（验证盾牌、投递失败原因）不依赖移动端不可见的原生 `title` 属性，确保键盘聚焦与轻点均可触达说明。

---

## 8. 分阶段落地路线图与验收标准

### 阶段 P0 — 视觉底座、深色模式与规范一致性（低风险高回报）
- **核心任务**：
  1. 重构 [styles.css](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/styles.css) 语义令牌体系：接入暖炭深色模式（`prefers-color-scheme: dark`）、高对比度（`prefers-contrast: more`）、双 `theme-color`、深色头像色板与小信鸽深色羽色；清除全部硬编码 `white`/`bg-white`。
  2. 升级字体排印：修正 `--font-sans` / `--font-serif` 栈序，聊天气泡正文切换为系统无衬线、标题与品牌寄语保留衬线；落地 `rem` 字号阶梯与 `tabular-nums`。
  3. 落地物理阻尼动效与 `:active` 微缩放反馈；统一 1px 极淡半透明发丝线与「一屏一主按钮」约束。
  4. 清理低挂果问题：统一全站「私人中继」术语与跨端文案；移除 `CreateRoomModal` 第 1 步 Star 卡片、移除 `ContactDetail`/`GroupDetail` 底部冗余主色「完成」按钮、隐藏 `Onboarding` 椭圆曲线到高级选项；补齐「吊销联系人」二次确认 Alert；修复小热区、`AddContactModal` Tab 语义、`ImageLightbox` 焦点陷阱、状态点双重编码与可交互错误 Toast。
- **验收标准**：浅色 / 深色 / 高对比度三态截图审查零对比度缺陷；`npm run typecheck && npm test` 全绿。

### 阶段 P1 — 信息架构升级与核心交互精进
- **核心任务**：
  1. 落地单栈 Sheet 管理器，彻底消除 `AddContactModal` / `CreateRoomModal` 内嵌套 `ServerModal`，并加入脏表单关闭确认与长表单粘性 `.sheet-footer`。
  2. 重构 `SettingsView` 为 5 分组架构（桌面分段记忆 + 移动分组下钻），即时偏好切换统一替换为物理阻尼 Switch。
  3. 宽屏（`≥ 1200px`）详情侧栏升级为非模态检查器（Inspector）；边栏支持桌面顶栏 `+` 菜单分位、折叠切换与拖拽调宽；移动端支持贴底 Sheet（带 Grabber 与下滑关闭）及左边缘右滑返回。
  4. 聊天流升级：同发送者 3 分钟连续消息聚类、会话列表未读数与信道降噪、写信栏按在线/离线语境自适应、消息与会话上下文菜单（桌面右键+悬停微动作，移动长按）。
  5. 接入全应用标准快捷键体系（`⌘,`、`⌘K`、`⌘N`、`⇧⌘L`、`⌘I`、`⌃⌘S`、列表 `↑`/`↓`、`⌘.`）。
- **验收标准**：桌面宽屏/常规屏/窄屏与移动端全流程交互回归测试通过；无任何嵌套 `<dialog>` 存在。

### 阶段 P2 — Apple 平台旗舰原生体验（演进项）
- **核心任务**：
  1. macOS Tauri 窗口：`minWidth` 放宽至 `420`、动态窗口标题、融合标题栏与原生菜单栏命令绑定。
  2. 搜索增强：会话列表扩展为全局消息/文件搜索（带范围栏 Scope Bar）+ 聊天页内 `⌘F` 查找高亮。
  3. 隐私便利升级：iOS / macOS 切后台自动隐私模糊幕帘；在严格保留主口令与备用抹除口令语义下，探索可选的 Touch ID / Face ID 短时恢复解锁。
