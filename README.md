# RiskControl (`riskctl`) — macOS 终端与 AI 风控管家

`RiskControl` 是一款零外部依赖、100% Go 标准库驱动并配备原生 SwiftUI macOS 桌面端（`RiskControl.app`）的本地优先终端安全体检与 AI 资产风控工具，提供原生桌面应用、菜单栏常驻守护入口、CLI 命令行以及仅限本机回环访问的 Web 安全控制台，并支持全栈「简体中文 / English」实时切换。

## 核心能力（Phase 1 已完成）

1. **潜伏风险与持久化体检 (`internal/persistence`)**
   - 扫描用户/系统 `LaunchAgents` 与 `LaunchDaemons`（支持 XML 与二进制 plist 解析、SHA-256 哈希、`codesign` 签名检查、高危执行路径 `/tmp` / `/var/tmp` / `/Users/Shared` / `Downloads` / 隐藏目录、目标缺失及未签名 `RunAtLoad` 检测）。
   - 扫描 `crontab` 计划任务与 Shell 启动文件（`.zshrc`、`.zprofile`、`.zshenv`、`.bashrc`、`.bash_profile` 等），识别 `curl|wget | sh`、Base64 eval、`nohup`/`disown`、`PATH` 劫持及 `sudo`/`ssh`/`op`/`brew`/`npm` 别名劫持。
   - 实时扫描本地监听端口与可疑网络进程（`lsof -iTCP -n -P` 与 `ps`）。

2. **全域软件与影子依赖盘点 (`internal/inventory`)**
   - 盘点 macOS `.app` 应用（含超过 180 天未使用的陈旧应用提示）、Homebrew Formulae/Casks、npm 全局包及 `npx` 影子缓存（检测 `preinstall`/`install`/`postinstall` 生命周期钩子及磁盘占用）、Python `uv` 工具、`pipx` 虚拟环境与 `~/.local/bin` 独立可执行文件。
   - 盘点主流 AI 客户端资产（Antigravity / Gemini、Claude、Cursor、Codex、Windsurf、`.agents/skills`），提取 MCP Server 传输方式、命令与参数、仅提取环境变量**键名**（绝不读取或暴露值），标记未锁定版本的 `npx -y` / `uvx` 或 `sh -c`/`curl` 供应链风险。

3. **1Password 与凭据防线 (`internal/credentials`)**
   - 检查 1Password 安全态势：环境敏感变量泄露（`OP_SERVICE_ACCOUNT_TOKEN`、`OP_CONNECT_TOKEN`、`OP_SESSION_*`）、`op` CLI、`~/.config/op` 权限（`0700`）、1Password SSH Agent 配置以及 Touch ID / 剪贴板清除 / 浏览器密码库自查清单。
   - 扫描 AI MCP 配置、Shell RC 与 `.env` / `.npmrc` / `.pypirc` / `.aws/credentials` 中的明文密钥，所有敏感值在输出与日志中均强制脱敏，建议使用 `op://` 与 `op run`。
   - 检查 `~/.ssh` 目录（`0700`）与私钥权限（`0600`/`0400`）及未加密私钥风险。

4. **安全评分、基线快照与全栈双语策略 (`internal/engine`, `internal/baseline`, `internal/config`, `internal/i18n`)**
   - 并发执行全部扫描器（含超时控制与 Panic 隔离恢复），输出 0–100 综合安全评分与五维健康度（`latent_risk`、`software_sprawl`、`ai_supply_chain`、`ai_shadow_assets`、`credential_safety`）。
   - 支持本地安全基线快照存储与双语差异对比（新增 / 变更 / 移除）。
   - 状态目录默认 `~/.riskcontrol`（可通过 `RISKCTL_HOME` 环境变量覆盖），`policy.json` 持久化拦截模式、受保护路径与默认语言偏好（`zh-Hans` / `en`）。

---

## 原生 macOS 桌面应用（`RiskControl.app`）

`RiskControl.app` 采用 SwiftUI + AppKit 原生构建（支持 macOS 14.0+），内置已签名的 `riskctl` 核心引擎二进制：

- **Apple HIG 三栏渐进披露布局**：左侧毛玻璃侧边栏展示应用盾牌徽标、实时安全评分与五大安全域入口；中间主视图提供高可读性扫描卡片与筛选胶囊；右侧可折叠详情检查器在点击任意条目后展示完整描述、可复制路径与「在访达中显示」、执行命令、SHA-256 哈希、脱敏证据及修复建议。
- **浅色 / 深色外观自适应**：支持「跟随系统 / 浅色 / 深色」即时切换，采用适配对比度标准的语义化设计令牌与「图标 + 文案」双通道风险徽章。
- **菜单栏常驻盾牌图标**：在系统菜单栏实时显示安全评分，并提供一键扫描、打开主窗口与保存基线等快捷操作。
- **全栈简体中文 / English 切换**：切换语言后实时同步更新界面文案、扫描发现、`policy.json` 持久化配置与基线对比详情。

### 构建、安装与启动

```bash
# 构建原生 macOS 应用包 dist/RiskControl.app（自动编译并打包 riskctl 与图标资源，完成签名校验）
make app
# 或直接运行构建脚本
./scripts/build-app.sh

# 启动应用
open dist/RiskControl.app

# 安装到系统应用目录（可选）
cp -R dist/RiskControl.app /Applications/RiskControl.app
open /Applications/RiskControl.app
```

### 授予「完全磁盘访问权限」

为了完整读取系统受保护路径（如 Safari、部分 `LaunchAgents`/`LaunchDaemons` 或跨目录应用配置），请专门为 `RiskControl.app` 授权：

1. 打开「系统设置」→「隐私与安全性」→「完全磁盘访问权限」。
2. 点击 `+`（或直接在应用内「设置」页点击前往授权按钮），选择 `RiskControl.app`（位于 `/Applications/RiskControl.app` 或 `dist/RiskControl.app`）并开启开关。
3. 授权后重启 `RiskControl.app`，点击「立即扫描」（`⌘R`）即可生效。

---

## 构建 CLI 与运行测试

需要 Go 1.24+（本仓库 Go 部分零外部依赖）；构建 `.app` 需 macOS 14.0+ 与 Xcode Swift 工具链：

```bash
# 仅构建 CLI 二进制文件到 bin/riskctl
make build
# 或
GOCACHE=/tmp/riskctl-gocache go build -o bin/riskctl ./cmd/riskctl

# 运行全量 Go 测试（含 -race 竞态检测）与静态检查
make test
make vet

# 清理构建产物（bin/ 与 dist/）
make clean
```

---

## CLI 命令指南

所有终端文本输出均支持通过 `--lang <zh-Hans|en>` 指定语言（未指定时自动读取 `policy.json` 或系统区域设置）：

```bash
# 1. 执行全量本地安全体检
./bin/riskctl scan --lang zh-Hans
./bin/riskctl scan --lang en

# 输出完整 JSON 报告，并同时保存为安全基线
./bin/riskctl scan --json --save-baseline --lang zh-Hans

# 2. 读取最新缓存体检报告（若无缓存或语言不匹配则自动触发扫描）
./bin/riskctl report --lang zh-Hans
./bin/riskctl report --json --lang en

# 3. 安全基线管理
./bin/riskctl baseline save --lang zh-Hans   # 将当前或最近报告保存为基线
./bin/riskctl baseline list --lang zh-Hans   # 列出所有历史基线
./bin/riskctl baseline diff --lang en        # 实时扫描并与最新基线对比差异

# 4. 查看与更新策略配置（Mode A/B、语言与受保护路径）
./bin/riskctl policy show
./bin/riskctl policy set-mode A              # Mode A（默认推荐）：记录全部 AI 安装 + 高危操作审批
./bin/riskctl policy set-mode B              # Mode B：拦截审批全部 AI 安装
./bin/riskctl policy set-lang en             # 设置默认报告与输出语言（zh-Hans 或 en）
./bin/riskctl policy update < policy.json    # 从标准输入读取 PolicyConfig JSON，校验并持久化

# 5. 启动本地 Web 安全控制台
./bin/riskctl ui --lang zh-Hans              # 默认监听 127.0.0.1:8787 并自动打开浏览器
./bin/riskctl ui --addr 127.0.0.1:18787 --no-open --lang en

# 6. 安全清理与隔离备份恢复（Phase 2）
./bin/riskctl cleanup preview --json --lang zh-Hans --action purge_npx_cache
./bin/riskctl cleanup preview --lang zh-Hans --action remove_asset --domain ai_asset --id <资产编号>
./bin/riskctl cleanup apply --json --lang zh-Hans --action remove_asset --domain software --id <资产编号>
./bin/riskctl cleanup backups --json
./bin/riskctl cleanup restore <备份编号> --json --lang zh-Hans

# 7. 拦截保护垫片（Shim Guard）
./bin/riskctl shim status --json
./bin/riskctl shim enable --json
./bin/riskctl shim disable --json

# 8. 拦截策略模拟评估与实时拦截
./bin/riskctl intercept evaluate --json --lang zh-Hans --caller-ai -- npx -y reqeusts
./bin/riskctl intercept evaluate --lang zh-Hans --ai-agent claude -- npm install -g some-cli
./bin/riskctl intercept npm -- install zod@3.23.8 --ignore-scripts   # 通常由垫片自动调用

# 9. AI 安装审计台账
./bin/riskctl ledger list --json --limit 200
./bin/riskctl ledger clear --json

# 10. Seatbelt 内核沙箱与 MCP 沙箱包装（Phase 3）
./bin/riskctl sandbox profile --json --lang zh-Hans --preset standard --net outbound
./bin/riskctl sandbox check --json --lang zh-Hans --op file-read --target ~/.ssh/id_ed25519
./bin/riskctl sandbox exec --preset strict --workdir ~/workspace --net none -- /bin/echo ok
./bin/riskctl sandbox list-mcp --json --lang zh-Hans
./bin/riskctl sandbox wrap-mcp --json --lang zh-Hans --id <资产编号> --preset standard
./bin/riskctl sandbox unwrap-mcp --json --lang zh-Hans --id <资产编号>

# 11. 后台哨兵监控与 Canary 诱饵绊线（Phase 3）
./bin/riskctl sentinel status --json --lang zh-Hans
./bin/riskctl sentinel enable --json --interval 5s --lang zh-Hans
./bin/riskctl sentinel canary --json --enable --lang zh-Hans
./bin/riskctl sentinel check --json --lang zh-Hans
./bin/riskctl sentinel alerts --json --limit 200
./bin/riskctl sentinel clear-alerts --json
./bin/riskctl sentinel disable --json --lang zh-Hans
```

---

## Phase 2：安全清理与备份恢复

- **先演练后执行**：`cleanup preview` 只生成清理计划（项目、操作类型、预计释放空间、是否可恢复及注意事项），不修改任何文件；桌面端与 Web 控制台在确认前同样展示该计划。
- **两类清理操作**：
  - `purge_npx_cache`：一键清理全部 `~/.npm/_npx` 影子缓存（自动去重父子目录）；
  - `remove_asset`：按编号移除单个软件资产（`npx` 缓存、本地可执行文件、`uv` 工具、`pipx`、`npm` 全局包、非系统应用；`Homebrew` 软件包通过卸载命令处理）或 AI 资产（MCP 服务、Hook、插件、Skill、边车自动化）。
- **隔离备份而非直接删除**：文件与目录先移入 `~/.riskcontrol/backups/<备份编号>/`（目录权限 `0700`，清单文件 `0600`）；MCP 配置采用精准编辑，只移除目标条目，保留同级字段、注释与格式。
- **按字节原样恢复**：`cleanup restore <备份编号>` 将文件与配置恢复到清理前的字节级状态，并在备份列表中标记为已恢复。
- **硬性安全护栏**：拒绝清理 `/`、`/System`、`/usr`、`/bin`、`/sbin`、`/Library`、`/private` 等系统路径、关键系统应用与 RiskControl 自身，并阻止符号链接越界。
- **报告自动失效**：执行清理或恢复后缓存报告立即失效，下次读取时自动重新体检。

## Phase 2：拦截保护垫片（Shim Guard）

- `shim enable` 在 `~/.riskcontrol/shims/` 下为 `brew`、`npm`、`npx`、`pnpm`、`yarn`、`bun`、`pip`、`pip3`、`uv`、`uvx`、`pipx` 生成可执行垫片，并在 `~/.zshenv` 中幂等写入受管 PATH 区块（写入前自动备份为 `~/.zshenv.riskcontrol.bak`）。
- 垫片将调用转交给 `riskctl intercept <工具> -- <参数...>`：识别调用方是否为 AI 代理（环境变量与进程链），分析是否为安装或动态执行操作，并对拼写仇冒、远程地址安装、未锁定版本的 `npx`/`uvx`、非官方镜像源、安装脚本钩子与全局安装等供应链风险进行分级。
- 放行后从 PATH 中剥离垫片目录再执行真实程序，透明传递标准输入输出并返回子进程退出码；被拒绝或拦截时返回退出码 `77`。
- `shim disable` 移除受管区块与全部垫片，不影响 `~/.zshenv` 中的其他内容。新开的终端会话即可生效。

## Phase 2：模式 A/B 与原生审批弹窗

| 模式 | 记录 | 弹窗审批 |
| --- | --- | --- |
| 模式 A（默认） | 记录全部 AI 发起的安装操作 | 仅对高危与严重风险弹窗 |
| 模式 B | 记录全部 AI 发起的安装操作 | 对全部 AI 安装操作弹窗 |

- 审批通过 macOS 原生严重警告对话框展示命令、工作目录、软件包、AI 代理与风险原因；60 秒内未响应、取消或弹窗失败均按默认拒绝处理。
- 非交互环境（`RISKCTL_NONINTERACTIVE=1`）下命中审批条件的命令直接按策略拦截。
- 人工发起或非安装命令（如 `npm --version`）直接放行。使用 `riskctl policy set-mode A|B` 切换模式，使用 `riskctl intercept evaluate` 在不执行命令的前提下预览结论。

## Phase 2：AI 安装审计台账

- 每条被记录或审批的命令以追加方式写入 `~/.riskcontrol/ledger.jsonl`（权限 `0600`），包含时间、工具、完整命令、工作目录、软件包、是否全局安装、调用方与 AI 代理、进程链、风险等级与原因、决策及退出码。
- 决策取值：`allowed`（已放行）、`approved_by_user`（用户批准）、`denied_by_user`（用户拒绝）、`blocked_timeout`（超时拦截）、`blocked_policy`（策略拦截）。
- 通过 `riskctl ledger list`、桌面端「拦截与台账」页面或 Web 控制台查看与筛选；`riskctl ledger clear` 清空台账。
- 测试或隔离运行时可设置 `RISKCTL_HOME` 指定状态目录，并配合临时 `HOME`，避免修改真实的 `~/.zshenv`。

---

## Phase 3：Seatbelt 内核沙箱隔离 (`internal/sandbox`)

- **内核级访问隔离**：基于 macOS 原生 `/usr/bin/sandbox-exec` 与 `SBPL` 策略语言构建独立进程沙箱，通过 `sandbox profile` 生成并校验 `(version 1)` 策略文件，自动转义路径引号与控制字符防止策略注入。
- **双预设与三档网络策略**：
  - `standard` 预设默认放行系统与工作区只读，网络默认 `outbound`；
  - `strict` 预设仅放行系统运行时、`WorkDir` 与显式授权读取路径，网络默认 `none`；
  - 支持 `outbound`（允许出站）、`loopback`（仅限回环通信）与 `none`（完全断网）三档切换。
- **高危凭据库与持久化防线**：
  - 无条件禁止读写 `~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.kube`、`~/.config/op`、`~/.1password`、`1Password` 本地容器与钥匙串、主流浏览器 Cookie 与密码库、`~/.npmrc`、`~/.pypirc`、`~/.netrc`、`~/.env` 及 `policy.json` 受保护路径；
  - 写操作严格限制在工作目录、临时目录与终端设备内，并显式阻断写入 `LaunchAgents`、`LaunchDaemons` 与 Shell 启动文件。
- **规则模拟器与命令行执行**：`sandbox check` 可在不启动子进程的前提下精确评估 `file-read`、`file-write` 与 `network` 是否放行及命中的 `SBPL` 规则；`sandbox exec` 将任意命令放入内核沙箱执行并透传退出码。
- **MCP 服务一键沙箱包装**：`sandbox list-mcp` / `wrap-mcp` / `unwrap-mcp` 自动识别可包装的本地 `stdio` MCP 服务，先在 `~/.riskcontrol/backups/sbx-.../` 创建 `0700`/`0600` 备份并将原始命令记录到 `sandbox_mcp.json`，再精准改写 JSON（含 `.claude.json` 项目作用域条目）或 Codex TOML 配置为经 `riskctl sandbox exec` 启动；解除包装后原样恢复原始命令，并自动使缓存体检报告失效。

## Phase 3：后台哨兵与 Canary 诱饵绊线 (`internal/sentinel`)

- **关键文件持续完整性监控**：监控用户与系统 `LaunchAgents`/`LaunchDaemons`、Shell 启动配置（计算 `SHA-256` 前自动剥离受管的 `Shim Guard` 区块，避免日常开关产生误报）、主流 AI 客户端 MCP 与 Hook 配置以及 `~/.ssh/authorized_keys`、`~/.ssh/config`。
- **Canary 诱饵凭据绊线**：启用后在 `~/.riskcontrol/canary/vault_credentials.env`（`0600`）写入带内部水印的诱饵凭据，持续追踪 `SHA-256`、`ModTime` 与 Darwin `Atimespec` 访问时间戳；一旦被篡改、删除或被未授权读取，立即触发 `critical` 级别 `canary_triggered` 告警。
- **静默基线与告警台账**：首次执行 `sentinel check` 仅建立初始快照，不产生误报；后续巡检检测 `added`、`modified`、`removed` 与 `canary_triggered` 变更，将告警追加写入 `~/.riskcontrol/sentinel_alerts.jsonl`（`0600`），并在桌面端检查器与 Web 控制台展示变更前后 `SHA-256` 哈希与修复建议。
- **LaunchAgent 常驻与原生通知**：`sentinel enable` 写入 `~/Library/LaunchAgents/com.riskcontrol.sentinel.plist` 并按配置间隔调用 `sentinel run`；命中告警时通过安全转义的 macOS 原生通知横幅发送速率受限提醒，支持在隔离测试环境通过 `RISKCTL_SKIP_LAUNCHCTL=1` 跳过真实 `launchctl` 加载。

---

## Web 控制台安全模型

`riskctl ui` 内置严格的安全防线，确保本地安全报告与策略接口不被外部网络或恶意网页窃取，同时支持浅色/深色主题切换、右侧详情检查器抽屉以及「简体中文 / English」实时联动：

1. **强制回环绑定**：仅允许监听 `127.0.0.1`、`::1` 或 `localhost`；拒绝 `0.0.0.0` 或任何非回环地址。
2. **随机 Token + 隔离会话 Cookie**：每次启动生成 32 字节 `crypto/rand` 随机 Hex Token，通过 `crypto/subtle.ConstantTimeCompare` 校验；浏览器访问 `/?token=...` 后服务端下发 `HttpOnly; SameSite=Strict; Path=/` 的 `riskctl_session` Cookie，前端在加载时立即通过 `history.replaceState` 清除 URL 中的 `?token=` 参数。
3. **DNS Rebinding 与 CSRF 防护**：所有请求校验 `Host` 请求头必须为回环地址；状态变更请求（`POST`/`PUT`）校验 `Origin` 必须为同源回环地址。
4. **严格响应安全头**：所有响应均附带 `Content-Security-Policy`、`X-Frame-Options: DENY` 与 `X-Content-Type-Options: nosniff`。
5. **零外部静态资源**：前端 HTML/CSS/JS 通过 `//go:embed` 直接编译进二进制文件，不加载任何外部 CDN 资源。

---

## 完整架构（Phase 1 – Phase 3）

```text
RiskControl.app (SwiftUI + AppKit) / 菜单栏守护 ──▶ riskctl CLI ──▶ internal/engine
Web 安全控制台 (127.0.0.1 回环 + Token/Cookie) ─────────┘               │
  ├─ Phase 1：internal/{persistence,inventory,credentials,baseline,config,i18n}
  ├─ Phase 2：internal/{cleanup,gateway,ledger}
  └─ Phase 3：internal/{sandbox,sentinel}
```

- **Phase 1（已完成）：全域可见性、原生桌面端与基线盘点**
  - 本地潜伏持久化、软件与影子依赖、AI 资产与 `1Password`/凭据全量体检；
  - 原生 macOS 桌面端（`RiskControl.app`）、CLI 工具与本地隔离 Web 安全控制台，全栈支持简体中文与英文；
  - 安全基线快照对比与策略配置持久化。
- **Phase 2（已完成）：AI 运行时拦截与主动防护**
  - 拦截保护垫片、模式 A/B 原生审批弹窗与 AI 安装审计台账；
  - 安全清理、隔离备份与按字节原样恢复。
- **Phase 3（已完成）：Seatbelt 内核沙箱、后台哨兵与 Canary 诱饵绊线**
  - Apple `Seatbelt` `SBPL` 内核沙箱策略生成、访问规则模拟、命令隔离执行与 `MCP` 服务一键沙箱包装/解除；
  - `LaunchAgent` 后台哨兵持续巡检、关键持久化/`SSH`/`MCP`/Shell 配置防篡改告警及 `Canary` 诱饵凭据访问绊线；
  - 桌面端与 Web 控制台新增「沙箱与哨兵」工作台、实时告警检查器与菜单栏状态胶囊。
