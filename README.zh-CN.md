<div align="center">
  <img src=".stitch/designs/app-icon.png" alt="RiskControl 应用图标" width="112" height="112" />
  <h1>RiskControl</h1>
  <p><strong>本地优先的 macOS 安全管家与 AI 供应链防火墙</strong></p>
  <p>
    排查潜伏启动项与监听端口、实时拦截高危 AI 装包命令、用 macOS Seatbelt 沙箱一键隔离 MCP 插件、守护 1Password 与 SSH 私钥安全 —— 零云端上报，Go 引擎零第三方依赖。
  </p>

  <p>
    <a href="https://github.com/zhimng/risk-control/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-C85A32.svg" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/macOS-14.0%2B%20(Apple%20Silicon)-171412.svg" alt="macOS 14.0+" />
    <img src="https://img.shields.io/badge/Go-1.24%2B%20%C2%B7%20Zero%20Deps-00ADD8.svg" alt="Go 1.24+ Zero Dependencies" />
    <img src="https://img.shields.io/badge/UI-SwiftUI%20%2B%20AppKit-E87A48.svg" alt="SwiftUI + AppKit" />
  </p>

  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong>
  </p>
</div>

---

## 为什么做 RiskControl？

当你在 Mac 上同时使用 Antigravity、Codex、Claude、Cursor、Windsurf 等 AI 编程助手时，终端与本地环境会面临四类隐蔽风险：

1. **未暴露的持久化与网络监听**：无签名的后台自启项、Shell 启动脚本注入以及异常 `0.0.0.0` 监听端口。
2. **失控的 AI 装包行为**：AI 自动执行 `npx -y`、`uvx`、`pip`、`npm`、`brew` 时，可能拉取仿冒投毒包、未锁版本依赖或高危安装脚本。
3. **权限过大的 MCP 插件与软件膨胀**：本地进程型 MCP 插件默认继承你的完整用户权限，可直接读取 `~/.ssh`、浏览器密码库与 `.env` 文件。
4. **凭据与密码暴露**：配置文件中的明文密钥、与 1Password 并存的浏览器内置密码库，以及权限过松的 SSH 私钥。

**RiskControl** 将这四道防线整合为一款原生 macOS 应用（`RiskControl.app`）+ 菜单栏守护 + 命令行工具（`riskctl`），核心引擎完全由 Go 标准库编写，100% 本地运行。

---

## 六节点安全链路

```text
  [01] AI 与终端入口 ──▶ [02] AI 安装拦截 ──▶ [03] AI 插件与软件隔离 ──▶ [04] 1Password 与密码安全
                                │                          │
                                ▼                          ▼
                         [系统安全快照]            [后台守护与防窃密]
```

| 节点 | 核心能力 |
|---|---|
| **01 · AI 与终端入口** | 自动识别已安装的 AI 客户端与活跃监听端口，检查代码签名，并支持对 Homebrew 等可信无签名工具进行 **路径 + SHA-256 指纹绑定信任**。 |
| **02 · AI 安装拦截** | 在不改动原开发工具的前提下，接管 `brew`、`npm`、`npx`、`pnpm`、`pnpx`、`yarn`、`bun`、`bunx`、`pip`、`pip3`、`python3 -m pip`、`uv`、`uvx`、`pipx` 装包入口，支持 **模式 A**（自动记录并拦截高危）与 **模式 B**（全部弹窗审批），内置无副作用**策略模拟测试**。 |
| **03 · AI 插件与软件隔离** | 统一盘点 MCP 插件、技能与插件、已装软件、临时缓存与开机启动项；支持通过 macOS 内核级沙箱（Seatbelt）一键开启 MCP 隔离，所有清理操作均自动进入**隔离备份箱**支持随时原样还原。 |
| **04 · 1Password 与密码安全** | 检查 1Password 安全态势、浏览器内置密码库（Chrome / Arc / Safari）、SSH 私钥权限与明文密钥（所有敏感值强制脱敏，绝不展示或落盘）。 |
| **系统安全快照** | 记录带完整日期时间（`MM-dd HH:mm`）的系统安全状态快照，自动对比后续新增、变更与移除项。 |
| **后台守护与防窃密** | 定时检查启动项与关键配置篡改，支持部署**防窃密诱饵文件**（Canary 蜜罐原理）感知异常偷读行为，并提供 macOS Seatbelt / SBPL 规则科普与路径测试工具。 |

---

## 核心特性

- **原生 macOS 14+ 体验**：SwiftUI + AppKit 原生构建，支持日间/夜间主题、图标左对齐菜单栏浮窗、可选隐藏 Dock 图标，语言默认**跟随系统**（支持中英文实时切换）。
- **Go 零外部依赖**：核心引擎仅使用 Go 标准库，供应链干净透明、易于审计。
- **SHA-256 指纹绑定信任**：信任无签名程序时同时锁定文件路径与文件内容哈希，文件一旦被篡改立即失效并重新告警。
- **可逆安全清理**：清理软件、缓存或配置修改前自动原子化备份，随时可一键还原。
- **100% 本地隐私**：无账号体系、无云端遥测，内置 Web 控制台仅监听 `127.0.0.1` 本机回环。

---

## 快速开始

### 环境要求

- **macOS 14.0+**（Apple Silicon）
- **Go 1.24+**
- **Xcode 命令行工具**（Swift 编译环境）

### 构建并启动 macOS 应用

```bash
git clone https://github.com/zhimng/risk-control.git
cd risk-control

# 一键构建并签名 dist/RiskControl.app
make app

# 启动应用
open dist/RiskControl.app
```

（可选）安装到 `/Applications`：

```bash
cp -R dist/RiskControl.app /Applications/RiskControl.app
open /Applications/RiskControl.app
```

### 授予「完全磁盘访问权限」（推荐）

为了完整扫描 Safari 密码库与系统级 `LaunchDaemons`：

1. 打开 **系统设置 → 隐私与安全性 → 完全磁盘访问权限**。
2. 点击 `+`（或直接在「1Password 与密码安全」弹窗底部点击授权按钮），勾选 **RiskControl.app**。
3. 重启应用并点击 **全局扫描**（`⌘R`）。

---

## CLI 命令行指南（`riskctl`）

```bash
# 仅构建 CLI 二进制
make build

# 执行全量本地安全扫描 / 保存安全快照
./bin/riskctl scan --lang zh-Hans
./bin/riskctl scan --json --save-baseline --lang zh-Hans

# 快照对比
./bin/riskctl baseline save --lang zh-Hans
./bin/riskctl baseline diff --lang zh-Hans

# 安装拦截策略（模式 A / 模式 B）
./bin/riskctl policy show
./bin/riskctl policy set-mode A
./bin/riskctl shim enable --mode A

# MCP 隔离保护
./bin/riskctl sandbox list-mcp
./bin/riskctl sandbox wrap-mcp --id <资产ID> --preset standard
./bin/riskctl sandbox wrap-mcp --id <资产ID> --workdir ~/code/my-project

# 后台守护与防窃密诱饵
./bin/riskctl sentinel enable
./bin/riskctl sentinel canary --enable
./bin/riskctl sentinel check

# 安全清理与隔离备份还原
./bin/riskctl cleanup preview --action purge_npx_cache
./bin/riskctl cleanup backups
./bin/riskctl cleanup restore <备份ID>

# 启动仅本机访问的 Web 控制台（127.0.0.1:8787）
./bin/riskctl ui --lang zh-Hans
```

所有本地状态默认存放在 `~/.riskcontrol`（可通过 `RISKCTL_HOME` 环境变量自定义）。

---

## 测试与开发

```bash
# 运行 Go 全量单测（含竞态检测）与静态检查
make test
make vet

# 运行 Swift 严格类型检查与 macOS 冒烟测试
xcrun --sdk macosx swiftc -typecheck -warnings-as-errors \
  -target arm64-apple-macosx14.0 -framework SwiftUI -framework AppKit \
  macos/Sources/*.swift

xcrun --sdk macosx swiftc -target arm64-apple-macosx14.0 \
  -framework AppKit -framework Foundation \
  macos/Sources/Models.swift macos/Sources/L10n.swift macos/Tests/SmokeTest.swift \
  -o /tmp/rc-smoketest && /tmp/rc-smoketest && rm -f /tmp/rc-smoketest
```

---

## 开源许可

本项目基于 [MIT License](./LICENSE) 开源。
