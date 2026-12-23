<div align="center">
  <img src=".stitch/designs/app-icon.png" alt="RiskControl App Icon" width="112" height="112" />
  <h1>RiskControl</h1>
  <p><strong>Local-first macOS security guardian &amp; AI supply-chain firewall.</strong></p>
  <p>
    Inspect hidden persistence, intercept risky AI package installs, isolate MCP plugins in macOS Seatbelt sandboxes, and protect 1Password &amp; SSH credentials — with zero cloud telemetry and zero third-party Go dependencies.
  </p>

  <p>
    <a href="https://github.com/zhimng/risk-control/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-C85A32.svg" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/macOS-14.0%2B%20(Apple%20Silicon)-171412.svg" alt="macOS 14.0+" />
    <img src="https://img.shields.io/badge/Go-1.24%2B%20%C2%B7%20Zero%20Deps-00ADD8.svg" alt="Go 1.24+ Zero Dependencies" />
    <img src="https://img.shields.io/badge/UI-SwiftUI%20%2B%20AppKit-E87A48.svg" alt="SwiftUI + AppKit" />
  </p>

  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
  </p>
</div>

---

## Why RiskControl?

Modern macOS developer machines run autonomous AI coding agents (Antigravity, Codex, Claude, Cursor, Windsurf) alongside hundreds of CLI tools, MCP servers, and background agents. That creates four silent risk surfaces:

1. **Unexposed Persistence & Listening Ports** — Unsigned `LaunchAgents`, hidden shell hooks, and unexpected `0.0.0.0` listeners running quietly in the background.
2. **Unchecked AI Package Installs** — Agents running `npx -y`, `uvx`, `pip`, `npm`, or `brew` with typosquatted packages, unpinned versions, or risky install scripts.
3. **Over-Privileged MCP Plugins & Sprawl** — Local stdio MCP servers inheriting full user-level filesystem access to `~/.ssh`, browser password stores, and `.env` files.
4. **Credential Exposure** — Plaintext secrets in dotfiles, browser-stored passwords alongside 1Password, and lax SSH key permissions.

**RiskControl** brings all four defense layers into a single native macOS app (`RiskControl.app`) + menu bar guardian + CLI (`riskctl`), powered by a 100% Go standard-library engine running strictly on your machine.

---

## Spatial Security Flow

RiskControl models your workstation as an interactive 6-node security flow:

```text
  [01] AI & Terminal Entry ──▶ [02] AI Install Guard ──▶ [03] AI Plugins & App Isolation ──▶ [04] 1Password & Password Safety
                                        │                              │
                                        ▼                              ▼
                                [Security Snapshot]          [Background Guard & Anti-Theft]
```

| Node | Capability |
|---|---|
| **01 · AI & Terminal Entry** | Detects installed AI clients, active TCP listeners, code signatures, and SHA-256 hash-pinned trust for unsigned local tools (such as Homebrew binaries). |
| **02 · AI Install Guard** | Intercepts `brew`, `npm`, `npx`, `pnpm`, `pnpx`, `yarn`, `bun`, `bunx`, `pip`, `pip3`, `python3 -m pip`, `uv`, `uvx`, and `pipx` with **Mode A** (auto-log & block high-risk) or **Mode B** (prompt every AI install), plus a dry-run **Policy Simulator**. |
| **03 · AI Plugins & App Isolation** | Audits MCP servers, AI skills/plugins, installed apps, temporary caches, and startup items. Wraps eligible stdio MCP servers in macOS kernel sandboxes (`sandbox-exec` / Seatbelt) in one click, with reversible **Quarantine Backups**. |
| **04 · 1Password & Password Safety** | Audits 1Password posture, browser password stores (`Chrome` / `Arc` / `Safari`), SSH key permissions, and plaintext secrets in configs (always redacted — secret values are never displayed or logged). |
| **Security Snapshot** | Captures timestamped system snapshots (`MM-dd HH:mm`) and diffs added, modified, or removed persistence, assets, and findings. |
| **Background Guard & Anti-Theft** | Periodically checks startup items and sensitive configs, deploys anti-theft decoy files (Canary honeypots) to catch unauthorized file reads, and includes a macOS Seatbelt / SBPL rule inspector & path tester. |

---

## Highlights

- **Native macOS 14+ Experience** — Built with SwiftUI + AppKit, adaptive Day / Night themes, left-aligned menu bar guard panel, optional Dock icon residency toggle, and automatic **Follow System** language detection (`English` / `简体中文`).
- **Zero External Go Dependencies** — The entire `riskctl` engine is written using only the Go standard library for maximum auditability and supply-chain safety.
- **Hash-Pinned Binary Trust** — Trusting an unsigned local binary binds both its file path and its SHA-256 digest; if the file is ever tampered with, trust automatically invalidates.
- **Reversible Safe Cleanup** — Every cleanup or MCP isolation edit is backed up atomically to the local Quarantine Backup vault so you can restore anything in one click.
- **100% Local & Private** — No cloud accounts, no telemetry, no outbound calls; the optional Web UI binds exclusively to `127.0.0.1`.

---

## Quick Start

### Prerequisites

- **macOS 14.0+** (Apple Silicon)
- **Go 1.24+** (for building `riskctl`)
- **Xcode Command Line Tools** (Swift toolchain for building `RiskControl.app`)

### Build & Launch the macOS App

```bash
# Clone the repository
git clone https://github.com/zhimng/risk-control.git
cd risk-control

# Build dist/RiskControl.app (Go engine + SwiftUI app + AppIcon + ad-hoc codesign)
make app

# Launch RiskControl
open dist/RiskControl.app
```

*(Optional)* Install to `/Applications`:

```bash
cp -R dist/RiskControl.app /Applications/RiskControl.app
open /Applications/RiskControl.app
```

### Grant Full Disk Access (Recommended)

To inspect protected system locations (such as Safari password stores and system `LaunchDaemons`):

1. Open **System Settings → Privacy & Security → Full Disk Access**.
2. Click `+` (or use the shortcut button inside RiskControl's **1Password & Password Safety** view) and enable **RiskControl.app**.
3. Restart RiskControl and run **Full Scan** (`⌘R`).

---

## CLI Usage (`riskctl`)

You can also run the standalone Go engine directly from your terminal. Pass `--lang en` or `--lang zh-Hans` to override the system locale:

```bash
# Build CLI binary only
make build

# Run a full local security scan (and optionally save a snapshot)
./bin/riskctl scan --lang en
./bin/riskctl scan --json --save-baseline --lang en

# View cached report or diff against the latest Security Snapshot
./bin/riskctl report --lang en
./bin/riskctl baseline save --lang en
./bin/riskctl baseline diff --lang en

# Manage Install Guard policy (Mode A: auto-log & block high-risk; Mode B: prompt all)
./bin/riskctl policy show
./bin/riskctl policy set-mode A
./bin/riskctl shim enable --mode A

# Isolate MCP servers in macOS Seatbelt sandboxes
./bin/riskctl sandbox list-mcp
./bin/riskctl sandbox wrap-mcp --id <asset-id> --preset standard
./bin/riskctl sandbox wrap-mcp --id <asset-id> --workdir ~/code/my-project

# Background Guard & Anti-Theft Decoy
./bin/riskctl sentinel enable
./bin/riskctl sentinel canary --enable
./bin/riskctl sentinel check

# Safe Quarantine Cleanup & Restore
./bin/riskctl cleanup preview --action purge_npx_cache
./bin/riskctl cleanup backups
./bin/riskctl cleanup restore <backup-id>

# Launch local-only Web Console (127.0.0.1:8787)
./bin/riskctl ui --lang en
```

State is stored locally under `~/.riskcontrol` (overridable via `RISKCTL_HOME`).

---

## Development & Testing

```bash
# Run full Go test suite with race detector & static checks
make test
make vet

# Run strict macOS Swift typecheck & SmokeTest
xcrun --sdk macosx swiftc -typecheck -warnings-as-errors \
  -target arm64-apple-macosx14.0 -framework SwiftUI -framework AppKit \
  macos/Sources/*.swift

xcrun --sdk macosx swiftc -target arm64-apple-macosx14.0 \
  -framework AppKit -framework Foundation \
  macos/Sources/Models.swift macos/Sources/L10n.swift macos/Tests/SmokeTest.swift \
  -o /tmp/rc-smoketest && /tmp/rc-smoketest && rm -f /tmp/rc-smoketest

# Clean build outputs
make clean
```

---

## Project Structure

```text
risk-control/
├── cmd/riskctl/           # CLI entrypoint
├── internal/
│   ├── baseline/          # Snapshot persistence & diff engine
│   ├── cleanup/           # Quarantine backup & atomic restore
│   ├── config/            # Policy configuration & hash-pinned binary trust
│   ├── credentials/       # 1Password, browser password store, SSH & secret scanner
│   ├── engine/            # Concurrent scan orchestrator & scoring model
│   ├── gateway/           # Package manager install guard & ledger
│   ├── inventory/         # Apps, Homebrew, npm/uv/pipx caches & AI clients
│   ├── persistence/       # LaunchAgents/Daemons, cron, shell RC & TCP listeners
│   ├── sandbox/           # macOS Seatbelt / SBPL generator, MCP wrapper & verifier
│   ├── sentinel/          # Background guard & anti-theft decoy monitor
│   └── server/            # Local loopback HTTP API & embedded Web UI
├── macos/
│   ├── Sources/           # Native SwiftUI + AppKit desktop & menu bar app
│   └── Tests/             # Bilingual L10n, design compliance & model SmokeTest
├── scripts/               # App bundle builder & AppIcon.icns generator
├── DESIGN.md              # Spatial Security Flow design system specification
└── LICENSE                # MIT License
```

---

## License

Released under the [MIT License](./LICENSE).
