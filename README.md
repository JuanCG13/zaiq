<p align="center">
  <img src="assets/zaiq-logo-banner.svg" alt="ZaiQ — Zero-Dependency C11 Agent Harness" width="840" />
</p>

<p align="center">
  <strong>Zero-dependency C11 AI agent CLI harness engineered for microsecond pointer memory, deterministic ≤5K compaction, and long-running autonomous loops across OpenAI, OpenRouter, any OpenAI-compatible API, and local models.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/C11-Zero_Dependencies-87d7ff?style=flat-square&logo=c&logoColor=0d1117" alt="C11 Zero Dependencies" />
  <img src="https://img.shields.io/badge/Context_Cap-%E2%89%A4128K-5f87af?style=flat-square" alt="Context Cap <=128K" />
  <img src="https://img.shields.io/badge/Working_Memory-%E2%89%A45K_Deterministic-87d7ff?style=flat-square" alt="Working Memory <=5K" />
  <img src="https://img.shields.io/badge/Platform-Linux_%7C_macOS_%7C_Windows_(WSL2)-5f87af?style=flat-square" alt="Linux, macOS, and Windows (WSL2)" />
  <img src="https://img.shields.io/badge/License-MIT-98c379?style=flat-square" alt="MIT License" />
</p>

---

**ZaiQ** (*from the InzaiQ philosophy: Innovation, Intelligence, Quality*) is an all-in-one **pure C11 agent harness & native Obsidian Precision Multi-Project Desktop App (~1.1 MB stripped, 0 external runtime deps)** that compiles in under two seconds. Instead of letting context drift until an expensive LLM summarizes itself—or burning hundreds of megabytes of RAM on Electron/Node/Python wrappers—ZaiQ keeps durable state in **`mmap` + `pread` O(1) pointer indexes + inverted trigram sidecars (`mem.tri`)** (both per-project `.zaiq/` and global `~/.zaiq/global_mem/`), hard-caps every turn at **≤128K tokens**, deterministically rolls working memory down to **≤5K tokens in ~47–71 µs**, ships a native **C11 Recursive Language Model (RLM) runtime + adaptive blind `--ro` verifier (`--rlm-verify=always|auto|off`)** and **validation-gated continual harness learning (`/refine`, `/eval`, `ZAIQ_HARNESS_RO=1`)** that boost any connected model, searches multi-million-symbol monorepos and multi-million-record memory vaults in **microseconds** via native **C11 inverted trigram indexes**, schedules **zero-idle OS crons**, looks up live library docs via **Context7 + zero-key `/llms.txt` fallback**, and runs a native **Obsidian Precision Multi-Project Command Center (`zaiq app`)** using thin OS WebViews (`~55 KB` `WKWebView` on macOS, `~19 KB` `dlopen` WebKitGTK on Linux, zero Electron) with drag-and-drop multi-folder workspaces, collapsible chat groups, `#tags`, non-destructive chat merging, live structured execution timelines, and 1-click project import from **Claude Code**, **OpenAI Codex**, and **Antigravity**.

### By the Numbers (`v1.13.0`)

| Metric | Measured Result | Why It Matters |
| :--- | :--- | :--- |
| **Binary size (all-in-one)** | **~1.1 MB** stripped (`0` external deps) | CLI + Multi-Project Desktop HTTP/SSE + RLM & `/refine` + Trigram CodeGraph & Memory + Micro-Browser + Crons + Global Vault |
| **Terminal-Bench 2.1 (Harbor `0.32+`)** | **`26/40` (`65.0%`) first-shot · `28/40` (`70.0%`) recheck · `4/4` (`100%`) Systems/Security** | Contamination-free held-out eval on 1× L4 (`Qwen4-35B-A3B`) with ZaiQ-RLM + frozen `H*` (`ZAIQ_HARNESS_RO=1`) + `33` verified SFT trajectories exported |
| **Resident memory (RSS)** | **~2.0 MB** idle (`-100 KB` anon heap drift over `260K` soak ops) | ~30–100× lighter than Electron/Node/Python agent apps; zero leaks under ASan/LSan |
| **50-Year Global Vault (`2,000,000` records)** | **`mem_find` `1.47 µs` (10K) · `7 µs` miss / `112 µs` hit / `847 µs` proj (2M)** | **`mem.tri` LSM trigram sidecar (`17,912×` faster global miss at 2M, `0` parity errors)** + flat `O(1)` put (`3 µs`) & `2 µs` pread get across `200` projects |
| **Linux Kernel CodeGraph v2 (Trigram)** | **`66,338` files · `2.49M` syms · `31.2M` trigram postings -> `60 µs` p50 find** | **`958×` faster** than linear scan (`57.5 ms -> 60 µs`), `0 µs` miss, `0` parity errors vs brute-force; also `kubernetes` (`49 µs`) & `vscode` (`43 µs`) |
| **16-Process Concurrent Vault** | **74,769–80,003 ops/s** (`24,001/24,001` intact · full find `402 µs`) | `flock()` + `O(delta)` generation-verified sync + atomic `mem.tri`; zero torn lines or lost writes |
| **5,000-Turn Marathon + `135 MiB` Session** | **0.88 s** (`500` rolls · `67 µs` p50) · `135 MiB` load in **`61 ms`** | Hard `≤128K` ctx / `≤5K` workmem + `100%` Day-1 pin & objective survival past `4×` the `32 MiB` window |
| **4.30 GiB Blob Store (`> UINT32_MAX`)** | **`36 ms` full rebuild · `1 µs` p50 / `4 µs` p99 random preads** | True 64-bit offsets verified across `17,600 × 256 KiB` blobs crossing both `2 GiB` and `4 GiB` (`0` hash errors) |
| **50-Year Cron Clock & Log Rotation** | **`1,774,433` fires (`2026..2076`, 12 leap days, Y2038+38y) · `0` errs** | OS-native 1-min tick (`systemd`/`launchd`/`crontab`), `50,000` logs read in `15 ms`, auto-pruned to `≤200` |
| **Adversarial Fuzz & Desktop Storm** | **`1,500` corrupt indexes (incl. `mem.tri` & `graph.idx`) + `8,000` parser + `300` HTTP = `0` crashes** | Verified clean under `ASan + UBSan + LSan` & `ThreadSanitizer`; `32`-thread Desktop storm `0` errors / `0` 503s |

> [!WARNING]
> **Autonomous (YOLO) execution by default.** ZaiQ runs shell commands, atomic file writes, and memory tools without interactive confirmation prompts so long-running loops never stall. Guard unattended runs with `--verify-cmd`, `--max-tokens`, or read-only workers (`--ro`).

---

## How ZaiQ Compares to Modern Agent Harnesses

Modern coding agents optimize for different constraints. The table below compares **ZaiQ v1.13.0** honestly against the leading open-source and vendor CLIs based on their published architectures:

| Capability | **ZaiQ (`v1.13.0`)** | **Claude Code** | **OpenAI Codex CLI** | **Pi (`pi-coding-agent`)** | **OpenCode** | **Gemini CLI** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Runtime & Binary** | **~1.1 MB pure C11** (`0` runtime deps; static musl Linux / native macOS) | TypeScript / Bun standalone (~100+ MB runtime) | Rust (`codex-rs`) native binary + app-server | TypeScript (Node.js / Bun + `pi-tui`) | TypeScript / Bun server + SolidJS TUI / Tauri desktop | TypeScript (Node.js / Bun + React / Ink) |
| **Idle RAM Footprint** | **~2.0 MB RSS** | ~100–300+ MB | ~20–60 MB | ~50–120 MB | ~100–300 MB (higher with Tauri webview) | ~100–250 MB |
| **Context Compaction** | **Deterministic `≤5K` tiered roll in `~47–71 µs`** (`0` LLM calls, pinned invariants never evicted) | LLM-based `/compact` summarization | LLM-based compaction / thread roll | LLM-based tree-session compaction | LLM-based compaction | LLM-based `/compress` |
| **Durable Memory** | **O(1) `mmap` + `pread` + `mem.tri` trigram sidecar** (`2M` records tested: `7 µs` miss / `112 µs` hit, `flock`-safe) | Markdown files (`CLAUDE.md` / auto-memory notes) | `AGENTS.md` + local session rollout files | Tree-structured JSONL sessions + extensions | SQLite (Drizzle) sessions + `AGENTS.md` | `GEMINI.md` + file-based memory |
| **RLM & Continual Harness** | **Built-in C11 RLM (`rlm_exec`) + adaptive `--ro` verifier + validation-gated `/refine` & `/eval`** (auto-rollback, `ZAIQ_HARNESS_RO=1`) | Manual `CLAUDE.md` edits | Manual `AGENTS.md` edits | Via custom extensions | Manual `AGENTS.md` edits | Manual `GEMINI.md` edits |
| **Monorepo CodeGraph** | **Built-in C11 incremental v2 trigram CSR (`graph.idx`)** — `60 µs` p50 on Linux kernel (`2.49M` syms) | Shell `grep` / `ripgrep` + optional LSP/MCP | Shell `ripgrep` + optional MCP | 4-tool minimalist core (`read`/`write`/`edit`/`bash`) | Built-in `ripgrep` + optional LSP/MCP | Shell `grep` / `glob` + optional MCP |
| **Native Desktop App** | **Built-in `zaiq app` (`42.9 KB` gzip Obsidian Precision UI)** over `127.0.0.1:0` HTTP/SSE (`0` Electron, drag-and-drop, visual-stress verified) | Separate Electron desktop app / web UI | Separate Codex app / IDE extension | Terminal-first (extensible via RPC/SDK) | Separate Tauri desktop / web client | Terminal-first / IDE companion |
| **Web Search & Browser** | **Built-in zero-key federated C11 search + pure-C11 CDP micro-browser** (Lightpanda / Chrome) | Provider web search tool + MCP | Built-in OpenAI web search (`--search`) | Via extensions / MCP | Provider web search + MCP | Built-in Google Search grounding |
| **OS Automations / Crons** | **Built-in zero-idle OS crons** (`systemd`/`launchd`/`crontab`, `flock`, auto log rotation) | Cloud / desktop scheduled tasks or external cron | External scheduler / CI / cloud tasks | Via custom extensions or external cron | External scheduler / SDK | External scheduler / headless `-p` |
| **LLM Providers** | **Multi-provider**: OpenAI, Codex Device Code, OpenRouter, any OpenAI-compatible API, Ollama/vLLM, optional local CLI | Anthropic Claude (API / Claude Max / Bedrock / Vertex) | OpenAI / ChatGPT Codex (plus custom OpenAI-compat providers) | **Multi-provider** (`pi-ai`: OpenAI, Anthropic, Google, Ollama, etc.) | **Multi-provider** (Vercel AI SDK: 75+ providers + local) | Google Gemini (API / Vertex / Google account) |
| **Ecosystem Interop** | Drop-in `SKILL.md` / `AGENTS.md` / `CLAUDE.md`, MCP Stdio + HTTP, **1-cmd `zaiq migrate all`** | Native `CLAUDE.md`, Skills, Plugins, MCP | Native `AGENTS.md`, Skills, TOML MCP | TypeScript extension / skill / package ecosystem | `AGENTS.md`, Skills, Plugins, MCP | `GEMINI.md`, Extensions, MCP |
| **Longevity & Sanitizer Proof** | **50-Year Colab aging lab (`2M` vault, `4.3 GiB` blobs, Linux kernel), ASan/UBSan/LSan + TSan + multi-arch CI** | Proprietary QA + OSS plugin ecosystem | Open-source Rust test suite + OS sandboxing | Open-source TS test suite | Open-source TS test suite | Open-source TS test suite |

> [!NOTE]
> **Honest Trade-Offs (When Another Harness May Fit Better):**
> - **OS Support**: ZaiQ targets POSIX directly (**Linux**, **macOS**, **Windows via WSL2**). If you need native PowerShell/Win32 execution without WSL2, Codex CLI, Claude Code, Pi, OpenCode, or Gemini CLI run natively on Windows.
> - **OS-Level Sandboxing vs YOLO Speed**: ZaiQ executes commands autonomously by default (guarding unattended runs with `--ro`, `--verify-cmd`, and `--max-tokens`). If you require kernel-enforced per-command Seatbelt/Landlock sandboxing on untrusted repositories, run ZaiQ inside a container/VM or pair with Codex CLI's OS sandbox.
> - **Heuristic CodeGraph vs Full Compiler LSP**: ZaiQ's C11 CodeGraph indexes 66,338 Linux kernel files in ~23 s and searches 2.49M symbols in 60 µs with zero language-server setup, using fast structural lexing rather than full compiler type-checking. When you need semantic type inference or cross-module refactoring diagnostics, connect an LSP/MCP server alongside ZaiQ.

---

## Why ZaiQ?

| Dimension | Typical Node / Python Agent CLIs | **ZaiQ (`zaiq`)** |
| :--- | :--- | :--- |
| **Footprint & startup** | 80–300 MB runtime + Electron/dependency tree | **~1.1 MB pure C11 all-in-one binary**, ~2.0 MB RSS, zero external deps |
| **Desktop GUI** | 250–600 MB Electron app + separate daemon | **`zaiq app`**: embedded **42.9 KB gzip** Obsidian Precision Multi-Project Command Center (drag-and-drop multi-folder workspaces, project quick-filter, chat groups, `#tags`, chat merge, Claude/Codex/Antigravity import, live execution timeline) + `~19–55 KB` native WebView over `127.0.0.1:0` HTTP/1.1 + SSE |
| **Memory lookup** | Scans full JSON/Markdown logs or runs a separate DB | **O(1) `mmap` + `mem.tri` trigram sidecar** (`1.47 µs` at 10K · `7 µs` miss / `112 µs` hit at `2M` records, `flock`-safe) |
| **Codebase navigation** | Repeated blind `grep` calls burning tokens | **Native C11 CodeGraph v2 trigram CSR (`60 µs` on Linux kernel)**: `graph_find`, `graph_refs`, `graph_map` |
| **Workflow & Automations** | Heavy prompt packs or always-on background daemons | **Native ODD FSM (`< 250` tok)** with auto `--ro` verifier + **zero-idle OS crons (`1.4 ms` tick, 50-yr verified)** |
| **Ecosystem migration** | Manual copy-paste of skills, MCPs, and memories | **1-command `zaiq migrate all`** from Engram, Claude Code, Codex TOML, and Antigravity (with rollback) |
| **Compaction** | Slow, lossy LLM summarization calls that cost extra tokens | **Deterministic ≤5K tiered compaction in `~50–71 µs`** (0 LLM calls, pinned invariants preserved) |
| **Context runaway** | Silent drift, truncated tool pairs, or broken mid-turn loops | **Hard ≤128K ceiling + 90% auto-roll** preserving intact `assistant(tool_calls)` + `tool` bridges |
| **Long-running autonomy** | Stops on step limits or loses progress on crashes / `Ctrl+C` | **Unlimited steps by default**, `zaiq goal` + `--verify-cmd`, interrupted-request recovery, `roll/checkpoint` |
| **Provider freedom** | Locked to one vendor SDK or fragile config files | **OpenAI, OpenRouter, any OpenAI-compatible API** (`groq`, `deepseek`, `xai`, `mistral`, `ollama`, `vLLM`) + **OpenAI Codex Device Code** |
| **Extensions & MCP** | Heavy plugin runtimes, eager server spawns, schema bloat | **Drop-in `SKILL.md` / plugin discovery (~12 ms)** + **native C11 MCP client** (`mcp_list`/`mcp_call`, SHA-256 trust gate, 0 startup spawns) |
| **Parallel delegation** | Shared mutable state or heavyweight agent frameworks | **Isolated subprocess fan-out (`/agents`, `subagent run`)**: single `poll()` loop, `O_CLOEXEC` FD isolation, `setpgid` cleanup |

---

## Architecture

ZaiQ uses a **hexagonal (ports-and-adapters) core in C11**: the memory store, deterministic compactor, terminal UX, subagent pool, and extensions gateway never depend on any specific LLM vendor.

```mermaid
flowchart LR
    U["Terminal UI & Multi-Project Desktop App (zaiq app)<br/>termios + Obsidian Precision 127.0.0.1 HTTP/SSE"] --> O["ZaiQ Core Loop (C11)"]
    O --> C["Deterministic Compactor & Native ODD FSM<br/>≤128K Cap · ≤5K WorkMem · Auto --ro Verify"]
    O --> S["Project + Global mmap Vault (~/.zaiq/global_mem)<br/>O(1) pread · flock() · Multi-Chat sessions.idx"]
    O --> G["Native Incremental CodeGraph & Docs<br/>mmap CSR graph.idx · Context7 + /llms.txt"]
    O --> H["Providers & Extensions Port<br/>OpenAI · Codex · OpenRouter · Custom · MCP · Migrator"]
    O --> W["Native Web + CDP Micro-Browser & Zero-Idle Crons<br/>Zero-Key RRF Search · Lightpanda/Chrome · OS Tick"]
    O --> P["Subagent Pool (Single poll() Loop)<br/>≤6 Isolated Workers · --ro · M#/B# Ingest"]
    W --> S
    P --> S
```

---

## Supported Backends

Switch backends anytime with `--provider`, `/provider`, or `zaiq auth` — your last selected provider and per-provider model persist automatically in `~/.zaiq/config.json`, while saved API keys are stored atomically with **`0600`** permissions in `~/.zaiq/secrets.json` (never inside your git repo).

| Backend | How to Connect | Notes |
| :--- | :--- | :--- |
| **OpenAI API** (`openai`) | `zaiq auth set openai` or `export OPENAI_API_KEY="sk-..."` | `gpt-5`, `gpt-5-mini`, `o3`, `o4-mini`, `gpt-4.1` (`max_completion_tokens` native) |
| **OpenAI Codex Device Code** (`codex`) | `zaiq auth openai-device` (official `codex login --device-auth`) | ChatGPT / Codex subscription via official Device Code flow — zero credential scraping |
| **OpenRouter** (`openrouter`) | `zaiq auth set openrouter` or `export OPENROUTER_API_KEY="sk-or-..."` | Multi-model routing, `include_reasoning`, cached 24h vision capability detection |
| **Any OpenAI-Compatible API** (`custom`) | `zaiq auth set <preset>` or `--url <endpoint> --model <id>` | Built-in 1-word presets: `groq`, `deepseek`, `together`, `fireworks`, `xai`, `mistral`, `ollama` (auto-appends `/chat/completions`) |
| **Local LLMs (Ollama / vLLM / llama.cpp)** | `zaiq auth set ollama` or `zaiq --url http://127.0.0.1:8000/v1 --model local` | No API key required on localhost; full tool calling + `<=5K` compaction |
| **Optional Local CLI Adapters** (`agy`) | Auto-detected if `agy` is installed on `PATH`, or `--provider agy` | Delegates to local CLI subprocess with warm `stream-json` and `<=5K` auto-roll |

---

## Install (Linux, macOS, Windows)

The one-line installer downloads a **SHA-256 verified prebuilt binary** (100% static musl on Linux x86_64/arm64, native Apple Silicon & Intel binaries on macOS — **no compiler required**) in under 2 seconds, and falls back transparently to compiling from source if needed (pass `--from-source` or `--version v1.13.0` to customize).

### Linux (Ubuntu / Debian / Fedora / Arch / Alpine)

```bash
# One-step CLI + Native Desktop App + Launcher Icon (SHA-256 verified; pass --no-desktop on headless servers)
curl -fsSL https://raw.githubusercontent.com/JuanCG13/zaiq/main/install.sh | sh
```

- **Debian / Ubuntu `.deb` (one-click GUI or `apt`):** download `zaiq_<ver>_amd64.deb` or `zaiq_<ver>_arm64.deb` from [GitHub Releases](https://github.com/JuanCG13/zaiq/releases/latest) and run `sudo apt install ./zaiq_*_amd64.deb` (~445 KB — installs `zaiq`, the ~19 KB native `zaiq-window` WebKitGTK shell, Memory Ribbon Fold icon, and desktop launcher).
- **Manual launcher toggle:** `zaiq app --install-desktop` / `zaiq app --uninstall-desktop`.
- *(No compiler needed for prebuilt releases. Uses native GTK3/WebKitGTK when available on Ubuntu/Fedora/GNOME/KDE and falls back automatically to Chromium `--app`. Optional for `Ctrl+V` CLI clipboard images: `wl-clipboard` on Wayland or `xclip` on X11.)*

### macOS (Apple Silicon & Intel — Universal 2 Native App)

```bash
# One-step CLI + /Applications/ZaiQ.app (Universal 2 native WKWebView, ~1.1 MB, zero Chrome, zero quarantine)
curl -fsSL https://raw.githubusercontent.com/JuanCG13/zaiq/main/install.sh | sh
```

- **Drag-and-drop `.dmg`:** download `ZaiQ-v<ver>-universal.dmg` (~1.1 MB) from [GitHub Releases](https://github.com/JuanCG13/zaiq/releases/latest) and drag **ZaiQ.app** into **Applications** (built with a ~55 KB native Objective-C `WKWebView` shell — zero Electron, zero Chrome dependency, in-app Workspace Switcher with `⌘O`).
- *(Pass `--no-desktop` to `install.sh` for CLI-only installation. For `--from-source`, run `xcode-select --install` first. macOS clipboard images work out of the box via `osascript` / `pbpaste`; install `brew install pngpaste` for fastest `Ctrl+V` CLI image paste.)*

### Windows (via WSL2)

ZaiQ uses native POSIX primitives (`mmap`, `pread`, `termios`, `fork`, `setpgid`). On Windows, install inside **WSL2** (recommended) in two steps:

```powershell
# 1. In PowerShell (Administrator), install WSL2 Ubuntu once (skip if already installed)
wsl --install -d Ubuntu
```

```bash
# 2. Inside your Ubuntu / WSL2 terminal
curl -fsSL https://raw.githubusercontent.com/JuanCG13/zaiq/main/install.sh | sh
```

### Build from Source (Manual)

```bash
git clone --depth 1 https://github.com/JuanCG13/zaiq.git
cd zaiq
make && make install                 # installs to ~/.local/bin/zaiq (override with PREFIX=/usr/local)
make test && make asan               # runs 25 unit + loopback E2E + ASan/UBSan/LSan tests
make stress && make stress-asan      # runs 7-workload enterprise stress + ASan/LSan torture suite
make stress-tsan                     # runs 7-workload enterprise stress under ThreadSanitizer
make stress-5yr                      # runs 5-year aging, giant monorepo & security fuzzing lab
make stress-50yr                     # runs 50-year aging lab (2M vault, 4.3 GiB blobs, 50K logs)
```

### Quick Start (Pick Any Provider)

```bash
# 1) OpenAI API (interactive masked prompt -> saved 0600 in ~/.zaiq/secrets.json)
zaiq auth set openai
zaiq

# 2) OpenAI Codex via official Device Code (works over SSH / headless terminals too)
zaiq auth openai-device
zaiq --provider codex

# 3) Any OpenAI-compatible API in one command (groq, deepseek, xai, mistral, together, fireworks, ollama)
zaiq auth set groq
# Or any custom base URL + model:
zaiq auth set custom --url https://api.deepseek.com/v1 --model deepseek-chat

# 4) Or use standard environment variables without saving keys to disk
export OPENAI_API_KEY="sk-..."        # or OPENROUTER_API_KEY / ZAIQ_API_KEY
zaiq --provider openai

# 5) Switch backends, models, or keys live inside the REPL
/provider
/model
/auth status
```

---

## Key Capabilities

### 1. O(1) Pointer-Indexed Memory & Blob Externalization
All state lives inside `--dir` (default `.zaiq/`) in transparent, git-friendly append-only files:

| File | Role |
| :--- | :--- |
| `mem.jsonl` + `mem.idx` + `mem.tri` | Append-only UTF-8 memory log + `mmap(MAP_SHARED)` O(1) pointer index (`pread()` in ~2 µs) + derived `mmap` inverted trigram sidecar (`mem.tri`) with hot-delta LSM search (`1.47 µs` p50 at 10K · `7 µs` miss / `112 µs` hit at 2M records). Same `key` supersedes prior versions (`stale`). |
| `blobs.log` + `blobs.idx` | Outputs exceeding `--blob-thresh` (default `2048 B`) externalize automatically into `B<id>` pointers with head+tail stubs. |
| `session.jsonl` | Append-only turn/metadata/roll log with torn-tail repair on open for instant `--resume` and interrupted-request recovery. |
| `images/` | Content-hashed (`fnv1a64`) deduplicated image attachments for `Ctrl+V` / drag-and-drop / `/image`. |
| `mcp_cache.json` | 24h SHA-256-validated MCP tool metadata cache (zero secrets, zero startup process spawns). |

Deleting `.idx` files transparently rebuilds them (`zaiq mem rebuild`). Both bare IDs (`29`) and pointer prefixes (`M29`, `B12`) are accepted everywhere.

### 2. Deterministic ≤5K Working Memory & 90% Auto-Roll
Every turn enforces `max_ctx <= 131072` and `max_workmem <= 5000` with zero LLM summarization overhead:
- **Tier 0**: Objective + active `--odd` specification header & open `S#`/`T#` items.
- **Tier 1**: Pinned invariants & constraints (`/pin`, `[M#*]`) — never evicted.
- **Tier 2**: Recent memory pointers (`[M#]`).
- **Tier 3**: Collapsed episodic ledger (`[T#] ... -> B#`).
- **90% Auto-Roll**: At `>=90%` context, ZaiQ saves a superseding `roll/checkpoint` pointer, rolls history down to `<=5K` working memory + an intact recent bridge in microseconds, and keeps running seamlessly.

### 3. Isolated Parallel Subagents (`/agents`, `subagent run`, `spawn_subagents`)
Fan out up to **6 workers** (default **4 concurrent**) with bulkhead isolation:
- Each worker runs as an isolated subprocess (`fork` + `execvp`) with its own ephemeral store directory, `O_CLOEXEC` FD hygiene (zero leaked parent FDs), process-group `SIGKILL` cleanup (zero orphan grandchildren), recursion depth cap (`<= 2`), per-worker timeout & `1 MiB` stdout cap, and partial-failure isolation.
- The single-writer parent ingests every result into `M#` / `B#` pointers, displays a live pastel-blue progress bar, and injects the condensed handoff into the active conversation.

```bash
# Inside the interactive REPL (aliases: /agents, /sub, /swarm)
/agents @gpt-5-mini --ro sec: audit auth flow | perf: profile hot loops | docs: verify README flags
/agents list

# From shell or orchestrated by an agent
zaiq subagent run --ro --parallel 4 \
  --task "sec: audit src/http.c for injection" \
  --task "mem: inspect src/store.c index bounds"
```

### 4. Production Image Paste & Vision Capability Detection
- **`Ctrl+V`** reads clipboard images natively on **Linux** (`wl-paste` on Wayland / `xclip` on X11, including `text/uri-list` paths) and **macOS** (`pngpaste`, built-in `osascript` PNG fallback, or `pbpaste` path fallback).
- **Bracketed paste / drag-and-drop** auto-detects local paths and `file://` URIs without losing your current draft.
- **Pure-C header parser** validates magic bytes and extracts exact `W×H` dimensions for **PNG** (`IHDR`), **JPEG** (`SOF`), **GIF** (`87a`/`89a`), and **WebP** (`VP8X`/`VP8L`/`VP8`) up to `20 MiB`.
- **Automatic vision check**: Instant static capability check for OpenAI/Codex/Gemini/Claude vision models plus 24 h cached OpenRouter catalog lookup. Sending images to a text-only model (`vision ✗`) is blocked cleanly without losing your typed prompt.

### 5. Drop-In Skills, Plugins & Native MCP Client
Zero-migration compatibility with existing skill/plugin setups — no files to rewrite and zero startup/context bloat:
- **Skills (`SKILL.md`) & Rules (`AGENTS.md`/`CLAUDE.md`)**: Auto-discovers `.zaiq/`, `.agents/`, `.claude/` (walking up to `.git`) and `~/.zaiq/`, `~/.agents/`, `~/.claude/`, `~/.gemini/config/`. Parses only the first `2 KB` YAML frontmatter per skill (~12 ms across 150+ skills), caps the progressive-disclosure index at **`<= 1,000` tokens**, and loads full bodies on demand via `skill_read(name)` or `/<skill-name>`.
- **Plugins**: Supports `plugin.json`, `.claude-plugin/plugin.json`, `.antigravity-plugin/plugin.json`, and `.gemini-plugin/plugin.json` bundles (skills + rules + MCP). Enable/disable overrides persist in `~/.zaiq/config.json` without mutating plugin directories (repo configs can never re-enable disabled global plugins).
- **Native MCP Client (Stdio JSON-RPC 2.0 + Streamable HTTP 2025-03-26)**:
  - Reads `mcpServers` from `.mcp.json`, `mcp_config.json`, `~/.claude.json`, and enabled plugins with **0 processes spawned at startup**.
  - **Meta-Tool Gateway (`mcp_list` + `mcp_call`)**: ~250 fixed tokens regardless of how many MCP servers you connect; large outputs (`> 2048 B`) automatically externalize to `B#` pointers.
  - **Hardened for YOLO mode**: Project-local MCP servers require explicit SHA-256-pinned trust (`/mcp trust` / `zaiq mcp trust`) before execution; `${ENV_VAR}` secrets expand strictly in wiped memory (and pass via `/dev/fd` pipe to `curl`, never `argv`/stderr/cache); `--ro` mode enforces live-verified `annotations.readOnlyHint: true` (fail-closed).

### 6. Native C11 Zero-Key Search, CDP Micro-Browser & Grounded Research
Zero-dependency C11 web intelligence engine — no Node.js, Python, or Playwright required:
- **Plug-and-Play Zero-Key Federated Search (`native` / `auto`)**: Out of the box with **zero API keys**, `zaiq search` fans out in parallel (`<=4` pthreads) across official open APIs (**GitHub**, **StackExchange**, **Hacker News Algolia**, **Wikipedia OpenSearch**, **Google News RSS**, **arXiv**) using a deterministic intent classifier, **Reciprocal Rank Fusion (`k=60`) + BM25-lite lexical reranking**, a persistent per-engine **Circuit Breaker** (`600s` cooldown), and **`site:<domain>` `/llms.txt` / `/sitemap.xml` discovery**. Automatically upgrades to **SearXNG**, **Brave**, or **Tavily** when configured via env vars or `/auth search` (`0600` `~/.zaiq/secrets.json`), and enables `--search` natively on Codex sessions.
- **Native C11 CDP Micro-Browser (`browser.{h,c}`, `web_open`, `web_act`)**: Pure-C11 RFC 6455 WebSocket + Chrome DevTools Protocol client (`~25 KB` added) that auto-connects to **Lightpanda** (~16 MB RAM, ~110 ms startup, installed plug-and-play by `install.sh` or `zaiq browser install`) or falls back seamlessly to **system Chrome / Chromium / Brave / Edge** (`--headless=new --disable-gpu`, blocking images/fonts/media).
  - **2-Tier Auto-Escalation**: `web_scrape` runs static C11 HTTP (`~90 ms`, `0 MB` browser RAM) first and escalates automatically to the micro-browser ONLY on JS-only SPA shells (never on CAPTCHA/WAF blocks).
  - **Token-Optimal Semantic Snapshot (`@e1..@eN`)**: Compresses live JS pages into compact interactive refs + clean Markdown in 1 CDP round-trip (~500–800 tokens), keeping `<=128K` context lean with automatic `B#` blob externalization.
  - **Defense-in-Depth SSRF & Hygiene**: Blocks loopback/RFC1918/CGNAT/IMDS/IPv6-transition hosts and `file://`/`chrome://` schemes both pre-navigation and via CDP `Fetch.requestPaused` interception, sanitizes 7-bit + UTF-8 C1 ANSI sequences, detects anti-bot/CAPTCHA walls honestly (zero bypass), and isolates temp profiles with `O_NOFOLLOW` cleanup and `setpgid` reaping.
- **Grounded Citation Ledger (`[S#]`) & Parallel Research**: Every scraped or browsed source gets an idempotent `[S#]` entry in `.zaiq/web_sources.jsonl` (`O_NOFOLLOW|O_CLOEXEC`) with provenance (`live`, `live (browser:lightpanda|chrome)`, `snapshot (YYYY-MM-DD)` via Wayback Machine, or `live (jina)`). `zaiq research` fetches up to 6 diverse sources concurrently (`<=4` pthreads).

### 7. Real-Time Terminal UX
- Minimalist pastel-blue ANSI 256 palette (`NO_COLOR` and `isatty` aware; clean raw output when piped).
- Opens clean on the normal buffer (`\x1b[2J\x1b[3J\x1b[H`) so native mouse-wheel scrollback and text selection always work.
- Wrapped multi-row `termios` editor, live `/` command dropdown, interactive arrow-key `/provider`, `/model`, and `/effort` selectors, live header & status bar refresh, real-time mid-run steering (`↳ type to steer…`) with microsecond self-pipe spinner wakeup, live commentary (`◆`), and `thinking_tokens` telemetry.

---

## Benchmarks

Measured with `./build/zaiq bench --n 10000` (gcc `-O3 -march=native`, Linux x86_64, 10,000 live records):

| Operation | Sample Size | p50 Latency | p99 Latency | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `mem_put` (JSONL append + `mmap` idx) | 10,000 | **7.61 µs** | 15.30 µs | 102,682 ops/s |
| `mem_get` (`mmap` O(1) + `pread`) | 10,000 | **2.38 µs** | 3.35 µs | 268,788 ops/s |
| `mem_tri_build` (10k -> `mem.tri`) | 10,000 | **3.67 ms** total | — | — |
| `mem_find` (`mem.tri` trigram `mmap`) | 200 | **1.47 µs** | 2.38 µs | 338,880 ops/s |
| `mem_rebuild` (10k JSONL -> `.idx`) | 10,000 | **9.04 ms** total | — | — |
| `compact_workmem` (≤5K deterministic) | 500 | **46.66 µs** | 80.74 µs | 19,821 ops/s |

Run `make bench` or `make stress` on your own machine to reproduce.

### Enterprise Stress & Super-Long-Running SLOs (`make stress`)

Measured empirically on Linux x86_64 (`-O3`, `v1.11.0`, plus verified clean under `ASan/UBSan/LSan` and `ThreadSanitizer`, `0` FD leaks across all 7 workloads — `Wall = 3.98 s`):

| Workload | Scale | Observed Result |
| :--- | :--- | :--- |
| **W1: Marathon Endurance** | `5,000` turns, `500` auto-rolls, `25` crash-reloads | `884 ms` total · compact `p50=67 µs` / `p99=117 µs` · `max_ctx=40.9k/131k` · `max_wm=1.98k/5k` · RSS delta `+500 KB` |
| **W2: Monorepo CodeGraph v2** | `5,001` polyglot files (`20,001` syms, `16,000` edges) | `65 ms` cold · `22 ms` warm (`4,976` reused) · `1,000` find/refs/map queries **`p50=29 µs` / `p99=353 µs`** |
| **W3: Global Vault Contention** | `16` OS procs (`12` writers × `2,000` + `4` readers) | `24,001/24,001` intact in `321 ms` (**`74,769 ops/s`**) · `O(1)` pread `p50=4 µs` / `p99=6 µs` · full find **`402 µs`** |
| **W4: Multi-Chat & Crash Safety** | `8` procs × `40` reg ops + `600` concurrent turns | `256/256` chats (`0600`) + `600/600` turns + simulated `SIGKILL` torn-tail recovery in `145 ms` |
| **W5: Desktop HTTP/SSE + Chaos** | `32` threads (`2,344+` reqs, Slowloris, smuggling, races) | `1,920` 200s · `0` 503s · `60` SSE · `244` attacks blocked · `0` errs (`p50=1.18 ms` / `p99=2.97 ms`) |
| **W6: Subagent & Cron Stampede** | `30` subagent workers + `16`-proc simultaneous `cron_tick` | `0` orphan grandchildren (`ESRCH`) · `0` temp leftovers · exact-once cron (`fires=1`) |
| **W7: Blob Externalization** | `500` heterogeneous blobs (`66.8 MB` `blobs.log`) | `172 ms` write · **`1 ms`** full `blobs.idx` rebuild · `2,000` random 4 KB preads `p50=2 µs` / `p99=3 µs` |

### 50-Year Production Aging, Real Giant Monorepos & Adversarial Fuzz Lab (`make stress-50yr`)

To catch decade-scale aging cliffs before users ever hit them, ZaiQ was stress-tested on a dedicated cloud CPU VM (**AMD EPYC 7B12, 8 vCPU, 50 GiB RAM, GCC 13.3.0**) plus local Linux `v1.11.0` `P1`/`P6` re-verification simulating **50 years of continuous production usage**, indexing three of the largest open-source repositories on earth, and hammering binary parsers & HTTP endpoints under **`ASan + UBSan + LSan`**:

**Overall 50-Year Lab Result**: `ProbesOK=7/7 | Findings=0 | HardFailures=0 | Wall=211.22s | PeakRSS=926 MB | FinalFDs=3` (`v1.11.0` `mem.tri` `P1`+`P6` verified clean at `2,000,000` records & `1,500` corrupt indexes)

| Probe | 50-Year / Production Scale | Observed Result (`v1.10.0` -> `v1.11.0`) |
| :--- | :--- | :--- |
| **P1: 50-Year Global Vault (`mem.tri` LSM Trigram)** | **`2,000,000` memories** (`50 yrs × 40K`, `200` projects, `40%` key churn, `1.53 GiB` on disk incl. `430 MB` `mem.tri`) | Flat `O(1)` put Year 1 -> Year 50 (`138k–241k ops/s`, `3–8 µs`); `get = 2–3 µs`; **`find_miss = 7 µs` (`17,912×` faster vs `125.4 ms`)**, **`find_hit = 112 µs`**, **`find_proj = 847 µs` (`24.5×` faster vs `20.7 ms`)**, **`parity_err = 0`**; full 2M streaming rebuild in **`2.43–4.84 s` (`0` heap spike)** |
| **P2: Real Giant Monorepos (CodeGraph v2 Trigram)** | **`torvalds/linux`** (`66,338` files, `2,486,917` syms, `3.29M` edges, `31.19M` postings)<br>**`kubernetes/kubernetes`** (`13,978` files, `175,719` syms, `2.32M` postings)<br>**`microsoft/vscode`** (`15,853` files, `402,940` syms, `8.07M` postings)<br>+ **50 consecutive yearly mutations** on `1,000` files + hostile symlink/binary tree | `linux`: `23.7s` cold · `4.7s` warm · **`find p50 = 60 µs`** (**`958×` faster** vs `57.5 ms` linear scan) · `miss = 0 µs` · **`0` parity errors**<br>`kubernetes`: `2.6s` cold · `413 ms` warm · **`find p50 = 49 µs`** (**`94×` faster** vs `4.6 ms` linear scan) · **`0` parity errors**<br>`vscode`: `4.8s` cold · `907 ms` warm · **`find p50 = 43 µs`** (**`149×` faster** vs `6.4 ms` linear scan) · **`0` parity errors**<br>50-yr incremental churn: **`warm p50 = 18 ms / p99 = 24 ms` (`0` errs)** |
| **P3: Multi-Chat Rollover & `135 MiB` Session** | `4,296` chats rolling past `4,096` cap (`50` pinned) + single **`135 MiB` session** (`> 4×` past `32 MiB`) | `4,096/4,096` intact, `50/50` pinned survived, **`0` orphaned `.jsonl` files**; `135 MiB` session loaded in **`61 ms`** with **`3/3` Day-1 pins & objective/ODD preserved** |
| **P4: `4.30 GiB` Blob Store (`> UINT32_MAX`)** | `17,600 × 256 KiB` blobs crossing **both `INT32_MAX` (`2 GiB`) and `UINT32_MAX` (`4 GiB`)** | Written in `15.3 s` · full `blobs.idx` rebuild in **`36 ms` (`0` heap spike)** · `0` FNV-1a64 hash errors across `2 GiB`/`4 GiB` boundaries · random 4 KB preads **`p50 = 1 µs / p99 = 4 µs`** |
| **P5: 50-Year Cron Calendar & `50,000` Logs** | **`1,774,433` cron fires** (`2026..2076`, `12` leap days, Y2038+38y) + **`50,000` run logs** | `2.29 s` (`0` errs); streaming top-`K` returned newest `seq=49999` in **`15.0 ms`**; automatic rotation pruned `50,001 -> 200` files |
| **P6: Adversarial Binary & HTTP Fuzzing (`ASan+UBSan+LSan`)** | **`1,500` corrupt binary-index mutations** (incl. `mem.tri` & v2 `graph.idx` trigram tables) + **`8,000` parser cases** + **`300` live HTTP chaos packets** | **`0` crashes · `0` ASan/UBSan errors · `0` leaks · `server_alive = YES` · `FDs 3->3`** (`0` FDs leaked under ASan+UBSan+LSan) |
| **P7: Continuous Mixed Soak** | `25 s` concurrent HTTP + Global Vault + Compaction soak (`-O3` & `ASan+LSan`) | `-O3`: **`260,282` ops · `0` errs · `RssAnon` drift `-100 KB` · `FDs 3->3`**; `ASan+LSan`: `86,826` ops · **`0` leaked bytes** |

> [!TIP]
> **Multi-Arch & Continuous Sanitizer Verification**: Every push, PR, and nightly build runs GitHub Actions CI across **`ubuntu-latest` (`x86_64`)**, **`ubuntu-24.04-arm` (`arm64`)**, **`macos-latest` (`arm64`)**, and **`enterprise-stress-tsan-musl`** (`ASan/UBSan/LSan` + `ThreadSanitizer` + 100% static `musl-gcc -static` verification).

For portable release builds across different CPUs, override `OPT`:

```bash
make OPT="-O3"
```

---

## Command Reference

### CLI Subcommands

| Command | Purpose |
| :--- | :--- |
| `zaiq [chat] [options]` | Interactive REPL (or single-shot with `-p "<prompt>"`, `--session <id>`) |
| `zaiq app [--port P] [--no-open] [--dir D] [--ro]` | Launch ZaiQ Desktop App (`127.0.0.1:0`, 256-bit Bearer auth, frameless `--app` window) |
| `zaiq goal "<objective>" [options]` | Autonomous loop with `<=5K` rolls, `--verify-cmd`, `--max-iters`, `--max-tokens` |
| `zaiq migrate <all\|engram\|claude\|codex\|antigravity\|rollback>` | Non-destructive migration of skills, rules, MCPs (with `0600` secret extraction), and Engram SQLite memories |
| `zaiq odd [status\|mode M\|init SLUG TITLE\|classify\|verify]` | Native deterministic ODD workflow FSM (`fast\|auto\|strict`) with automatic `--ro` verifier gate |
| `zaiq cron <add\|list\|run\|pause\|resume\|logs\|rm\|sync\|tick>` | Zero-idle OS-scheduled automations (`systemd`/`launchd`/`crontab`, `flock`-safe, `catch_up:false`) |
| `zaiq graph [build\|find SYM\|refs SYM\|map [DIR]]` | Native C11 incremental `mmap` CSR CodeGraph (C/C++/TS/JS/Python/Go/Rust) |
| `zaiq docs <library> <query...> [--version V] [--no-cache]` | Resilient Context7 REST/MCP library docs with 24h `0600` cache + zero-key `/llms.txt`/GitHub fallback |
| `zaiq auth [status\|set\|search\|clear\|openai-device]` | Configure `0600` LLM/search/Context7 API keys, custom URLs, or OpenAI Codex Device Code login |
| `zaiq search <query> [--engine E] [--limit N]` | Zero-key native federated C11 search (`auto\|native\|searxng\|brave\|tavily\|github\|so\|hn\|wiki\|news\|arxiv`, `site:` `llms.txt`) |
| `zaiq scrape <url> [--selector S] [--render]` | SSRF-hardened Markdown scrape (auto JS SPA micro-browser escalation, `--render`, `--archive`) |
| `zaiq research <query> [--sources N] [--archive]` | Parallel multi-source search + scrape dossier with grounded `[S#]` citations |
| `zaiq browser [status\|install\|open URL]` | Plug-and-play native C11 CDP micro-browser (`Lightpanda` or system Chrome/Chromium/Brave/Edge) |
| `zaiq sources [list\|render\|reset] [--dir D]` | Inspect, render Markdown `## Sources`, or reset `.zaiq/web_sources.jsonl` |
| `zaiq subagent run --task "[role:]brief" ...` | Run up to 6 isolated parallel workers (`--ro`, `--parallel N`, `--timeout S`) |
| `zaiq skills [list\|find Q\|read NAME]` | Discover, search, and read `SKILL.md` skills across ZaiQ/Claude/Agents roots |
| `zaiq plugin [list\|enable\|disable\|install URL]` | Manage compatible plugin bundles and install from Git |
| `zaiq mcp [list\|tools\|call\|trust\|refresh]` | Inspect, trust, refresh, or invoke Stdio & Streamable HTTP MCP servers |
| `zaiq mem put\|get\|find\|list\|catalog\|rebuild` | Direct CLI access to the pointer-indexed memory store (`get` accepts `29` or `M29`) |
| `zaiq blob get <id\|B#> [--offset N] [--len N]` | O(1) `pread` slice of an externalized tool/subagent blob |
| `zaiq compact [--odd F] [--objective T]` | Preview the deterministic `<=5K` working-memory block |
| `zaiq bench [--n 10000]` | Benchmark store, pointer index, rebuild, and compaction latency |
| `zaiq --version` / `-V` | Print active ZaiQ version |

### Interactive REPL Slash Commands

| Command | Action |
| :--- | :--- |
| `/auth [status\|set\|search\|url\|openai-device\|clear]` | Configure LLM/search API keys (`0600`), presets (`groq`/`deepseek`/`ollama`), SearXNG URL, or OpenAI login (alias `/key`) |
| `/provider [name\|preset]` | Interactive backend picker or instant switch (`openai`, `openrouter`, `custom`, `codex`, `agy`, or preset) |
| `/model [id]` / `/effort [level]` | Interactive arrow-key selector or direct model override (persisted automatically) |
| `/agents [@model] [--ro] <t1> \| <t2>` | Fan out isolated parallel subagents (`/sub`, `/swarm`, `/agents list`) |
| `/search <query>` / `/scrape <url> [sel]` | Zero-key federated C11 search (`site:` `llms.txt` supported) or Markdown scrape |
| `/research <query>` / `/browser [status\|install\|open\|close]` | Parallel multi-source research or native CDP micro-browser live control |
| `/sources [render\|reset]` | Inspect, render Markdown `## Sources`, or reset grounded `[S#]` citations |
| `/skills [query\|reload]` / `/<skill-name>` | List/search installed skills or activate a skill directly in your prompt |
| `/plugins [list\|enable\|disable\|install\|reload]` | Manage compatible plugins live |
| `/mcp [list\|tools\|trust\|refresh\|restart]` | Inspect, trust project `.mcp.json`, refresh schemas, or restart MCP servers |
| `/goal <objective>` | Run autonomous goal loop inside the REPL |
| `/image [paste\|<path>\|list\|rm N\|clear]` | Manage attached images (also `Ctrl+V` or drag-and-drop; alias `/img`) |
| `/compact` / `/wm` / `/stats` | Roll to `<=5K` working memory, inspect working memory, or print full metrics |
| `/mem [global\|projects\|review\|get\|query]` / `/pin <constraint>` | Search project (`M#`) or global (`G#`) `mmap` vault, inspect projects, or pin invariant |
| `/odd [fast\|auto\|strict\|status\|init]` / `/plan` / `/verify` | Native ODD workflow control, read-only planning mode, and `--ro` independent verification |
| `/cron [list\|add\|run\|pause\|resume\|logs\|sync]` / `/chats` | Manage zero-idle scheduled automations or switch/create/delete multi-chat sessions |
| `/graph [build\|find\|refs\|map]` / `/docs <lib> <query>` | Query native incremental CodeGraph or fetch resilient Context7 + `/llms.txt` docs |
| `/migrate [all\|engram\|claude\|codex\|antigravity]` | Preview or apply non-destructive migration into `~/.zaiq/` |
| `/thinking` / `/continue` (`/c`) / `/resume` | Toggle reasoning display, resume after limit/stop, or reload `session.jsonl` |

---

## Platform Scope & License

- **Platforms**: **Linux** (x86_64 / arm64, static musl releases), **macOS** (Apple Silicon / Intel), and **Windows via WSL2** — verified continuously in GitHub Actions CI across `ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`, and `enterprise-stress-tsan-musl` (unit, loopback E2E, ASan/UBSan/LSan, ThreadSanitizer, and static musl). Built directly on POSIX primitives (`mmap`, `pread`, `termios`, `poll`, `O_CLOEXEC`, `O_NOFOLLOW`, `setpgid`) for zero-dependency performance.
- **License**: [MIT](LICENSE) © 2026 InzaiQ / ZaiQ Contributors.
