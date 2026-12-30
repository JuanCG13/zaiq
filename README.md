<p align="center">
  <img src="assets/zaiq-logo.jpg" alt="ZaiQ — Zero-Dependency C11 Agent Harness" width="760" />
</p>

<p align="center">
  <strong>Zero-dependency C11 AI agent CLI harness engineered for microsecond pointer memory, deterministic ≤5K compaction, and long-running autonomous loops.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/C11-Zero_Dependencies-87d7ff?style=flat-square&logo=c&logoColor=0d1117" alt="C11 Zero Dependencies" />
  <img src="https://img.shields.io/badge/Context_Cap-%E2%89%A4128K-5f87af?style=flat-square" alt="Context Cap <=128K" />
  <img src="https://img.shields.io/badge/Working_Memory-%E2%89%A45K_Deterministic-87d7ff?style=flat-square" alt="Working Memory <=5K" />
  <img src="https://img.shields.io/badge/Platform-Linux_%7C_macOS_%7C_Windows_(WSL2)-5f87af?style=flat-square" alt="Linux, macOS, and Windows (WSL2)" />
  <img src="https://img.shields.io/badge/License-MIT-98c379?style=flat-square" alt="MIT License" />
</p>

---

**ZaiQ** (*from the InzaiQ philosophy: Innovation, Intelligence, Quality*) replaces bloated runtime harnesses with a single **~300 KB pure C11 binary** that compiles in under a second with zero external libraries. Instead of letting context drift until an expensive LLM summarizes itself—or burning hundreds of megabytes of RAM on a wrapper—ZaiQ keeps durable state in **`mmap` + `pread` O(1) pointer indexes**, hard-caps every turn at **≤128K tokens**, and deterministically rolls working memory down to **≤5K tokens in ~50 µs (zero LLM calls)**.

### By the Numbers

| Metric | Measured Result | Why It Matters |
| :--- | :--- | :--- |
| **Binary size** | **~300 KB** (`0` external deps) | No Node, Python, Electron, or package-tree bloat |
| **Resident memory (RSS)** | **~2.6 MB** idle | ~30–100× lighter than typical JS/Python agent CLIs |
| **Build time** | **< 1 second** (`cc` + `make`) | Native install on Linux, macOS, and WSL2 from source |
| **O(1) Memory Lookup (`mem_get`)** | **2.31 µs p50** (`280,328 ops/s`) | Single `mmap` offset read + `pread()` across 10,000 entries |
| **Memory Append (`mem_put`)** | **7.05 µs p50** (`109,161 ops/s`) | Append-only JSONL + instant pointer index update |
| **Deterministic Compaction (≤5K)** | **49.94 µs p50** (`0` LLM calls) | Zero summarization tokens, zero latency spikes, pinned facts never dropped |
| **Context Hard Ceiling** | **≤128K tokens** + **90% auto-roll** | Runs indefinitely without context collapse or broken tool pairs |
| **Isolated Parallel Subagents** | **Up to 6 workers** (`4` concurrent) | Single `poll()` loop, `O_CLOEXEC` FD hygiene, `setpgid` cleanup |

> [!WARNING]
> **Autonomous (YOLO) execution by default.** ZaiQ runs shell commands, atomic file writes, and memory tools without interactive confirmation prompts so long-running loops never stall. Guard unattended runs with `--verify-cmd`, `--max-tokens`, or read-only workers (`--ro`).

---

## Why ZaiQ?

| Dimension | Typical Node / Python Agent CLIs | **ZaiQ (`zaiq`)** |
| :--- | :--- | :--- |
| **Footprint & startup** | 80–300 MB runtime + dependency tree, slow cold start | **~300 KB pure C11 binary**, ~2.6 MB RSS, compiles in `< 1s` with `cc` + `make` |
| **Memory lookup** | Scans full JSON/Markdown logs or calls an embedding DB | **O(1) `mmap` index + single `pread()`** (`2.3 µs` p50 across 10,000 entries) |
| **Compaction** | Slow, lossy LLM summarization calls that cost extra tokens | **Deterministic ≤5K tiered compaction in `~50 µs`** (0 LLM calls, pinned invariants preserved) |
| **Context runaway** | Silent drift, truncated tool pairs, or broken mid-turn loops | **Hard ≤128K ceiling + 90% auto-roll** preserving intact `assistant(tool_calls)` + `tool` bridges |
| **Long-running autonomy** | Stops on step limits or loses progress on crashes / `Ctrl+C` | **Unlimited steps by default**, `zaiq goal` + `--verify-cmd`, interrupted-request recovery, `roll/checkpoint` |
| **Parallel delegation** | Shared mutable state or heavyweight agent frameworks | **Isolated subprocess fan-out (`/agents`, `subagent run`)**: single `poll()` loop, `O_CLOEXEC` FD isolation, `setpgid` cleanup |
| **Multimodal & UX** | Flaky paste or blind image sends to text-only models | **`Ctrl+V` / drag-and-drop image paste** with pure-C header parser + lazy OpenRouter vision detection |

---

## Architecture

```mermaid
flowchart LR
    U["Terminal UI (termios + ANSI 256)<br/>Live /menu · Mid-run Steer · Ctrl+V Images"] --> O["ZaiQ Core Loop (C11)"]
    O --> C["Deterministic Compactor<br/>≤128K Cap · ≤5K WorkMem · 90% Auto-Roll"]
    O --> S["Pointer Store (.zaiq/)<br/>mmap mem.idx / blobs.idx + O(1) pread"]
    O --> B1["agy Provider (Warm stream-json)<br/>Live commentary · think_tok · read_file vision"]
    O --> B2["OpenRouter / Local HTTP/1.1<br/>POSIX TCP + pipe-fd curl · Base64 vision"]
    O --> P["Subagent Pool (Single poll() Loop)<br/>≤6 Isolated Workers · --ro · M#/B# Ingest"]
    P --> S
```

---

## Install (Linux, macOS, Windows)

ZaiQ compiles natively in **< 1 second** with zero external libraries.

### Linux (Ubuntu / Debian / Fedora / Arch)

```bash
# One-line install into ~/.local/bin/zaiq (requires gcc/clang + make)
curl -fsSL https://raw.githubusercontent.com/JuanCG13/zaiq/main/install.sh | sh
```

*(If `gcc`/`make` are not installed yet: `sudo apt install -y build-essential curl git` on Debian/Ubuntu, or `sudo dnf install -y gcc make curl git` on Fedora. Optional for `Ctrl+V` clipboard images: `wl-clipboard` on Wayland or `xclip` on X11.)*

### macOS (Apple Silicon & Intel)

```bash
# Ensure Xcode Command Line Tools are installed (skip if you already have clang + make)
xcode-select --install

# One-line install into ~/.local/bin/zaiq
curl -fsSL https://raw.githubusercontent.com/JuanCG13/zaiq/main/install.sh | sh
```

*(macOS clipboard images work out of the box via `osascript` / `pbpaste`; install `brew install pngpaste` for fastest `Ctrl+V` image paste.)*

### Windows (via WSL2)

ZaiQ uses native POSIX primitives (`mmap`, `pread`, `termios`, `fork`, `setpgid`). On Windows, install inside **WSL2** (recommended) in two steps:

```powershell
# 1. In PowerShell (Administrator), install WSL2 Ubuntu once (skip if already installed)
wsl --install -d Ubuntu
```

```bash
# 2. Inside your Ubuntu / WSL2 terminal
sudo apt update && sudo apt install -y build-essential curl git
curl -fsSL https://raw.githubusercontent.com/JuanCG13/zaiq/main/install.sh | sh
```

### Build from Source (Manual)

```bash
git clone --depth 1 https://github.com/JuanCG13/zaiq.git
cd zaiq
make && make install      # installs to ~/.local/bin/zaiq (override with PREFIX=/usr/local)
make test && make asan    # runs full unit + loopback E2E + ASan/UBSan suite
```

### First Run & Connecting Backends

```bash
# Auto-detected default (uses `agy` if installed on PATH, else OpenRouter)
export OPENROUTER_API_KEY="sk-or-..."   # skip if using official `agy` CLI
zaiq

# Explicit OpenRouter (pure C11 pread/mmap loop, ~1K base prompt)
zaiq --provider openrouter

# Any local OpenAI-compatible server (vLLM, llama.cpp, Ollama, etc.)
zaiq --url http://127.0.0.1:8000/v1/chat/completions --model local

# Switch live inside the REPL without restarting
/provider openrouter
/model
/effort high
```

---

## Key Capabilities

### 1. O(1) Pointer-Indexed Memory & Blob Externalization
All state lives inside `--dir` (default `.zaiq/`) in transparent, git-friendly append-only files:

| File | Role |
| :--- | :--- |
| `mem.jsonl` + `mem.idx` | Append-only UTF-8 memory log + `mmap(MAP_SHARED)` fixed pointer index; `mem_get` runs a single `pread()`. Same `key` supersedes prior versions (`stale`). |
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
- **90% Auto-Roll**: At `>=90%` context (including mid-turn inside `agy`), ZaiQ saves a superseding `roll/checkpoint` pointer, rolls history down to `<=5K` working memory + an intact recent bridge in microseconds, and keeps running seamlessly.

### 3. Isolated Parallel Subagents (`/agents`, `subagent run`, `spawn_subagents`)
Fan out up to **6 workers** (default **4 concurrent**) with bulkhead isolation:
- Each worker runs as an isolated subprocess (`fork` + `execvp`) with its own ephemeral store directory, `O_CLOEXEC` FD hygiene (zero leaked parent FDs), process-group `SIGKILL` cleanup (zero orphan grandchildren), recursion depth cap (`<= 2`), per-worker timeout & `1 MiB` stdout cap, and partial-failure isolation.
- The single-writer parent ingests every result into `M#` / `B#` pointers, displays a live pastel-blue progress bar, and injects the condensed handoff into the active conversation.

```bash
# Inside the interactive REPL (aliases: /agents, /sub, /swarm)
/agents @gemini-helium-low --ro sec: audit auth flow | perf: profile hot loops | docs: verify README flags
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
- **Automatic vision check**: OpenRouter lazily fetches and caches `/api/v1/models` `input_modalities` for 24 h (with 10-minute offline backoff); `agy` routes saved absolute paths via `read_file`. Sending images to a text-only model (`vision ✗`) is blocked cleanly without losing your typed prompt.

### 5. Drop-In Skills, Plugins & Native MCP Client (Claude Code + Antigravity Compatible)
Zero-migration compatibility with existing setups — no files to rewrite and zero startup/context bloat:
- **Skills (`SKILL.md`) & Rules (`AGENTS.md`/`CLAUDE.md`)**: Auto-discovers `.zaiq/`, `.agents/`, `.claude/` (walking up to `.git`) and `~/.zaiq/`, `~/.agents/`, `~/.claude/`, `~/.gemini/config/`. Parses only the first `2 KB` YAML frontmatter per skill (~12 ms across 150+ skills), caps the progressive-disclosure index at **`<= 1,000` tokens**, and loads full bodies on demand via `skill_read(name)` or `/<skill-name>`.
- **Plugins**: Supports `plugin.json`, `.claude-plugin/plugin.json`, `.antigravity-plugin/plugin.json`, and `.gemini-plugin/plugin.json` bundles (skills + rules + MCP). Enable/disable overrides persist in `~/.zaiq/config.json` without mutating plugin directories (repo configs can never re-enable disabled global plugins).
- **Native MCP Client (Stdio JSON-RPC 2.0 + Streamable HTTP 2025-03-26)**:
  - Reads `mcpServers` from `.mcp.json`, `mcp_config.json`, `~/.claude.json`, and enabled plugins with **0 processes spawned at startup**.
  - **Meta-Tool Gateway (`mcp_list` + `mcp_call`)**: ~250 fixed tokens regardless of how many MCP servers you connect; large outputs (`> 2048 B`) automatically externalize to `B#` pointers.
  - **Hardened for YOLO mode**: Project-local MCP servers require explicit SHA-256-pinned trust (`/mcp trust` / `zaiq mcp trust`) before execution; `${ENV_VAR}` secrets expand strictly in wiped memory (and pass via `/dev/fd` pipe to `curl`, never `argv`/stderr/cache); `--ro` mode enforces live-verified `annotations.readOnlyHint: true` (fail-closed); under `agy`, ZaiQ avoids duplicating Antigravity-managed global MCP servers.

### 6. Real-Time Terminal UX
- Minimalist pastel-blue ANSI 256 palette (`NO_COLOR` and `isatty` aware; clean raw output when piped).
- Opens clean on the normal buffer (`\x1b[2J\x1b[3J\x1b[H`) so native mouse-wheel scrollback and text selection always work.
- Wrapped multi-row `termios` editor, live `/` command dropdown, interactive arrow-key `/model` & `/effort` selectors, live active-model status bar, real-time mid-run steering (`↳ type to steer…`) with microsecond self-pipe spinner wakeup, live commentary (`◆`), and `thinking_tokens` telemetry.

---

## Benchmarks

Measured with `./build/zaiq bench --n 10000` (gcc `-O3 -march=native`, Linux x86_64, 10,000 live records):

| Operation | Sample Size | p50 Latency | p99 Latency | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `mem_put` (JSONL append + `mmap` idx) | 10,000 | **7.05 µs** | 19.28 µs | 109,161 ops/s |
| `mem_get` (`mmap` O(1) + `pread`) | 10,000 | **2.31 µs** | 3.35 µs | 280,328 ops/s |
| `mem_find` (`mmap` linear scan) | 200 | **1.01 ms** | 1.60 ms | 939 ops/s |
| `mem_rebuild` (10k JSONL -> `.idx`) | 10,000 | **46.00 ms** total | — | — |
| `compact_workmem` (≤5K deterministic) | 500 | **49.94 µs** | 85.63 µs | 18,809 ops/s |

Run `make bench` on your own machine to reproduce. For portable release builds across different CPUs, override `OPT`:

```bash
make OPT="-O3"
```

---

## Command Reference

### CLI Subcommands

| Command | Purpose |
| :--- | :--- |
| `zaiq [chat] [options]` | Interactive REPL (or single-shot with `-p "<prompt>"`) |
| `zaiq goal "<objective>" [options]` | Autonomous loop with `<=5K` rolls, `--verify-cmd`, `--max-iters`, `--max-tokens` |
| `zaiq subagent run --task "[role:]brief" ...` | Run up to 6 isolated parallel workers (`--ro`, `--parallel N`, `--timeout S`) |
| `zaiq skills [list\|find Q\|read NAME]` | Discover, search, and read `SKILL.md` skills across ZaiQ/Claude/Antigravity roots |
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
| `/agents [@model] [--ro] <t1> \| <t2>` | Fan out isolated parallel subagents (`/sub`, `/swarm`, `/agents list`) |
| `/skills [query\|reload]` / `/<skill-name>` | List/search installed skills or activate a skill directly in your prompt |
| `/plugins [list\|enable\|disable\|install\|reload]` | Manage ZaiQ, Claude Code, and Antigravity plugins live |
| `/mcp [list\|tools\|trust\|refresh\|restart]` | Inspect, trust project `.mcp.json`, refresh schemas, or restart MCP servers |
| `/goal <objective>` | Run autonomous goal loop inside the REPL |
| `/model [id]` / `/effort [level]` | Interactive arrow-key selector or direct override (restarts `agy` cleanly) |
| `/provider <agy\|openrouter>` | Switch active backend live |
| `/image [paste\|<path>\|list\|rm N\|clear]` | Manage attached images (also `Ctrl+V` or drag-and-drop; alias `/img`) |
| `/compact` / `/wm` / `/stats` | Roll to `<=5K` working memory, inspect working memory, or print full metrics |
| `/mem <query>` / `/pin <constraint>` / `/odd <file>` | Search `mmap` index, pin invariant across rolls, or attach ODD spec |
| `/thinking` / `/continue` (`/c`) / `/resume` | Toggle reasoning display, resume after limit/stop, or reload `session.jsonl` (resets default model) |

---

## Platform Scope & License

- **Platforms**: **Linux** (x86_64 / arm64), **macOS** (Apple Silicon / Intel), and **Windows via WSL2** — verified in GitHub Actions CI across `ubuntu-latest` and `macos-latest` (unit, loopback E2E, and ASan/UBSan suites). Built directly on POSIX primitives (`mmap`, `pread`, `termios`, `poll`, `O_CLOEXEC`, `O_NOFOLLOW`, `setpgid`) for zero-dependency performance.
- **License**: [MIT](LICENSE) © 2026 InzaiQ / ZaiQ Contributors.
