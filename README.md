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
  <img src="https://img.shields.io/badge/Platform-Linux_%7C_WSL2-5f87af?style=flat-square&logo=linux&logoColor=white" alt="Linux and WSL2" />
  <img src="https://img.shields.io/badge/License-MIT-98c379?style=flat-square" alt="MIT License" />
</p>

---

**ZaiQ** (*from the InzaiQ philosophy: Innovation, Intelligence, Quality*) replaces bloated runtime harnesses with a single **~300 KB pure C11 binary** that compiles in under a second with zero external libraries. Instead of letting context drift until an expensive LLM summarizes itself—or burning hundreds of megabytes of RAM on a wrapper—ZaiQ keeps durable state in **`mmap` + `pread` O(1) pointer indexes**, hard-caps every turn at **≤128K tokens**, and deterministically rolls working memory down to **≤5K tokens in ~50 µs (zero LLM calls)**.

> [!WARNING]
> **Autonomous (YOLO) execution by default.** ZaiQ runs shell commands, atomic file writes, and memory tools without interactive confirmation prompts so long-running loops never stall. Guard unattended runs with `--verify-cmd`, `--max-tokens`, or read-only workers (`--ro`).

---

## Why ZaiQ?

| Dimension | Typical Node / Python Agent CLIs | **ZaiQ (`zaiq`)** |
| :--- | :--- | :--- |
| **Footprint & startup** | 80–300 MB runtime + dependency tree, slow cold start | **~300 KB pure C11 binary**, ~2.6 MB RSS, compiles in `< 1s` with `gcc` + `make` |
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

## Quick Start (Linux / WSL2)

Requirements: `gcc` (or `clang`), `make`, POSIX Linux/WSL2. Optional: `curl` (for `https://` endpoints), `wl-clipboard` or `xclip` (for `Ctrl+V` clipboard images).

```bash
# 1. Build and install to ~/.local/bin/zaiq
make && make install

# 2. Run ZaiQ (auto-detects `agy` if on PATH, otherwise OpenRouter)
export OPENROUTER_API_KEY="sk-or-..."   # or install official `agy` CLI
zaiq

# 3. Verify everything locally (unit + loopback E2E + ASan/UBSan/LSan)
make test && make asan
```

### Connecting Backends

```bash
# Auto-detected default (uses `agy` if installed on PATH, else OpenRouter)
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
- **`Ctrl+V`** reads clipboard images via `wl-paste` (Wayland) or `xclip` (X11), including `text/uri-list` paths.
- **Bracketed paste / drag-and-drop** auto-detects local paths and `file://` URIs without losing your current draft.
- **Pure-C header parser** validates magic bytes and extracts exact `W×H` dimensions for **PNG** (`IHDR`), **JPEG** (`SOF`), **GIF** (`87a`/`89a`), and **WebP** (`VP8X`/`VP8L`/`VP8`) up to `20 MiB`.
- **Automatic vision check**: OpenRouter lazily fetches and caches `/api/v1/models` `input_modalities` for 24 h (with 10-minute offline backoff); `agy` routes saved absolute paths via `read_file`. Sending images to a text-only model (`vision ✗`) is blocked cleanly without losing your typed prompt.

### 5. Real-Time Terminal UX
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
| `zaiq mem put\|get\|find\|list\|catalog\|rebuild` | Direct CLI access to the pointer-indexed memory store (`get` accepts `29` or `M29`) |
| `zaiq blob get <id\|B#> [--offset N] [--len N]` | O(1) `pread` slice of an externalized tool/subagent blob |
| `zaiq compact [--odd F] [--objective T]` | Preview the deterministic `<=5K` working-memory block |
| `zaiq bench [--n 10000]` | Benchmark store, pointer index, rebuild, and compaction latency |
| `zaiq --version` / `-V` | Print active ZaiQ version |

### Interactive REPL Slash Commands

| Command | Action |
| :--- | :--- |
| `/agents [@model] [--ro] <t1> \| <t2>` | Fan out isolated parallel subagents (`/sub`, `/swarm`, `/agents list`) |
| `/goal <objective>` | Run autonomous goal loop inside the REPL |
| `/model [id]` / `/effort [level]` | Interactive arrow-key selector or direct override (restarts `agy` cleanly) |
| `/provider <agy\|openrouter>` | Switch active backend live |
| `/image [paste\|<path>\|list\|rm N\|clear]` | Manage attached images (also `Ctrl+V` or drag-and-drop; alias `/img`) |
| `/compact` / `/wm` / `/stats` | Roll to `<=5K` working memory, inspect working memory, or print full metrics |
| `/mem <query>` / `/pin <constraint>` / `/odd <file>` | Search `mmap` index, pin invariant across rolls, or attach ODD spec |
| `/thinking` / `/continue` (`/c`) / `/resume` | Toggle reasoning display, resume after limit/stop, or reload `session.jsonl` (resets default model) |

---

## Platform Scope & License

- **Platform**: **Linux** (x86_64 / arm64) and **WSL2** — relies directly on POSIX/Linux primitives (`mmap`, `pread`, `pipe2`, `O_CLOEXEC`, `O_NOFOLLOW`, `/proc/self/exe`, `/dev/fd/<N>`) for zero-dependency performance.
- **License**: [MIT](LICENSE) © 2026 InzaiQ / ZaiQ Contributors.
