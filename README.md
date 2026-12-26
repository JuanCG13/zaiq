# ZaiQ (`zaiq`) — Zero-Dependency C11 Agent Harness (v0.7)

Part of the **InzaiQ** philosophy (*Innovation, Intelligence, Quality*): a minimal C11 CLI agent harness built for fast pointer-indexed file I/O (`mmap` + `pread`),
repo-durable ODD documentation, a hard **128K** context cap, and deterministic **≤5K**
working-memory compaction — compiling in under a second with zero external libraries.

## Build, Test, and Benchmark

```bash
make -C harness          # builds harness/build/zaiq (-std=c11 -O3 -march=native)
make -C harness install  # installs zaiq to ~/.local/bin/zaiq (override with PREFIX=...)
make -C harness test     # unit + loopback HTTP end-to-end tool loop tests
make -C harness asan     # AddressSanitizer + UBSan + LeakSanitizer run
make -C harness bench    # measures mem_put, mem_get, mem_find, rebuild, compact
```

## Storage & Pointer Index

Inside `--dir` (default `.zaiq/`):

- `mem.jsonl` — append-only UTF-8 JSONL source of truth (git-friendly).
- `blobs.log` — append-only store for externalized large tool outputs (`> 2048` bytes).
- `session.jsonl` — append-only session log (metadata, turns, `roll` markers) for instant `--resume` / `/resume`.
- `mem.idx` / `blobs.idx` — fixed-size binary pointer tables mapped with `mmap(MAP_SHARED)`.
  - `mem_get(id)` does an O(1) index lookup + single `pread()` of exact line bytes.
  - Same non-empty `key` supersedes prior records (`MEM_FLAG_STALE`).
  - Deleting either `.idx` file triggers automatic rebuild on next open (or via `zaiq mem rebuild`).

## Context & Compaction Invariants

- `max_ctx_tokens` is hard-clamped `<= 131072` (128K).
- `max_workmem_tokens` is hard-clamped `<= 5000` (5K).
- Zero LLM calls for compaction:
  1. Large tool outputs are externalized to `blobs.log` with a head+tail stub and `B<id>` pointer.
  2. Working memory is assembled deterministically:
     - **Tier 0**: Objective + active `--odd` markdown header and open `S#`/`T#` items.
     - **Tier 1**: Pinned constraints and pinned memory pointers (`[M#*]`).
     - **Tier 2**: Recent non-pinned memory pointers (`[M#]`).
     - **Tier 3**: Collapsed episodic ledger (`[T#] ... -> B#`).
  3. Eviction drops Tier 3 then Tier 2 oldest-first, preserving pinned invariants.
  4. Turn selection keeps a contiguous recent tail and never splits `assistant(tool_calls)` from its `tool` responses.
  5. At `>=90%` of `max_ctx_tokens` (including `tools_tok` in OpenRouter mode and mid-turn inside `agy`), ZaiQ auto-rolls deterministically in microseconds (`<=5K` working memory + pinned invariants + small intact recent bridge), keeping `session.jsonl` consistent for `--resume`.
- `--timeout` acts as an idle timeout in `agy` mode (refreshing on every active stdout event) so long multi-tool turns do not falsely abort.
- Token counts use a conservative byte ratio calibrated via EMA from server `usage.prompt_tokens`.

## Quick Usage

```bash
# Memory CLI
./harness/build/zaiq mem put --kind decision --key index-fmt --title "mmap fixed structs" \
  --body "Use 192-byte entries over mem.jsonl" --pinned --ref odd/tasks/c11-agent-harness.md
./harness/build/zaiq mem find index
./harness/build/zaiq mem get 1
./harness/build/zaiq compact --odd odd/tasks/c11-agent-harness.md

# One-shot against an OpenAI-compatible local server (e.g. qwengine/vLLM/llama.cpp)
./harness/build/zaiq -p "Inspect README.md and save a short fact memory" \
  --url http://127.0.0.1:8004/v1/chat/completions \
  --model local \
  --odd odd/tasks/c11-agent-harness.md \
  --verbose

# Interactive REPL (defaults to official agy CLI via warm stream-json pipe; model: gemini-4-neon-medium)
zaiq
# Switch to OpenRouter (pure C11 pread/mmap loop, ~1K base prompt; uses ZAIQ_API_KEY or OPENROUTER_API_KEY):
zaiq --provider openrouter
ZAIQ_PROVIDER=openrouter zaiq
# Or switch live inside the REPL: /provider openrouter  |  /provider agy
# Passing --url without --provider auto-selects openrouter (OpenAI-compatible HTTP mode).
# Override endpoint/model:
zaiq chat --url http://127.0.0.1:8004/v1/chat/completions --model local --odd odd/tasks/c11-agent-harness.md --verbose
# REPL commands: /goal <obj>  /continue  /compact  /thinking  /wm  /stats  /mem <q>  /pin <t>  /odd <f>  /model [id]  /effort [lvl]  /provider <name>  /resume  /help  /quit

# Autonomous long-running goal loop (clean <=5K working-memory roll between iterations)
zaiq goal "Implement and verify feature X" \
  --odd odd/tasks/c11-agent-harness.md \
  --verify-cmd "make -C harness test" \
  --max-iters 0 \
  --max-tokens 500000 \
  --resume
```

## Terminal UI & Limits

- Clean pastel-blue ANSI 256 interface (`NO_COLOR` and `isatty` aware; raw unstyled output when piped).
- Opens clean at top-of-screen on the normal buffer (`\x1b[2J\x1b[3J\x1b[H`) so native mouse-wheel scrollback and selection keep working smoothly.
- Live `/` command autocomplete dropdown while typing (pure `termios`, `Up`/`Down` to select or browse history, `Tab` to complete, `Esc` to dismiss).
- Animated braille spinners with a pastel-blue shimmer wave, live elapsed timers, and a live telemetry row (`ctx`, `%`, `wm`, `step`, `tools`, `mem`, `B#`, `tok`, `drop`, `llm` latency) during LLM `thinking…` requests and tool executions (disabled automatically when stderr is non-TTY).
- Compact per-step summary line (`· step N · llm … · in/out · tools · ctx %`) plus one-shot warnings when `dropped_turns > 0`, `ctx >= 85%`, or `goal` stall guards trigger.
- Startup banner and `/stats` include the short working directory and active git branch read directly from `.git/HEAD` (zero subprocesses).
- Real-time mid-run steering: always shows `↳ type to steer…` beneath the active spinner; type while the agent is thinking or running tools and press `Enter` to queue a message (`· N queued`), injected immediately on the next step (`↳ queued  …`); half-typed drafts carry seamlessly across LLM/tool transitions and into the next prompt.
- Default `--max-steps` is `0` (unlimited — runs until finished, `Ctrl+C`, or `--max-tokens`); pass `--max-steps N` when you want an explicit cap.
- Displays mid-task model commentary (`message.content` when `tool_calls` are present), compact `│ thinking` blocks (`message.reasoning` / `reasoning_content`, toggled with `--thinking` / `/thinking` without inflating <=5K working memory), `cwd`-relative tool previews, and subtle `└` detail lines on errors, writes, and `mem_put`.
- Inspects `choices[0].finish_reason` and embedded errors so empty/`length`/`error` responses never display a silent `✓` and instead suggest `/continue`.

## Transport, Tools & Autonomous Execution

- **No-prompt (YOLO) execution by default**: `zaiq` executes `shell_exec`, `write_atomic`, `mem_put`, `odd_log`, and all other tools directly without interactive permission prompts. Use `--verify-cmd` and `--max-tokens` to guard unattended `zaiq goal` runs.
- `http://`: direct POSIX TCP HTTP/1.1 client (supports `Content-Length`, `Transfer-Encoding: chunked`, `Retry-After`, EOF framing; zero forks).
- `https://`: `curl` subprocess via `fork`/`execvp` with headers sent over an anonymous pipe fd (`/dev/fd/<fd>`) so API keys never touch disk or `argv`, reading status + `Retry-After` via `-w`.
- Retries (`--max-retries`, default `4`) handle `429`, `500`, `502`, `503`, `504`, and transient transport/timeout errors with `Retry-After` or exponential backoff + jitter; `Ctrl+C` cancels cleanly and checkpoints `session.jsonl`.
- Tools: `read_range`, `write_atomic`, `shell_exec`, `mem_put`, `mem_get`, `mem_find`, `blob_get`, `odd_log` (+ `goal_done`, `goal_blocked` during `goal` mode).
