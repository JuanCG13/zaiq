# ZaiQ (`zaiq`) — Zero-Dependency C11 Agent Harness (v0.1)

Part of the **InzaiQ** philosophy (*Innovation, Intelligence, Quality*): a minimal C11 CLI agent harness built for fast pointer-indexed file I/O (`mmap` + `pread`),
repo-durable ODD documentation, a hard **128K** context cap, and deterministic **≤5K**
working-memory compaction — compiling in under a second with zero external libraries.

## Build, Test, and Benchmark

```bash
make -C harness          # builds harness/build/zaiq (-std=c11 -O3 -march=native)
make -C harness test     # unit + loopback HTTP end-to-end tool loop tests
make -C harness asan     # AddressSanitizer + UBSan + LeakSanitizer run
make -C harness bench    # measures mem_put, mem_get, mem_find, rebuild, compact
```

## Storage & Pointer Index

Inside `--dir` (default `.zaiq/`):

- `mem.jsonl` — append-only UTF-8 JSONL source of truth (git-friendly).
- `blobs.log` — append-only store for externalized large tool outputs (`> 2048` bytes).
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

# Interactive REPL
./harness/build/zaiq chat --url http://127.0.0.1:8004/v1/chat/completions --odd odd/tasks/c11-agent-harness.md
# REPL commands: /wm  /stats  /mem <query>  /pin <text>  /quit
```

## Transport & Tools

- `http://`: direct POSIX TCP HTTP/1.1 client (supports `Content-Length`, `Transfer-Encoding: chunked`, EOF framing; zero forks).
- `https://`: `curl` subprocess via `fork`/`execvp` with headers sent over an anonymous pipe fd (`/dev/fd/<fd>`) so API keys never touch disk or `argv`.
- Tools: `read_range`, `write_atomic`, `shell_exec`, `mem_put`, `mem_get`, `mem_find`, `blob_get`, `odd_log`.
