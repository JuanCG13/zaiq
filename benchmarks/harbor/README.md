# ZaiQ Harbor Adapter (`Terminal-Bench 2.1` & `4.1`)

Drop-in **Harbor `0.32+`** `BaseInstalledAgent` adapter that installs ZaiQ's static musl C11 binary (`~1.2 MB`, `<1s`, zero Node/glibc dependencies inside task containers) and runs `zaiq goal --odd-mode fast --rlm --rlm-verify` against a local **Colab L4 Strata** Blue-Green proxy (`127.0.0.1:8004/v1`) or any OpenAI-compatible endpoint.

## Prerequisites

1. Start (or adopt) the Colab L4 Strata `Qwen4-35B-A3B` stack and wire ZaiQ:
   ```bash
   ./scripts/colab-qwen4-l4-fable5-strata.sh up
   ./scripts/colab-qwen4-l4-fable5-strata.sh wire-zaiq
   ```
2. Install Harbor (`0.32.0+`):
   ```bash
   uv tool install harbor
   ```
3. Build the container-portable static Linux `x86_64` musl binary (works on Debian, Ubuntu, Alpine, and glibc-mismatched containers):
   ```bash
   docker run --rm -v "$PWD/harness:/src" -w /src alpine:3.20 sh -c '
     apk add --no-cache gcc musl-dev make >/dev/null 2>&1 &&
     make CC=gcc OPT="-O3 -static" BUILD=build_musl build_musl/zaiq &&
     strip build_musl/zaiq &&
     cp build_musl/zaiq build/zaiq-linux-x86_64-musl &&
     rm -rf build_musl
   '
   ```
4. Start the Docker-bridge relay (strictly binds ONLY to `docker0` / loopback, refuses `0.0.0.0` and non-loopback upstreams, preserves Bearer authentication end-to-end):
   ```bash
   python3 harness/benchmarks/harbor/strata_docker_relay.py \
     --interface docker0 --listen-port 18084 \
     --upstream-host 127.0.0.1 --upstream-port 8004 \
     --pidfile /tmp/zaiq_strata_relay.pid
   ```

## Running Contamination-Free Ablations

Export your Strata proxy key (passed out-of-band via `exec_as_agent(..., env=...)`, never printed in shell commands):
```bash
export STRATA_API_KEY="$(cat ~/.config/darkfrost-colab/api_key)"
```

### A1 — Standard ZaiQ Tool Loop (No RLM, No `H*`)
```bash
PYTHONPATH="$PWD" harbor run \
  -p /path/to/disjoint_eval_tasks \
  --agent harness.benchmarks.harbor.zaiq_agent:ZaiqAgent \
  --model strata/qwen4-fable5-strata \
  --ak api_base=http://172.17.0.1:18084/v1/chat/completions \
  --ak "local_bin_path=$PWD/harness/build/zaiq-linux-x86_64-musl" \
  --ak rlm=false --ak rlm_verify=false --ak harness_ro=true \
  --ak max_iters=6 --ak max_steps=0 --ak reserve_out=6144 \
  --ak timeout_sec=180 --ak max_wall_sec=480 \
  --n-concurrent 1 --yes
```

### A3 — ZaiQ-RLM + Blind `--ro` Verifier + Frozen Validation-Gated `H*` (`ZAIQ_HARNESS_RO=1`)
```bash
PYTHONPATH="$PWD" harbor run \
  -p /path/to/disjoint_eval_tasks \
  --agent harness.benchmarks.harbor.zaiq_agent:ZaiqAgent \
  --model strata/qwen4-fable5-strata \
  --ak api_base=http://172.17.0.1:18084/v1/chat/completions \
  --ak "local_bin_path=$PWD/harness/build/zaiq-linux-x86_64-musl" \
  --ak "harness_state_dir=/path/to/frozen_h_star_state" \
  --ak rlm=true --ak rlm_verify=true --ak harness_ro=true \
  --ak max_iters=6 --ak max_steps=0 --ak reserve_out=6144 \
  --ak timeout_sec=180 --ak max_wall_sec=480 \
  --n-concurrent 1 --yes
```

`configure()` uploads `harness_state_dir` into `/tmp/zaiq_harness_state`, locks it `chmod -R a-w,a+rX`, and exports `ZAIQ_HARNESS_RO=1` + `ZAIQ_HARNESS_STATE=/tmp/zaiq_harness_state`. Every trial syncs `/logs/agent/zaiq.log`, `/logs/agent/zaiq.exit_code`, and `/logs/agent/zaiq_store/session.jsonl` to the host for post-run telemetry and verified SFT export (`zaiq refine export-sft`).

## Empirical Terminal-Bench 2.1 Results (`Qwen4-35B-A3B Fable-5`, 1× Colab L4)

All evaluations used strictly disjoint `Terminal-Bench 2.1` splits (`TB 4.1` kept 100% untouched):

| Split (Tasks) | Configuration | Pass Rate | Exceptions | Notes |
| :--- | :--- | ---: | ---: | :--- |
| `dev` (4) | `A1` baseline (v1, no RLM) | `1/4` (`25.0%`) | `4/4` timeout | Before v2–v7 fixes (`728.8k+` tok) |
| `dev` (4) | `A2` RLM (v2) | `2/4` (`50.0%`) | `2/4` (`HTTP 400` + timeout) | Caught binary `0xBF` UTF-8 JSON crash |
| `dev` (4) | `A3` un-gated negative control | `0/4` (`0.0%`) | `3/4` timeout | Hand-added playbooks regressed -> rolled back |
| `dev` (4) | **`A3` mature v6 + gated `H*`** | **`4/4` (`100.0%`)** | **`0/4`** | `603.2k` tok (`-88%` on `regex-log`), hard `cancel-async-tasks` PASS |
| `holdout2` (4) | `A1` baseline (v7.1 core, no RLM) | `3/4` (`75.0%`) | `1/4` timeout | Core v7.1 alone is strong (`812.7k` tok) |
| `holdout2` (4) | **`A3` v6 + gated `H*`** | **`3/4` (`75.0%`)** | **`0/4`** | Zero timeouts; `-21.6%` tok on `merge-diff-arc-agi-task` |
| `sys_eval` (8) | `A3` v6 + gated `H*` -> v7 recheck | `5/8` -> **`7/8` (`87.5%`)** | `1/8` | v7 `--max-wall` + fast-mode ODD hygiene flipped `password-recovery` (hard) & `sanitize-git-repo` |
| `code_eval` (8) | **`A3` v7.1 + gated `H*`** | **`4/8` (`50.0%`)** | `3/8` timeout | `0/8` spurious verifier rejects; hard `polyglot-rust-c` + `kv-store-grpc` + `headless-terminal` + `pypi-server` PASS |

**Aggregate Unseen Held-Out (`24` TB 2.1 tasks across 4 disjoint splits):** `16/24` (`66.7%`) strictly first-shot / **`18/24` (`75.0%`)** including v7 surgical recheck, with `18` `goal_verified` passing trajectories exported via `zaiq refine export-sft` (`535` JSONL messages) for `RML2-Terminal` & `prime-rl`.

## FinOps Cleanup

Always stop the relay and Colab L4 session after evaluation runs:
```bash
kill "$(cat /tmp/zaiq_strata_relay.pid)" 2>/dev/null || true
./scripts/colab-qwen4-l4-fable5-strata.sh down
colab usage   # confirm Usage rate: 0.00/hr and Active assignments: 0
```

## Adapter Self-Test & Schema Check
```bash
python3 -m unittest -v harness/benchmarks/harbor/test_zaiq_agent.py
PYTHONPATH="$PWD" harbor agent schema harness.benchmarks.harbor.zaiq_agent:ZaiqAgent
```
