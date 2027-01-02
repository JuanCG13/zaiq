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

### A3 — ZaiQ-RLM + Blind `--ro` Verifier (`always` or `auto`) + Frozen Validation-Gated `H*` (`ZAIQ_HARNESS_RO=1`)
```bash
PYTHONPATH="$PWD" harbor run \
  -p /path/to/disjoint_eval_tasks \
  --agent harness.benchmarks.harbor.zaiq_agent:ZaiqAgent \
  --model strata/qwen4-fable5-strata \
  --ak api_base=http://172.17.0.1:18084/v1/chat/completions \
  --ak "local_bin_path=$PWD/harness/build/zaiq-linux-x86_64-musl" \
  --ak "harness_state_dir=/path/to/frozen_h_star_state" \
  --ak rlm=true --ak rlm_verify=auto --ak harness_ro=true \
  --ak max_iters=6 --ak max_steps=0 --ak reserve_out=6144 \
  --ak timeout_sec=180 --ak max_wall_sec=480 \
  --n-concurrent 1 --yes
```

`--ak rlm_verify` accepts `always` (default when `true`), `auto` (runs the blind `--ro` verifier whenever RLM cells, `>=6` steps, `>=3` or `0` mutating tools, tool errors, or multi-iteration loops occur, while keeping `0s`-wall skips unverified for SFT safety), or `off`.

To serve Phase 4 `RML2-Terminal` 8-tube weights instead of `PROD 8tube_max_400`, set `STRATA_RECIRC_MLP` before booting Strata:
```bash
STRATA_RECIRC_MLP="$PWD/results/qwen4_35b_recirc/qwen4_35b_8tube_terminal_rml2.bin" \
  ./scripts/colab-qwen4-l4-fable5-strata.sh up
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
| `holdout2` (4) | **`A3` v7.2 `--rlm-verify=auto` + `H*`** | **`3/4` (`75.0%`)** | **`0/4`** | `769.2k` tok (`-31.3%` vs prior `a3-holdout2-final`), `1,059.3s` wall |
| `sys_eval` (8) | `A3` v6 + gated `H*` -> v7 recheck | `5/8` -> **`7/8` (`87.5%`)** | `1/8` | v7 `--max-wall` + fast-mode ODD hygiene flipped `password-recovery` (hard) & `sanitize-git-repo` |
| `code_eval` (8) | **`A3` v7.1 + gated `H*`** | **`4/8` (`50.0%`)** | `3/8` timeout | `0/8` spurious verifier rejects; hard `polyglot-rust-c` + `kv-store-grpc` + `headless-terminal` + `pypi-server` PASS |
| `final_eval_16` (16) | **`A3` v7.2 `--rlm-verify=auto` + `H*`** | **`10/16` (`62.5%`)** | `4/16` timeout | **`4/4` (`100%`)** Systems/Security, `5/8` Data Science, `1/4` Code Debug (`0` logic fails); **`10/12` (`83.3%`)** on tasks finishing in time |

**Aggregate Unseen Held-Out (`40` TB 2.1 tasks across 5 disjoint splits):** `26/40` (`65.0%`) strictly first-shot / **`28/40` (`70.0%`)** including v7 surgical recheck, with `33` `goal_verified` passing trajectories exported via `zaiq refine export-sft` (`1,019` JSONL messages).

### Phase 4 `RML2-Terminal` 8-Tube Weight Training (Colab `A100-SXM4-40GB`, 80 Steps)
- Trained on `15` disjoint verified ZaiQ-RLM passing trajectories (`0%` overlap with `holdout2` and `final_eval_16`) + C4/SC2/Tulu/Glaive/GSM + `JEPA-C/P` (`0.5 / 0.25`, `T=2.0`) over `Qwen4-35B-A3B-FP8` + `cvec-nht` + `Fable-5` LoRA (`32.80 GB` peak VRAM, `14,033.4s` wall).
- Flipped held-out ZaiQ-RLM terminal perplexity from **`+6.70%` (`PROD 8tube_max_400`)** to **`-27.51%` (`RML2-Terminal`)** (`-34.21 pp` swing), recovered `Constraints` (`87.5% -> 93.8%`), improved `MBPP` `23.6x` (`-0.15% -> -3.54%`), and beat `PROD` on `Code` (`-14.07%`). Full metrics in `results/qwen4_35b_recirc/qwen4_35b_8tube_terminal_rml2_summary.json`.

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
