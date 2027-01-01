# ZaiQ Harbor Adapter (`Terminal-Bench 4.1` & `2.1`)

Drop-in Harbor `BaseInstalledAgent` adapter that installs ZaiQ's static musl C11 binary (`~1.2 MB`, `<1s`, zero Node/Python runtime dependencies inside the container) and runs `zaiq goal --rlm --rlm-verify` against your local **Colab L4 Strata** Blue-Green proxy (`127.0.0.1:8004/v1`) or any OpenAI-compatible endpoint.

## Prerequisites

1. Start (or adopt) your Colab L4 Strata Qwen4-35B-A3B stack and wire ZaiQ:
   ```bash
   ./scripts/colab-qwen4-l4-fable5-strata.sh up
   ./scripts/colab-qwen4-l4-fable5-strata.sh wire-zaiq
   ```
2. Install Harbor:
   ```bash
   uv tool install "harbor[modal]"
   ```

## Running Clean A/B Ablations

Export your Strata proxy key (never printed or committed):
```bash
export STRATA_API_KEY="$(cat ~/.config/darkfrost-colab/api_key)"
```

### A1 — Standard ZaiQ Tool Loop (no RLM) on Disjoint Dev Slice (`TB 2.1`)
```bash
PYTHONPATH=harness/benchmarks harbor run \
  -d terminal-bench/terminal-bench@2.1.0 \
  --agent harbor.zaiq_agent:ZaiqAgent \
  --agent-kwarg rlm=false \
  --agent-kwarg api_base=http://host.docker.internal:8004/v1/chat/completions \
  --model strata/qwen4-fable5-strata \
  --n-concurrent 2 -k 1
```

### A2 — ZaiQ-RLM (`--rlm --rlm-verify`, Read-Only Frozen Harness State)
```bash
PYTHONPATH=harness/benchmarks harbor run \
  -d terminal-bench/terminal-bench@4.1.0 \
  --agent harbor.zaiq_agent:ZaiqAgent \
  --agent-kwarg rlm=true \
  --agent-kwarg rlm_verify=true \
  --agent-kwarg harness_ro=true \
  --agent-kwarg api_base=http://host.docker.internal:8004/v1/chat/completions \
  --model strata/qwen4-fable5-strata \
  --n-concurrent 2 -k 3
```

## Adapter Self-Test
```bash
python3 -m unittest -v harness/benchmarks/harbor/test_zaiq_agent.py
```
