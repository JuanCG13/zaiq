"""Harbor BaseInstalledAgent adapter for ZaiQ + ZaiQ-RLM on Terminal-Bench.

Supports both official Harbor runs (`harbor run --agent ...`) and standalone unit
testing when the optional `harbor` package is not installed in the host venv.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import inspect
import os
import re
import shlex
from typing import Any

try:
    from harbor.agents.installed.base import BaseInstalledAgent  # type: ignore
    from harbor.agents.options import InstalledAgentOptions  # type: ignore
    _HAS_HARBOR = True
except Exception:
    _HAS_HARBOR = False

    @dataclass
    class InstalledAgentOptions:  # type: ignore[no-redef]
        """Fallback options base when running unit tests outside Harbor."""

    class BaseInstalledAgent:  # type: ignore[no-redef]
        """Minimal structural shim matching Harbor's BaseInstalledAgent interface."""

        options_model: Any = InstalledAgentOptions

        def __init__(self, options: Any = None, **kwargs: Any) -> None:
            self.options = options if options is not None else self.options_model(**kwargs)
            self.model_name: str | None = kwargs.get("model_name")

        async def install(self) -> None:
            return None

        async def _exec(self, command: str, **kwargs: Any) -> Any:
            raise NotImplementedError("_exec must be provided by Harbor runtime or test double")


_RE_ENV_NAME = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_RE_VERSION = re.compile(r"\A(?:latest|v?[0-9]+(?:\.[0-9]+){1,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\Z")
_RE_ITER = re.compile(r"\[zaiq goal\] --- iter (\d+) \(tok=(\d+)\)")
_RE_DONE = re.compile(r"\[GOAL DONE\]\s*(.*)")
_RE_BLOCKED = re.compile(r"\[GOAL BLOCKED\]\s*(.*)")
_RE_VERIFY_FAIL = re.compile(r"goal_done REJECTED|RLM verifier FAILED|ODD verifier FAILED")
_RE_RLM_CELL = re.compile(r"\brlm_exec\b|\[zaiq rlm\] cell")
_RE_SPAWN = re.compile(r"\[SUBAGENT BATCH:|\brlm\.(?:spawn|map)\b")


def validate_env_name(name: str) -> str:
    """Strictly validate POSIX environment variable identifiers (prevents shell LHS and newline injection)."""
    if not name:
        return ""
    if "\n" in name or "\r" in name or not _RE_ENV_NAME.fullmatch(name):
        raise ValueError(f"invalid environment variable name: {name!r}")
    return name


def validate_zaiq_version(version: str) -> str:
    """Strictly validate SemVer or 'latest' for safe URL and shell template rendering."""
    v = version or "latest"
    if ".." in v or "\n" in v or "\r" in v or not _RE_VERSION.fullmatch(v):
        raise ValueError(f"invalid zaiq_version: {version!r}")
    return v


def validate_local_bin_path(path_str: str) -> str:
    """Reject control characters, quotes, and newlines in mounted container binary paths."""
    if not path_str:
        return ""
    if any(c in path_str for c in ("\x00", "\n", "\r", "'", '"', "`", "$", ";", "|", "&")):
        raise ValueError(f"unsafe local_bin_path: {path_str!r}")
    return path_str


if _HAS_HARBOR:
    class ZaiqAgentOptions(InstalledAgentOptions):  # type: ignore[misc,no-redef]
        """Harbor Pydantic options for ZaiQ + ZaiQ-RLM evaluation trials."""

        provider: str = "custom"
        api_base: str = "http://host.docker.internal:8004/v1/chat/completions"
        model: str = "qwen4-fable5-strata"
        api_key_env: str = "STRATA_API_KEY"
        rlm: bool = True
        rlm_verify: bool = True
        max_iters: int = 12
        max_steps: int = 40
        max_tokens: int = 0
        timeout_sec: int = 300
        zaiq_version: str = "latest"
        local_bin_path: str = ""
        # Reserved for Phase 2 (Continual Harness /refine read-only state freeze during evaluation).
        harness_ro: bool = True
        store_dir: str = "/tmp/zaiq_trial_store"

        def model_post_init(self, __context: Any) -> None:
            validate_env_name(self.api_key_env)
            validate_zaiq_version(self.zaiq_version)
            validate_local_bin_path(self.local_bin_path)
else:
    @dataclass
    class ZaiqAgentOptions(InstalledAgentOptions):  # type: ignore[no-redef]
        """Standalone options dataclass mirroring Harbor's ZaiqAgentOptions."""

        provider: str = "custom"
        api_base: str = "http://host.docker.internal:8004/v1/chat/completions"
        model: str = "qwen4-fable5-strata"
        api_key_env: str = "STRATA_API_KEY"
        rlm: bool = True
        rlm_verify: bool = True
        max_iters: int = 12
        max_steps: int = 40
        max_tokens: int = 0
        timeout_sec: int = 300
        zaiq_version: str = "latest"
        local_bin_path: str = ""
        # Reserved for Phase 2 (Continual Harness /refine read-only state freeze during evaluation).
        harness_ro: bool = True
        store_dir: str = "/tmp/zaiq_trial_store"

        def __post_init__(self) -> None:
            validate_env_name(self.api_key_env)
            validate_zaiq_version(self.zaiq_version)
            validate_local_bin_path(self.local_bin_path)


def parse_trial_telemetry(log_text: str) -> dict[str, Any]:
    """Extract compact ablation metrics from a ZaiQ headless trial transcript."""
    iters = 0
    last_tok = 0
    for m in _RE_ITER.finditer(log_text):
        iters = max(iters, int(m.group(1)))
        last_tok = max(last_tok, int(m.group(2)))
    done_m = _RE_DONE.search(log_text)
    blk_m = _RE_BLOCKED.search(log_text)
    return {
        "goal_done": bool(done_m),
        "goal_blocked": bool(blk_m),
        "summary": done_m.group(1).strip() if done_m else (blk_m.group(1).strip() if blk_m else ""),
        "iters": iters,
        "total_tokens": last_tok,
        "verify_rejects": len(_RE_VERIFY_FAIL.findall(log_text)),
        "rlm_cells": len(_RE_RLM_CELL.findall(log_text)),
        "spawns": len(_RE_SPAWN.findall(log_text)),
    }


def render_install_template(zaiq_version: str = "latest", local_bin_path: str = "") -> str:
    """Validate inputs and render install_zaiq.sh.j2 safely without shell injection."""
    safe_ver = validate_zaiq_version(zaiq_version)
    safe_bin = validate_local_bin_path(local_bin_path)
    tpl_path = Path(__file__).parent / "install_zaiq.sh.j2"
    raw = tpl_path.read_text(encoding="utf-8")
    rendered = raw.replace("{{ local_bin_path | default('') }}", safe_bin)
    rendered = rendered.replace("{{ zaiq_version | default('latest') }}", safe_ver)
    return rendered


class ZaiqAgent(BaseInstalledAgent):
    """Harbor installed agent running static C11 ZaiQ (+ optional ZaiQ-RLM) inside task containers."""

    options_model = ZaiqAgentOptions

    @staticmethod
    def name() -> str:
        return "zaiq"

    @property
    def _install_agent_template_path(self) -> Path:
        return Path(__file__).parent / "install_zaiq.sh.j2"

    def _effective_model(self) -> str:
        raw = getattr(self, "model_name", None) or self.options.model
        if "/" in raw and self.options.provider == "custom" and raw.startswith(("custom/", "strata/", "openai/")):
            return raw.split("/", 1)[1]
        return raw

    def build_env(self) -> dict[str, str]:
        """Build validated subprocess environment variables (prefers out-of-band env over CLI inline)."""
        opt: ZaiqAgentOptions = self.options
        env: dict[str, str] = {"NO_COLOR": "1"}
        if opt.harness_ro:
            env["ZAIQ_HARNESS_RO"] = "1"
        env_key = validate_env_name(opt.api_key_env)
        if env_key:
            key_val = os.environ.get(env_key, "")
            if key_val:
                env[env_key] = key_val
        return env

    def build_run_command(self, instruction: str, *, include_inline_env: bool = True) -> str:
        """Build a shell-injection-safe headless `zaiq goal` command line preserving exit status."""
        opt: ZaiqAgentOptions = self.options
        env_key = validate_env_name(opt.api_key_env)
        env_prefix: list[str] = []
        if include_inline_env:
            for k, v in self.build_env().items():
                env_prefix.append(f"{k}={shlex.quote(v)}")

        argv: list[str] = [
            "/usr/local/bin/zaiq",
            "goal",
            "--dir", opt.store_dir,
            "--provider", opt.provider,
            "--model", self._effective_model(),
            "--max-iters", str(max(1, int(opt.max_iters))),
            "--max-steps", str(max(1, int(opt.max_steps))),
            "--timeout", str(max(0, int(opt.timeout_sec))),
        ]
        if opt.api_base:
            argv.extend(["--url", opt.api_base])
        if env_key:
            argv.extend(["--key-env", env_key])
        if int(opt.max_tokens) > 0:
            argv.extend(["--max-tokens", str(int(opt.max_tokens))])
        if opt.rlm:
            argv.append("--rlm")
            argv.append("--rlm-verify" if opt.rlm_verify else "--no-rlm-verify")
        # End-of-options sentinel prevents leading-dash instructions (e.g. "- Fix ...") from option injection.
        argv.append("--")
        argv.append(instruction)

        cmd_str = " ".join(env_prefix + [shlex.quote(a) for a in argv])
        # Preserve exact exit status of zaiq instead of masking it through a POSIX sh pipe.
        return f"({cmd_str}) > /tmp/zaiq_trial.log 2>&1; _rc=$?; cat /tmp/zaiq_trial.log; exit $_rc"

    async def run(self, instruction: str) -> dict[str, Any]:
        """Execute ZaiQ headlessly inside the Harbor sandbox and return parsed telemetry."""
        sig = inspect.signature(self._exec)
        supports_env = "env" in sig.parameters
        if supports_env:
            cmd = self.build_run_command(instruction, include_inline_env=False)
            res = await self._exec(cmd, env=self.build_env())
        else:
            cmd = self.build_run_command(instruction, include_inline_env=True)
            res = await self._exec(cmd)
        out_text = ""
        if isinstance(res, str):
            out_text = res
        elif hasattr(res, "stdout") or hasattr(res, "stderr"):
            out_text = f"{getattr(res, 'stdout', '') or ''}\n{getattr(res, 'stderr', '') or ''}"
        return parse_trial_telemetry(out_text)
