"""Harbor 0.32+ BaseInstalledAgent adapter for ZaiQ + ZaiQ-RLM + Continual Harness.

Supports both official Harbor runs (`harbor run --agent harness.benchmarks.harbor.zaiq_agent:ZaiqAgent ...`)
and standalone unit testing when the optional `harbor` package is not installed in the host venv.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import inspect
import os
import re
import shlex
import tempfile
from typing import Any

try:
    from harbor.agents.agent_auth_resolution import (  # type: ignore
        ModelConnectionSpec,
        ProviderAccess,
    )
    from harbor.agents.capabilities import AgentCapabilities  # type: ignore
    from harbor.agents.installed.base import BaseInstalledAgent  # type: ignore
    from harbor.agents.options import InstalledAgentOptions  # type: ignore
    from harbor.environments.base import BaseEnvironment  # type: ignore
    from harbor.models.agent.context import AgentContext  # type: ignore
    from harbor.models.model_api_format import ModelApiFormat  # type: ignore

    _HAS_HARBOR = True
except Exception:
    _HAS_HARBOR = False

    @dataclass
    class InstalledAgentOptions:  # type: ignore[no-redef]
        """Fallback options base when running unit tests outside Harbor."""

        base_url: str | None = None

    class BaseEnvironment:  # type: ignore[no-redef]
        """Fallback environment type shim when running outside Harbor."""

    class AgentContext:  # type: ignore[no-redef]
        """Fallback context shim when running outside Harbor."""

        def __init__(self) -> None:
            self.n_input_tokens: int | None = None
            self.n_cache_tokens: int | None = None
            self.n_output_tokens: int | None = None
            self.cost_usd: float | None = None
            self.metadata: dict[str, Any] | None = None

        def is_empty(self) -> bool:
            return all(
                v is None
                for v in (
                    self.n_input_tokens,
                    self.n_cache_tokens,
                    self.n_output_tokens,
                    self.cost_usd,
                    self.metadata,
                )
            )

    class BaseInstalledAgent:  # type: ignore[no-redef]
        """Minimal structural shim matching Harbor's BaseInstalledAgent interface."""

        options_model: Any = InstalledAgentOptions

        def __init__(
            self,
            logs_dir: Path | None = None,
            options: Any = None,
            model_name: str | None = None,
            extra_env: dict[str, str] | None = None,
            **kwargs: Any,
        ) -> None:
            self.logs_dir = Path(logs_dir) if logs_dir is not None else Path(tempfile.gettempdir()) / "zaiq-harbor-test"
            self.environment_logs_dir = PurePosixPath("/logs/agent")
            self.model_name = model_name
            self._extra_env: dict[str, str] = dict(extra_env) if extra_env else {}
            self.options = options if options is not None else self.options_model(**kwargs)

        def render_instruction(self, instruction: str) -> str:
            return instruction

        async def install(self, environment: Any = None) -> None:
            return None

        async def configure(self, environment: Any = None) -> None:
            return None

        async def _exec(self, command: str, **kwargs: Any) -> Any:
            raise NotImplementedError("_exec must be provided by Harbor runtime or test double")


_RE_ENV_NAME = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_RE_VERSION = re.compile(
    r"\A(?:latest|v?[0-9]+(?:\.[0-9]+){1,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\Z"
)
_RE_ITER = re.compile(r"\[zaiq goal\] --- iter (\d+) \(tok=(\d+)\)")
_RE_STEP_TOK = re.compile(r"\[zaiq\] iter=(\d+) step=\d+ .*?tot_tok=(\d+)")
_RE_FINISH = re.compile(r"\[zaiq goal\] finish rc=(\d+) iters=(\d+) \(tok=(\d+)\)")
_RE_DONE = re.compile(r"\[GOAL DONE\]\s*(.*)")
_RE_BLOCKED = re.compile(r"\[GOAL BLOCKED\]\s*(.*)")
_RE_VERIFY_FAIL = re.compile(r"goal_done REJECTED|RLM verifier FAILED|ODD verifier FAILED")
_RE_VERIFY_AUTO_SKIP = re.compile(r"\[zaiq goal\] RLM verifier auto-skipped")
_RE_RLM_CELL = re.compile(r"\brlm_exec\b|\[zaiq rlm\] cell")
_RE_SPAWN = re.compile(r"\[SUBAGENT BATCH:|\brlm\.(?:spawn|map)\b")

_REMOTE_HARNESS_STATE_DIR = "/tmp/zaiq_harness_state"
_LOG_FILENAME = "zaiq.log"
_RC_FILENAME = "zaiq.exit_code"
_STORE_DIRNAME = "zaiq_store"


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


def validate_safe_path(path_str: str, *, field_name: str = "path") -> str:
    """Reject control characters, quotes, and shell metacharacters in path options."""
    if not path_str:
        return ""
    if any(c in path_str for c in ("\x00", "\n", "\r", "'", '"', "`", "$", ";", "|", "&")):
        raise ValueError(f"unsafe {field_name}: {path_str!r}")
    return path_str


def validate_local_bin_path(path_str: str) -> str:
    """Reject control characters, quotes, and newlines in mounted/host binary paths."""
    return validate_safe_path(path_str, field_name="local_bin_path")


def normalize_rlm_verify(val: bool | str) -> str:
    """Normalize rlm_verify option to 'always', 'auto', or 'off'."""
    if isinstance(val, bool):
        return "always" if val else "off"
    s = str(val).strip().lower()
    if s in ("always", "on", "true", "1"):
        return "always"
    if s in ("auto", "adaptive"):
        return "auto"
    if s in ("off", "none", "false", "0"):
        return "off"
    raise ValueError(f"invalid rlm_verify mode: {val!r} (use always|auto|off or bool)")


if _HAS_HARBOR:
    class ZaiqAgentOptions(InstalledAgentOptions):  # type: ignore[misc,no-redef]
        """Harbor 0.32+ Pydantic options for ZaiQ + ZaiQ-RLM + Continual Harness evaluation trials."""

        provider: str = "custom"
        api_base: str = "http://host.docker.internal:8004/v1/chat/completions"
        model: str = "qwen4-fable5-strata"
        api_key_env: str = "STRATA_API_KEY"
        rlm: bool = True
        rlm_verify: bool | str = True
        max_iters: int = 12
        max_steps: int = 0
        max_tokens: int = 0
        reserve_out: int = 6144
        timeout_sec: int = 300
        max_wall_sec: int = 0
        zaiq_version: str = "latest"
        local_bin_path: str = ""
        harness_ro: bool = True
        harness_state_dir: str = ""
        store_dir: str = ""

        def model_post_init(self, __context: Any) -> None:
            validate_env_name(self.api_key_env)
            validate_zaiq_version(self.zaiq_version)
            validate_local_bin_path(self.local_bin_path)
            validate_safe_path(self.harness_state_dir, field_name="harness_state_dir")
            validate_safe_path(self.store_dir, field_name="store_dir")
            normalize_rlm_verify(self.rlm_verify)
else:
    @dataclass
    class ZaiqAgentOptions(InstalledAgentOptions):  # type: ignore[no-redef]
        """Standalone options dataclass mirroring Harbor's ZaiqAgentOptions."""

        provider: str = "custom"
        api_base: str = "http://host.docker.internal:8004/v1/chat/completions"
        model: str = "qwen4-fable5-strata"
        api_key_env: str = "STRATA_API_KEY"
        rlm: bool = True
        rlm_verify: bool | str = True
        max_iters: int = 12
        max_steps: int = 0
        max_tokens: int = 0
        reserve_out: int = 6144
        timeout_sec: int = 300
        max_wall_sec: int = 0
        zaiq_version: str = "latest"
        local_bin_path: str = ""
        harness_ro: bool = True
        harness_state_dir: str = ""
        store_dir: str = ""

        def __post_init__(self) -> None:
            validate_env_name(self.api_key_env)
            validate_zaiq_version(self.zaiq_version)
            validate_local_bin_path(self.local_bin_path)
            validate_safe_path(self.harness_state_dir, field_name="harness_state_dir")
            validate_safe_path(self.store_dir, field_name="store_dir")
            normalize_rlm_verify(self.rlm_verify)


def parse_trial_telemetry(log_text: str) -> dict[str, Any]:
    """Extract compact ablation metrics from a ZaiQ headless trial transcript."""
    iters = 0
    last_tok = 0
    exit_code: int | None = None
    for m in _RE_ITER.finditer(log_text):
        iters = max(iters, int(m.group(1)))
        last_tok = max(last_tok, int(m.group(2)))
    for m in _RE_STEP_TOK.finditer(log_text):
        iters = max(iters, int(m.group(1)))
        last_tok = max(last_tok, int(m.group(2)))
    fin_m = None
    for fin_m in _RE_FINISH.finditer(log_text):
        pass
    if fin_m is not None:
        exit_code = int(fin_m.group(1))
        iters = max(iters, int(fin_m.group(2)))
        last_tok = max(last_tok, int(fin_m.group(3)))
    done_m = _RE_DONE.search(log_text)
    blk_m = _RE_BLOCKED.search(log_text)
    return {
        "goal_done": bool(done_m),
        "goal_blocked": bool(blk_m),
        "exit_code": exit_code,
        "summary": done_m.group(1).strip() if done_m else (blk_m.group(1).strip() if blk_m else ""),
        "iters": iters,
        "total_tokens": last_tok,
        "verify_rejects": len(_RE_VERIFY_FAIL.findall(log_text)),
        "verify_auto_skips": len(_RE_VERIFY_AUTO_SKIP.findall(log_text)),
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
    """Harbor 0.32+ installed agent running static C11 ZaiQ (+ optional RLM + frozen H*) inside task containers."""

    options_model = ZaiqAgentOptions
    options: ZaiqAgentOptions

    if _HAS_HARBOR:
        capabilities = AgentCapabilities(base_url=True)
        MODEL_CONNECTION = ModelConnectionSpec(
            base_url_destination_names={"default": None},
            agent_provider_access=ProviderAccess(
                api_key_candidate_names=["STRATA_API_KEY", "OPENAI_API_KEY"],
                base_url_candidate_names=["OPENAI_BASE_URL"],
            ),
            supported_api_formats=[ModelApiFormat.OPENAI_CHAT_COMPLETIONS],
        )

    def __init__(
        self,
        logs_dir_or_options: Path | str | ZaiqAgentOptions | None = None,
        *args: Any,
        options: ZaiqAgentOptions | None = None,
        **kwargs: Any,
    ) -> None:
        self._remote_harness_state_dir: str = ""
        if isinstance(logs_dir_or_options, ZaiqAgentOptions) or options is not None:
            opts = logs_dir_or_options if isinstance(logs_dir_or_options, ZaiqAgentOptions) else options
            assert opts is not None
            logs_dir = Path(kwargs.pop("logs_dir", Path(tempfile.gettempdir()) / "zaiq-harbor-test"))
            if _HAS_HARBOR:
                super().__init__(logs_dir, *args, **kwargs)
                self.options = opts
            else:
                super().__init__(logs_dir=logs_dir, options=opts, **kwargs)
        else:
            if logs_dir_or_options is not None:
                logs_dir = Path(logs_dir_or_options)
            else:
                logs_dir = Path(kwargs.pop("logs_dir", Path(tempfile.gettempdir()) / "zaiq-harbor-test"))
            if _HAS_HARBOR:
                super().__init__(logs_dir, *args, **kwargs)
            else:
                super().__init__(logs_dir=logs_dir, **kwargs)

    @staticmethod
    def name() -> str:
        return "zaiq"

    @property
    def _install_agent_template_path(self) -> Path:
        return Path(__file__).parent / "install_zaiq.sh.j2"

    def get_version_command(self) -> str | None:
        return "/usr/local/bin/zaiq --version"

    def parse_version(self, stdout: str) -> str:
        text = stdout.strip()
        return text.splitlines()[-1].strip() if text else ""

    def _effective_model(self) -> str:
        raw = getattr(self, "model_name", None) or self.options.model
        if "/" in raw and self.options.provider == "custom" and raw.startswith(("custom/", "strata/", "openai/")):
            return raw.split("/", 1)[1]
        return raw

    def _effective_api_base(self) -> str:
        override = getattr(self.options, "base_url", None)
        if override:
            return str(override)
        return self.options.api_base

    def _effective_store_dir(self, *, use_env_logs: bool = False) -> str:
        if self.options.store_dir:
            return self.options.store_dir
        if use_env_logs and hasattr(self, "environment_logs_dir"):
            return str(self.environment_logs_dir / _STORE_DIRNAME)
        return "/tmp/zaiq_trial_store"

    def _lookup_env_var(self, env_key: str) -> str:
        extra = getattr(self, "_extra_env", None) or {}
        if env_key in extra and extra[env_key]:
            return str(extra[env_key])
        return os.environ.get(env_key, "")

    def build_env(self) -> dict[str, str]:
        """Build validated subprocess environment variables (prefers out-of-band env over CLI inline)."""
        opt: ZaiqAgentOptions = self.options
        env: dict[str, str] = {"NO_COLOR": "1"}
        if opt.harness_ro:
            env["ZAIQ_HARNESS_RO"] = "1"
        if self._remote_harness_state_dir:
            env["ZAIQ_HARNESS_STATE"] = self._remote_harness_state_dir
        env_key = validate_env_name(opt.api_key_env)
        if env_key:
            key_val = self._lookup_env_var(env_key)
            if key_val:
                env[env_key] = key_val
        return env

    def build_run_command(
        self,
        instruction: str,
        *,
        include_inline_env: bool = True,
        log_path: str = "/tmp/zaiq_trial.log",
        rc_path: str = "",
        store_dir: str = "",
        tolerate_goal_stop_codes: bool = False,
    ) -> str:
        """Build a shell-injection-safe headless `zaiq goal` command line preserving exit telemetry."""
        opt: ZaiqAgentOptions = self.options
        env_key = validate_env_name(opt.api_key_env)
        env_prefix: list[str] = []
        if include_inline_env:
            for k, v in self.build_env().items():
                env_prefix.append(f"{k}={shlex.quote(v)}")

        eff_store = store_dir or self._effective_store_dir(use_env_logs=False)
        eff_url = self._effective_api_base()
        argv: list[str] = [
            "/usr/local/bin/zaiq",
            "goal",
            "--dir", eff_store,
            "--odd-mode", "fast",
            "--provider", opt.provider,
            "--model", self._effective_model(),
            "--max-iters", str(max(1, int(opt.max_iters))),
            "--max-steps", str(max(0, int(opt.max_steps))),
            "--timeout", str(max(0, int(opt.timeout_sec))),
        ]
        if eff_url:
            argv.extend(["--url", eff_url])
        if env_key:
            argv.extend(["--key-env", env_key])
        if int(opt.max_tokens) > 0:
            argv.extend(["--max-tokens", str(int(opt.max_tokens))])
        if int(opt.reserve_out) > 0:
            argv.extend(["--reserve-out", str(int(opt.reserve_out))])
        if int(opt.max_wall_sec) > 0:
            argv.extend(["--max-wall", str(int(opt.max_wall_sec))])
        if opt.harness_ro:
            argv.append("--harness-ro")
        if opt.rlm:
            argv.append("--rlm")
            vm = normalize_rlm_verify(opt.rlm_verify)
            if vm == "off":
                argv.append("--no-rlm-verify")
            elif vm == "auto":
                argv.append("--rlm-verify=auto")
            else:
                argv.append("--rlm-verify")
        # End-of-options sentinel prevents leading-dash instructions from option injection.
        argv.append("--")
        argv.append(instruction)

        cmd_str = " ".join(env_prefix + [shlex.quote(a) for a in argv])
        q_log = shlex.quote(log_path)
        rc_write = f" printf '%s\\n' \"$_rc\" > {shlex.quote(rc_path)};" if rc_path else ""
        if tolerate_goal_stop_codes:
            # Codes 0 (done), 2 (blocked), 3 (max-iters), 4 (budget/timeout) are bounded
            # agent stops; exit 0 so Harbor always runs the task's deterministic verifier.
            # Codes 1 (API/auth/net error), 126/127 (exec), 139 (crash) still propagate!
            return (
                f"({cmd_str}) > {q_log} 2>&1; _rc=$?;{rc_write} "
                f"tail -c 16384 {q_log}; "
                'if [ "$_rc" -eq 0 ] || [ "$_rc" -eq 2 ] || [ "$_rc" -eq 3 ] || [ "$_rc" -eq 4 ]; then exit 0; fi; '
                'exit "$_rc"'
            )
        return f"({cmd_str}) > {q_log} 2>&1; _rc=$?;{rc_write} cat {q_log}; exit $_rc"

    async def install(self, environment: BaseEnvironment | None = None) -> None:
        """Install static musl zaiq binary via direct host upload (<1s) or install_zaiq.sh.j2 fallback."""
        if environment is None:
            return None
        if self.options.rlm and hasattr(self, "ensure_system_dependencies"):
            # Ensure python3 runtime exists for ZaiQ-RLM persistent REPL (no-op if already present).
            await self.ensure_system_dependencies(environment, ("python3",))
        local_bin = self.options.local_bin_path
        if local_bin:
            host_bin = Path(local_bin)
            if host_bin.is_file():
                await self.exec_as_root(environment, "mkdir -p /usr/local/bin")
                await environment.upload_file(host_bin, "/usr/local/bin/zaiq")
                await self.exec_as_root(
                    environment,
                    "chmod 755 /usr/local/bin/zaiq && /usr/local/bin/zaiq --version",
                )
                return None

        script = render_install_template(
            zaiq_version=self.options.zaiq_version,
            local_bin_path=local_bin,
        )
        with tempfile.TemporaryDirectory(prefix="zaiq-harbor-install-") as td:
            local_sh = Path(td) / "install_zaiq.sh"
            local_sh.write_text(script, encoding="utf-8", newline="\n")
            await environment.upload_file(local_sh, "/tmp/install_zaiq.sh")
        await self.exec_as_root(
            environment,
            "chmod 700 /tmp/install_zaiq.sh && sh /tmp/install_zaiq.sh && rm -f /tmp/install_zaiq.sh",
        )
        return None

    async def configure(self, environment: BaseEnvironment | None = None) -> None:
        """Prepare synced trial logs/store and optionally mount a frozen read-only H* harness_state."""
        if environment is None:
            return None
        store_dir = self._effective_store_dir(use_env_logs=True)
        await self.exec_as_agent(
            environment,
            f"mkdir -p {shlex.quote(str(self.environment_logs_dir))} {shlex.quote(store_dir)}",
        )
        if self.options.harness_state_dir:
            src_dir = Path(self.options.harness_state_dir)
            if src_dir.is_symlink() or not src_dir.is_dir():
                raise ValueError(
                    f"harness_state_dir must be a real non-symlink directory: {src_dir}"
                )
            for root, dirs, files in os.walk(src_dir, followlinks=False):
                root_p = Path(root)
                for entry in dirs + files:
                    if (root_p / entry).is_symlink():
                        raise ValueError(
                            f"harness_state_dir contains forbidden symlink: {root_p / entry}"
                        )
            await self.exec_as_root(
                environment,
                f"rm -rf {shlex.quote(_REMOTE_HARNESS_STATE_DIR)} && mkdir -p {shlex.quote(_REMOTE_HARNESS_STATE_DIR)}",
            )
            await environment.upload_dir(src_dir, _REMOTE_HARNESS_STATE_DIR)
            await self.exec_as_root(
                environment,
                f"chmod -R a-w,a+rX {shlex.quote(_REMOTE_HARNESS_STATE_DIR)}",
            )
            self._remote_harness_state_dir = _REMOTE_HARNESS_STATE_DIR
        return None

    def _apply_telemetry_to_context(self, context: AgentContext, log_text: str, rc_override: int | None = None) -> dict[str, Any]:
        tel = parse_trial_telemetry(log_text)
        if rc_override is not None:
            tel["exit_code"] = rc_override
        tel["rlm"] = bool(self.options.rlm)
        tel["rlm_verify"] = normalize_rlm_verify(self.options.rlm_verify) if self.options.rlm else "off"
        tel["harness_ro"] = bool(self.options.harness_ro)
        tel["harness_state_loaded"] = bool(self._remote_harness_state_dir)
        if tel["total_tokens"] > 0:
            context.n_input_tokens = tel["total_tokens"]
            context.n_output_tokens = 0
        context.metadata = tel
        return tel

    async def run(  # type: ignore[override]
        self,
        instruction: str,
        environment: BaseEnvironment | None = None,
        context: AgentContext | None = None,
    ) -> Any:
        """Execute ZaiQ headlessly inside the Harbor sandbox (or standalone unit-test shim)."""
        if environment is None:
            # Backwards-compatible standalone test double path.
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

        rendered = self.render_instruction(instruction)
        log_path = self.environment_logs_dir / _LOG_FILENAME
        rc_path = self.environment_logs_dir / _RC_FILENAME
        store_dir = self._effective_store_dir(use_env_logs=True)
        cmd = self.build_run_command(
            rendered,
            include_inline_env=False,
            log_path=str(log_path),
            rc_path=str(rc_path),
            store_dir=store_dir,
            tolerate_goal_stop_codes=True,
        )
        res = await self.exec_as_agent(
            environment,
            command=cmd,
            env=self.build_env(),
        )
        if context is not None:
            host_log = self.logs_dir / _LOG_FILENAME
            host_rc = self.logs_dir / _RC_FILENAME
            log_text = ""
            if host_log.is_file():
                try:
                    log_text = host_log.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    log_text = ""
            if not log_text:
                log_text = f"{getattr(res, 'stdout', '') or ''}\n{getattr(res, 'stderr', '') or ''}"
            rc_val: int | None = None
            if host_rc.is_file():
                try:
                    rc_val = int(host_rc.read_text(encoding="utf-8").strip())
                except (OSError, ValueError):
                    rc_val = None
            self._apply_telemetry_to_context(context, log_text, rc_override=rc_val)
        return None

    def populate_context_post_run(self, context: AgentContext) -> None:
        """Backfill AgentContext from synced /logs/agent/zaiq.log after Harbor trial completion."""
        host_log = self.logs_dir / _LOG_FILENAME
        if not host_log.is_file():
            return
        try:
            log_text = host_log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        rc_val: int | None = None
        host_rc = self.logs_dir / _RC_FILENAME
        if host_rc.is_file():
            try:
                rc_val = int(host_rc.read_text(encoding="utf-8").strip())
            except (OSError, ValueError):
                rc_val = None
        self._apply_telemetry_to_context(context, log_text, rc_override=rc_val)
