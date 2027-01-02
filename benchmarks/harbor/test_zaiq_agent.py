"""Unit tests for the ZaiQ Harbor 0.32+ BaseInstalledAgent adapter and docker0 Strata relay."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from strata_docker_relay import (
    run_relay,
    validate_bind_host,
    validate_upstream_host,
)
from zaiq_agent import (
    _HAS_HARBOR,
    AgentContext,
    ZaiqAgent,
    ZaiqAgentOptions,
    parse_trial_telemetry,
    render_install_template,
)


class FakeExecResult:
    def __init__(self, return_code: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.return_code = return_code
        self.stdout = stdout
        self.stderr = stderr


class FakeHarborEnv:
    """In-memory mock matching Harbor 0.32 BaseEnvironment methods used by ZaiqAgent."""

    def __init__(self, logs_dir: Path) -> None:
        self.logs_dir = logs_dir
        self.default_user = None
        self.uploaded_files: list[tuple[str, str]] = []
        self.uploaded_dirs: list[tuple[str, str]] = []
        self.exec_calls: list[tuple[str, str | int | None, dict[str, str] | None]] = []
        self.next_stdout = ""
        self.next_rc = 0

    async def upload_file(self, source_path: Path | str, target_path: str) -> None:
        self.uploaded_files.append((str(source_path), str(target_path)))

    async def upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
        self.uploaded_dirs.append((str(source_dir), str(target_dir)))

    async def exec(
        self,
        command: str,
        user: str | int | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        timeout_sec: int | None = None,
    ) -> FakeExecResult:
        self.exec_calls.append((command, user, dict(env) if env else None))
        return FakeExecResult(return_code=self.next_rc, stdout=self.next_stdout, stderr="")


class TestZaiqHarborAdapter(unittest.TestCase):
    def test_install_template_posix_syntax_and_sha256_guard(self) -> None:
        for ver, local_bin in [("latest", ""), ("v1.12.0", ""), ("1.12.0", ""), ("latest", "/mnt/zaiq")]:
            script = render_install_template(zaiq_version=ver, local_bin_path=local_bin)
            self.assertIn("SHA256SUMS.txt", script)
            self.assertIn("SHA-256 mismatch", script)
            self.assertIn("--tlsv1.2", script)
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=True) as fh:
                fh.write(script)
                fh.flush()
                proc = subprocess.run(["sh", "-n", fh.name], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, msg=f"sh -n failed: {proc.stderr}")

        tmpl = (Path(__file__).resolve().parent / "install_zaiq.sh.j2").read_text(encoding="utf-8")
        lines = tmpl.splitlines()
        start = next(i for i, l in enumerate(lines) if l.startswith('if [ -n "$REQ_VER" ]'))
        end = next(i for i in range(start, len(lines)) if lines[i].strip() == "fi")
        guard_snippet = "\n".join(lines[start : end + 1]) + '\nprintf "%s" "$DL_BASE"\n'

        for valid_ver, expect_suffix in [
            ("v1.12.0", "/download/v1.12.0"),
            ("1.12.0", "/download/v1.12.0"),
            ("v2.0.0-rc.1+musl", "/download/v2.0.0-rc.1+musl"),
            ("latest", "/latest/download"),
        ]:
            proc = subprocess.run(
                ["sh", "-eu", "-c", 'RELEASE_BASE="https://example.test/releases"\nREQ_VER="$1"\n' + guard_snippet, "_", valid_ver],
                capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=f"POSIX guard rejected valid version {valid_ver!r}: {proc.stderr}")
            self.assertTrue(proc.stdout.endswith(expect_suffix), msg=f"unexpected DL_BASE={proc.stdout!r}")

        for bad_ver in ["v1.12.0;id", "v1.12.0/../evil", "$(id)", "v1.12.0\nid", "v1.12.0 evil"]:
            proc = subprocess.run(
                ["sh", "-eu", "-c", 'RELEASE_BASE="https://example.test/releases"\nREQ_VER="$1"\n' + guard_snippet, "_", bad_ver],
                capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"POSIX guard accepted hostile version {bad_ver!r}")

    def test_install_template_rejects_shell_and_path_injection(self) -> None:
        for bad_ver in ['v1.12.0"; id #', "$(id)", "v1.12.0/../evil", "v1.12.0\nid", "v1.12.0\n"]:
            with self.assertRaises(ValueError):
                render_install_template(zaiq_version=bad_ver)
            with self.assertRaises(ValueError):
                ZaiqAgentOptions(zaiq_version=bad_ver)
        for bad_bin in ["/mnt/zaiq'; id #", "/mnt/$(id)", "/mnt/a\nb", "/mnt/zaiq\n"]:
            with self.assertRaises(ValueError):
                render_install_template(local_bin_path=bad_bin)
            with self.assertRaises(ValueError):
                ZaiqAgentOptions(local_bin_path=bad_bin)
            with self.assertRaises(ValueError):
                ZaiqAgentOptions(harness_state_dir=bad_bin)

    def test_hostile_and_leading_dash_instructions_are_safely_quoted(self) -> None:
        for hostile in [
            "Fix `rm -rf /` && $(touch /tmp/pwned) 'single' \"double\"\nline2; echo $HOME",
            "- Fix failing tests\n- Update docs",
            "--no-rlm-verify",
        ]:
            agent = ZaiqAgent(
                ZaiqAgentOptions(
                    provider="custom",
                    api_base="http://127.0.0.1:8004/v1/chat/completions",
                    model="qwen4-fable5-strata",
                    api_key_env="STRATA_API_KEY",
                    rlm=True,
                    rlm_verify=True,
                    harness_ro=True,
                )
            )
            cmd = agent.build_run_command(hostile)
            self.assertIn("ZAIQ_HARNESS_RO=1", cmd)
            self.assertIn("--harness-ro", cmd)
            self.assertIn("--rlm", cmd)
            self.assertIn("--rlm-verify", cmd)
            self.assertIn(" -- ", cmd)
            safe_probe = cmd.replace(
                "/usr/local/bin/zaiq",
                "python3 -c 'import sys; assert sys.argv[-2] == \"--\"; print(sys.argv[-1], end=\"\")'",
            )
            proc = subprocess.run(["sh", "-c", safe_probe], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(proc.stdout, hostile)

    def test_tolerate_goal_stop_codes_vs_fatal_errors(self) -> None:
        agent = ZaiqAgent(ZaiqAgentOptions(rlm=True, harness_ro=True))
        with tempfile.TemporaryDirectory() as td:
            log_p = f"{td}/zaiq.log"
            rc_p = f"{td}/zaiq.rc"
            for fake_rc, expect_shell_rc in [(0, 0), (2, 0), (3, 0), (4, 0), (1, 1), (127, 127)]:
                cmd = agent.build_run_command(
                    "Solve",
                    include_inline_env=False,
                    log_path=log_p,
                    rc_path=rc_p,
                    tolerate_goal_stop_codes=True,
                ).replace("/usr/local/bin/zaiq", f"python3 -c 'import sys; sys.exit({fake_rc})'")
                proc = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
                self.assertEqual(proc.returncode, expect_shell_rc, msg=f"fake_rc={fake_rc}")
                self.assertEqual(Path(rc_p).read_text(encoding="utf-8").strip(), str(fake_rc))

    def test_rejects_invalid_api_key_env_lhs_injection(self) -> None:
        for bad_env in ["$(id)", "FOO;id", "STRATA_API_KEY\n", "FOO\nBAR", "1BAD"]:
            with self.assertRaises(ValueError):
                ZaiqAgent(ZaiqAgentOptions(api_key_env=bad_env)).build_run_command("hello")

    def test_model_prefix_stripping_and_no_rlm_ablation(self) -> None:
        agent = ZaiqAgent(
            ZaiqAgentOptions(rlm=False, harness_ro=False, max_wall_sec=450),
            model_name="strata/qwen4-fable5-strata",
        )
        cmd = agent.build_run_command("Solve task")
        self.assertIn("qwen4-fable5-strata", cmd)
        self.assertNotIn("strata/qwen4-fable5-strata", cmd)
        self.assertNotIn("--rlm", cmd)
        self.assertNotIn("--harness-ro", cmd)
        self.assertNotIn("ZAIQ_HARNESS_RO=1", cmd)
        self.assertIn("--max-wall 450", cmd)

        auto_agent = ZaiqAgent(ZaiqAgentOptions(rlm=True, rlm_verify="auto"))
        auto_cmd = auto_agent.build_run_command("Fast shell task")
        self.assertIn("--rlm-verify=auto", auto_cmd)
        with self.assertRaises(ValueError):
            ZaiqAgent(ZaiqAgentOptions(rlm=True, rlm_verify="bogus"))
        auto_tel = parse_trial_telemetry(
            "[zaiq goal] RLM verifier auto-skipped (fast deterministic task: steps=3 mut=2 rlm=0)\n"
            "[GOAL DONE] ok\n"
            "[zaiq goal] finish rc=0 iters=1 (tok=4200)\n"
        )
        self.assertEqual(auto_tel["verify_auto_skips"], 1)

    @unittest.skipUnless(_HAS_HARBOR, "requires Harbor 0.32+ runtime")
    def test_harbor_032_install_configure_run_and_frozen_harness_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td) / "logs"
            logs_dir.mkdir()
            fake_bin = Path(td) / "zaiq-musl"
            fake_bin.write_bytes(b"#!/bin/sh\necho zaiq v1.12.0\n")
            fake_bin.chmod(0o755)
            h_state = Path(td) / "harness_state"
            (h_state / "playbooks").mkdir(parents=True)
            (h_state / "playbooks" / "demo.md").write_text("---\ntitle: demo\n---\nrule\n", encoding="utf-8")

            agent = ZaiqAgent(
                logs_dir,
                model_name="strata/qwen4-fable5-strata",
                extra_env={"STRATA_API_KEY": "secret-harbor-key"},
                local_bin_path=str(fake_bin),
                harness_state_dir=str(h_state),
                api_base="http://172.17.0.1:18084/v1/chat/completions",
                rlm=True,
                rlm_verify=True,
                harness_ro=True,
            )
            env = FakeHarborEnv(logs_dir)
            sample_log = (
                "[zaiq goal] --- iter 1 (tok=14200) ---\n"
                "tool rlm_exec ok\n"
                "[zaiq goal] RLM verifier FAILED; continuing loop\n"
                "[zaiq goal] --- iter 2 (tok=28900) ---\n"
                "[GOAL DONE] All tests pass\n"
                "[zaiq goal] finish rc=0 iters=2 (tok=31400)\n"
            )
            env.next_stdout = sample_log

            if hasattr(agent, "exec_as_root"):
                async def _scenario() -> AgentContext:
                    await agent.install(env)  # type: ignore[arg-type]
                    await agent.configure(env)  # type: ignore[arg-type]
                    ctx = AgentContext()
                    await agent.run("Fix bug", env, ctx)  # type: ignore[arg-type]
                    return ctx

                ctx = asyncio.run(_scenario())
                # Verify binary uploaded directly without curl
                self.assertIn((str(fake_bin), "/usr/local/bin/zaiq"), env.uploaded_files)
                # Verify frozen H* directory uploaded and chmod a-w locked
                self.assertIn((str(h_state), "/tmp/zaiq_harness_state"), env.uploaded_dirs)
                self.assertTrue(
                    any("chmod -R a-w,a+rX /tmp/zaiq_harness_state" in c[0] and c[1] == "root" for c in env.exec_calls)
                )
                # Verify run() passed ZAIQ_HARNESS_RO=1, ZAIQ_HARNESS_STATE, and STRATA_API_KEY out-of-band
                run_call = env.exec_calls[-1]
                self.assertNotIn("secret-harbor-key", run_call[0])
                self.assertIsNotNone(run_call[2])
                assert run_call[2] is not None
                self.assertEqual(run_call[2].get("STRATA_API_KEY"), "secret-harbor-key")
                self.assertEqual(run_call[2].get("ZAIQ_HARNESS_RO"), "1")
                self.assertEqual(run_call[2].get("ZAIQ_HARNESS_STATE"), "/tmp/zaiq_harness_state")
                self.assertEqual(ctx.n_input_tokens, 31400)
                assert ctx.metadata is not None
                self.assertTrue(ctx.metadata["goal_done"])
                self.assertTrue(ctx.metadata["harness_state_loaded"])
                self.assertEqual(ctx.metadata["iters"], 2)
                self.assertEqual(ctx.metadata["verify_rejects"], 1)

                # Reject top-level AND nested symlinks inside harness_state_dir loudly!
                sym_state = Path(td) / "sym_state"
                sym_state.symlink_to(h_state)
                bad_agent = ZaiqAgent(logs_dir, harness_state_dir=str(sym_state))
                with self.assertRaises(ValueError):
                    asyncio.run(bad_agent.configure(env))  # type: ignore[arg-type]

                nested_state = Path(td) / "nested_sym_state"
                (nested_state / "playbooks").mkdir(parents=True)
                (nested_state / "playbooks" / "evil.md").symlink_to("/etc/hosts")
                bad_nested = ZaiqAgent(logs_dir, harness_state_dir=str(nested_state))
                with self.assertRaises(ValueError):
                    asyncio.run(bad_nested.configure(env))  # type: ignore[arg-type]

    def test_run_exec_env_isolation_and_telemetry_parser(self) -> None:
        sample_log = (
            "[zaiq goal] --- iter 1 (tok=14200) ---\n"
            "tool rlm_exec ok\n"
            "[SUBAGENT BATCH: 2/2 succeeded]\n"
            "[zaiq goal] RLM verifier FAILED; continuing loop\n"
            "[zaiq goal] --- iter 2 (tok=28900) ---\n"
            "tool rlm_exec ok\n"
            "[GOAL DONE] All tests pass\n"
            "[zaiq goal] finish rc=0 iters=2 (tok=29500)\n"
        )

        class EnvAwareMockAgent(ZaiqAgent):
            def __init__(self) -> None:
                super().__init__(ZaiqAgentOptions(rlm=True, rlm_verify=True))
                self.seen_cmd = ""
                self.seen_env: dict[str, str] = {}

            async def _exec(self, command: str, env: dict[str, str] | None = None):  # type: ignore[override]
                self.seen_cmd = command
                self.seen_env = dict(env or {})
                return sample_log

        old = os.environ.get("STRATA_API_KEY")
        os.environ["STRATA_API_KEY"] = "secret-test-token"
        try:
            ag = EnvAwareMockAgent()
            tel = asyncio.run(ag.run("Implement parser"))
            self.assertNotIn("secret-test-token", ag.seen_cmd)
            self.assertEqual(ag.seen_env.get("STRATA_API_KEY"), "secret-test-token")
            self.assertTrue(tel["goal_done"])
            self.assertEqual(tel["exit_code"], 0)
            self.assertEqual(tel["iters"], 2)
            self.assertEqual(tel["total_tokens"], 29500)
            self.assertEqual(tel["verify_rejects"], 1)
            self.assertEqual(tel["rlm_cells"], 2)
            self.assertEqual(tel["spawns"], 1)
        finally:
            if old is None:
                os.environ.pop("STRATA_API_KEY", None)
            else:
                os.environ["STRATA_API_KEY"] = old

        parsed_blk = parse_trial_telemetry("[GOAL BLOCKED] missing binary\n[zaiq goal] finish rc=2 iters=1 (tok=900)\n")
        self.assertTrue(parsed_blk["goal_blocked"])
        self.assertEqual(parsed_blk["exit_code"], 2)
        self.assertEqual(parsed_blk["total_tokens"], 900)
        self.assertEqual(parsed_blk["summary"], "missing binary")

    def test_docker_relay_bind_and_upstream_guards(self) -> None:
        self.assertEqual(validate_bind_host("172.17.0.1"), "172.17.0.1")
        self.assertEqual(validate_bind_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_bind_host("::1"), "::1")
        self.assertEqual(
            validate_bind_host("10.89.0.1", allowed_bridge_ips={"10.89.0.1"}),
            "10.89.0.1",
        )
        for bad_bind in [
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "::ffff:8.8.8.8",
            "::ffff:127.0.0.1",
            "ff02::1",
            "fe80::1",
            "192.168.1.50",
            "10.0.0.5",
            "8.8.8.8",
            "1.1.1.1",
        ]:
            with self.assertRaises(ValueError, msg=f"should reject bind {bad_bind}"):
                validate_bind_host(bad_bind)
        self.assertEqual(validate_upstream_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_upstream_host("::1"), "::1")
        for bad_up in ["0.0.0.0", "::ffff:127.0.0.1", "172.17.0.1", "169.254.169.254", "8.8.8.8"]:
            with self.assertRaises(ValueError, msg=f"should reject upstream {bad_up}"):
                validate_upstream_host(bad_up)

    def test_docker_relay_live_bearer_and_clean_stop_with_keepalive(self) -> None:
        async def _scenario() -> None:
            seen_headers: list[bytes] = []

            async def upstream_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                try:
                    req = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=2.0)
                    seen_headers.append(req)
                    w.write(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK"
                    )
                    await w.drain()
                    # Hold keep-alive open until client/relay closes on shutdown.
                    await asyncio.sleep(30.0)
                except (asyncio.CancelledError, asyncio.TimeoutError, OSError):
                    pass
                finally:
                    w.close()

            up_srv = await asyncio.start_server(upstream_handler, "127.0.0.1", 0)
            up_port = int(up_srv.sockets[0].getsockname()[1])
            relay_port_box: list[int] = []
            relay_ready = asyncio.Event()
            stop_ev = asyncio.Event()

            def _on_port(p: int) -> None:
                relay_port_box.append(p)
                relay_ready.set()

            with tempfile.TemporaryDirectory() as td:
                pid_p = Path(td) / "relay.pid"
                relay_task = asyncio.create_task(
                    run_relay(
                        "127.0.0.1",
                        0,
                        "127.0.0.1",
                        up_port,
                        idle_timeout=5.0,
                        pidfile=str(pid_p),
                        stop_event=stop_ev,
                        ready_port_cb=_on_port,
                    )
                )
                try:
                    await asyncio.wait_for(relay_ready.wait(), timeout=2.0)
                    self.assertTrue(pid_p.is_file())
                    cr, cw = await asyncio.open_connection("127.0.0.1", relay_port_box[0])
                    cw.write(
                        b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer top-secret\r\n\r\n"
                    )
                    await cw.drain()
                    resp = await asyncio.wait_for(cr.read(256), timeout=2.0)
                    self.assertIn(b"200 OK", resp)
                    self.assertTrue(any(b"Authorization: Bearer top-secret" in h for h in seen_headers))
                    # Trigger relay shutdown while keep-alive socket is still open: must NOT hang!
                    stop_ev.set()
                    await asyncio.wait_for(relay_task, timeout=3.0)
                    self.assertFalse(pid_p.exists())
                    cw.close()
                finally:
                    stop_ev.set()
                    if not relay_task.done():
                        relay_task.cancel()
                    up_srv.close()

        asyncio.run(_scenario())


if __name__ == "__main__":
    unittest.main()
