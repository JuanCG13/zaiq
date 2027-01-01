"""Unit tests for the ZaiQ Harbor BaseInstalledAgent adapter."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from zaiq_agent import (
    ZaiqAgent,
    ZaiqAgentOptions,
    parse_trial_telemetry,
    render_install_template,
)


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

        # B8-R2-1: Execute the real POSIX `case` guard from install_zaiq.sh.j2 under /bin/sh (dash/ash)!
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
            self.assertIn("--rlm", cmd)
            self.assertIn("--rlm-verify", cmd)
            self.assertIn(" -- ", cmd)
            # Round-trip through real /bin/sh verifying exact argv[-1] AND exit code preservation!
            safe_probe = cmd.replace(
                "/usr/local/bin/zaiq",
                "python3 -c 'import sys; assert sys.argv[-2] == \"--\"; print(sys.argv[-1], end=\"\")'",
            )
            proc = subprocess.run(["sh", "-c", safe_probe], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(proc.stdout, hostile)

    def test_rejects_invalid_api_key_env_lhs_injection(self) -> None:
        for bad_env in ["$(id)", "FOO;id", "STRATA_API_KEY\n", "FOO\nBAR", "1BAD"]:
            with self.assertRaises(ValueError):
                ZaiqAgent(ZaiqAgentOptions(api_key_env=bad_env)).build_run_command("hello")

    def test_model_prefix_stripping_and_no_rlm_ablation(self) -> None:
        agent = ZaiqAgent(
            ZaiqAgentOptions(rlm=False, harness_ro=False),
            model_name="strata/qwen4-fable5-strata",
        )
        cmd = agent.build_run_command("Solve task")
        self.assertIn("qwen4-fable5-strata", cmd)
        self.assertNotIn("strata/qwen4-fable5-strata", cmd)
        self.assertNotIn("--rlm", cmd)
        self.assertNotIn("ZAIQ_HARNESS_RO=1", cmd)

    def test_run_exec_env_isolation_and_telemetry_parser(self) -> None:
        sample_log = (
            "[zaiq goal] --- iter 1 (tok=14200) ---\n"
            "tool rlm_exec ok\n"
            "[SUBAGENT BATCH: 2/2 succeeded]\n"
            "[zaiq goal] RLM verifier FAILED; continuing loop\n"
            "[zaiq goal] --- iter 2 (tok=28900) ---\n"
            "tool rlm_exec ok\n"
            "[GOAL DONE] All tests pass\n"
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
            self.assertEqual(tel["iters"], 2)
            self.assertEqual(tel["total_tokens"], 28900)
            self.assertEqual(tel["verify_rejects"], 1)
            self.assertEqual(tel["rlm_cells"], 2)
            self.assertEqual(tel["spawns"], 1)
        finally:
            if old is None:
                os.environ.pop("STRATA_API_KEY", None)
            else:
                os.environ["STRATA_API_KEY"] = old

        parsed_blk = parse_trial_telemetry("[GOAL BLOCKED] missing binary")
        self.assertTrue(parsed_blk["goal_blocked"])
        self.assertEqual(parsed_blk["summary"], "missing binary")


if __name__ == "__main__":
    unittest.main()
