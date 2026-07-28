"""Shadow Fork lab — spawn Anvil fork + drive Foundry PoC tests."""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from src.config import Settings, get_settings

logger = logging.getLogger("lab.shadow")

FOUNDRY_BIN = Path.home() / ".foundry" / "bin"
ENV_PATH = os.environ.get("PATH", "")
if str(FOUNDRY_BIN) not in ENV_PATH:
    os.environ["PATH"] = f"{FOUNDRY_BIN}:{ENV_PATH}"


@dataclass
class ForkSession:
    pid: int
    port: int
    fork_block: int
    rpc_url: str
    process: subprocess.Popen

    def stop(self) -> None:
        if self.process.poll() is None:
            try:
                self.process.send_signal(signal.SIGTERM)
                self.process.wait(timeout=8)
            except Exception:  # noqa: BLE001
                self.process.kill()
        logger.info("Anvil stopped (pid=%s)", self.pid)


class ShadowForkLab:
    """
    Manages `anvil --fork-url` sessions and Foundry test execution against
    forked Base state at a precise block (bot sighting block).
    """

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.contracts_dir = self.settings.root / "contracts"
        self._session: ForkSession | None = None

    @property
    def session(self) -> ForkSession | None:
        return self._session

    def start_fork(
        self,
        fork_block: int | None = None,
        port: int | None = None,
        block_time: int = 2,
        extra_args: list[str] | None = None,
    ) -> ForkSession:
        if self._session and self._session.process.poll() is None:
            logger.info("Reusing existing Anvil on port %s", self._session.port)
            return self._session

        port = port or self.settings.anvil_port
        fork_block = fork_block or self.settings.fork_block or 0
        cmd = [
            "anvil",
            "--fork-url",
            self.settings.base_http_rpc,
            "--port",
            str(port),
            "--block-time",
            str(block_time),
            "--silent",
        ]
        if fork_block > 0:
            cmd.extend(["--fork-block-number", str(fork_block)])
        if extra_args:
            cmd.extend(extra_args)

        logger.info("Starting Anvil: %s", " ".join(cmd))
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        # wait until RPC responds
        rpc = f"http://127.0.0.1:{port}"
        deadline = time.time() + 45
        import urllib.request

        while time.time() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read() if proc.stdout else ""
                raise RuntimeError(f"Anvil exited early: {out}")
            try:
                req = urllib.request.Request(
                    rpc,
                    data=b'{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=2) as resp:
                    if resp.status == 200:
                        break
            except Exception:  # noqa: BLE001
                time.sleep(0.4)
        else:
            proc.kill()
            raise TimeoutError("Anvil did not become ready in time")

        self._session = ForkSession(
            pid=proc.pid,
            port=port,
            fork_block=fork_block,
            rpc_url=rpc,
            process=proc,
        )
        logger.info(
            "Anvil ready pid=%s port=%s fork_block=%s",
            proc.pid,
            port,
            fork_block or "latest",
        )
        return self._session

    def stop_fork(self) -> None:
        if self._session:
            self._session.stop()
            self._session = None

    def run_forge_tests(
        self,
        match_contract: str | None = None,
        match_test: str | None = None,
        fork_block: int | None = None,
        extra_env: dict[str, str] | None = None,
        use_live_fork_url: bool = True,
    ) -> dict[str, Any]:
        """
        Run Foundry tests. By default forge does its own fork via rpc_url in test,
        or we point FORK_URL at the local Anvil if started.
        """
        env = os.environ.copy()
        env["BASE_RPC_URL"] = self.settings.base_http_rpc
        if use_live_fork_url and self._session:
            env["FORK_URL"] = self._session.rpc_url
        else:
            env["FORK_URL"] = self.settings.base_http_rpc
        if fork_block:
            env["FORK_BLOCK"] = str(fork_block)
        elif self._session and self._session.fork_block:
            env["FORK_BLOCK"] = str(self._session.fork_block)
        if extra_env:
            env.update(extra_env)

        cmd = ["forge", "test", "-vvv"]
        if match_contract:
            cmd.extend(["--match-contract", match_contract])
        if match_test:
            cmd.extend(["--match-test", match_test])

        logger.info("Running: %s (cwd=%s)", " ".join(cmd), self.contracts_dir)
        proc = subprocess.run(
            cmd,
            cwd=self.contracts_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        return {
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "cmd": cmd,
            "passed": proc.returncode == 0,
        }

    def run_invariants(
        self,
        fuzz_runs: int = 256,
        match_contract: str = "BotInvariantAnalyzer",
        match_test: str = "invariant",
        fork_block: int | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """
        Run Foundry invariant fuzz tests for the multi-actor invariant suite.

        Executes `forge test --match-contract BotInvariantAnalyzer --match-test invariant`
        with configurable fuzz-run depth.  Returns a structured result dict including
        parsed pass/fail counts and individual invariant names.
        """
        env = os.environ.copy()
        env["BASE_RPC_URL"] = self.settings.base_http_rpc
        # Invariants run against local SimBot by default. Only fork when Anvil is up
        # or FORK_LIVE=1 — forcing live Base RPC floods free-tier Alchemy (HTTP 429).
        if self._session:
            env["FORK_URL"] = self._session.rpc_url
            if self._session.fork_block:
                env["FORK_BLOCK"] = str(self._session.fork_block)
        elif os.getenv("FORK_LIVE", "").strip() in ("1", "true", "yes"):
            env["FORK_URL"] = self.settings.base_http_rpc
        else:
            env.pop("FORK_URL", None)
            env.pop("FORK_BLOCK", None)
        if fork_block:
            env["FORK_BLOCK"] = str(fork_block)
            if "FORK_URL" not in env:
                env["FORK_URL"] = self.settings.base_http_rpc
        if extra_env:
            env.update(extra_env)

        cmd = [
            "forge",
            "test",
            "-vv",
            "--match-contract",
            match_contract,
            "--match-test",
            match_test,
            "--fuzz-runs",
            str(fuzz_runs),
        ]

        logger.info("Running invariants: %s (cwd=%s)", " ".join(cmd), self.contracts_dir)
        proc = subprocess.run(
            cmd,
            cwd=self.contracts_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
        )

        stdout = proc.stdout
        stderr = proc.stderr

        # Parse pass/fail lines like "[PASS] invariant_solvency()" or "[FAIL] ..."
        import re

        passed_invariants: list[str] = []
        failed_invariants: list[str] = []
        for m in re.finditer(r"\[(PASS|FAIL)\]\s+(invariant_\w+)", stdout):
            name = m.group(2)
            if m.group(1) == "PASS":
                passed_invariants.append(name)
            else:
                failed_invariants.append(name)

        # Also parse smoke tests if run without match-test filter
        passed_smoke: list[str] = []
        failed_smoke: list[str] = []
        for m in re.finditer(r"\[(PASS|FAIL)\]\s+(test_\w+)", stdout):
            name = m.group(2)
            if m.group(1) == "PASS":
                passed_smoke.append(name)
            else:
                failed_smoke.append(name)

        return {
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "cmd": cmd,
            "passed": proc.returncode == 0,
            "invariants_passed": passed_invariants,
            "invariants_failed": failed_invariants,
            "smoke_passed": passed_smoke,
            "smoke_failed": failed_smoke,
            "fuzz_runs": fuzz_runs,
        }

    def impersonate_and_call_script(
        self,
        target: str,
        calldata: str,
        from_addr: str | None = None,
        value_wei: int = 0,
    ) -> dict[str, Any]:
        """
        Use cast on local anvil: impersonate account and send raw call.
        Useful for quick phantom-approval / callback probes.
        """
        if not self._session:
            raise RuntimeError("Start fork first")
        rpc = self._session.rpc_url
        steps: list[str] = []

        def run(cmd: list[str]) -> str:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            steps.append(f"$ {' '.join(cmd)}\n{p.stdout}{p.stderr}")
            if p.returncode != 0:
                raise RuntimeError(f"cast failed: {p.stderr or p.stdout}")
            return p.stdout.strip()

        if from_addr:
            run(["cast", "rpc", "anvil_impersonateAccount", from_addr, "--rpc-url", rpc])
            sender = from_addr
        else:
            # default anvil account 0
            sender = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

        tx_cmd = [
            "cast",
            "send",
            target,
            calldata,
            "--from",
            sender,
            "--rpc-url",
            rpc,
            "--unlocked",
            "--gas-limit",
            "3000000",
        ]
        if value_wei:
            tx_cmd.extend(["--value", str(value_wei)])
        out = run(tx_cmd)
        return {"output": out, "log": "\n".join(steps)}
