"""
Path 2 — Shadow-fork lab: run attack matrix against targets.

Uses Foundry `forge test` / `forge script` with env-injected target + vector batch.
Parallelism = multiple forge processes over vector chunks.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.config import get_settings
from src.killchain.loss import (
    AssetSnap,
    LossVerdict,
    parse_forge_loss_events,
    verdict_from_delta,
)
from src.killchain.matrix import AttackVector, chunked, generate_matrix, matrix_stats

logger = logging.getLogger("killchain.lab")

FOUNDRY = Path.home() / ".foundry" / "bin"
if FOUNDRY.exists():
    os.environ["PATH"] = f"{FOUNDRY}:{os.environ.get('PATH', '')}"


@dataclass
class LabJobResult:
    target: str
    vectors_run: int
    verdicts: list[LossVerdict]
    raw_stdout_tail: str = ""
    elapsed_sec: float = 0.0
    error: str = ""


class LabRunner:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.contracts = self.settings.root / "contracts"
        self.out_dir = self.settings.root / "data" / "lab"
        self.out_dir.mkdir(parents=True, exist_ok=True)

    def build_matrix(
        self,
        fuzz_multiplier: int = 6,
        max_vectors: int | None = 2500,
        include_combos: bool = True,
    ) -> list[AttackVector]:
        vecs = generate_matrix(
            fuzz_multiplier=fuzz_multiplier,
            include_combos=include_combos,
            max_vectors=max_vectors,
        )
        logger.info("matrix %s", matrix_stats(vecs))
        return vecs

    def attack_target(
        self,
        target: str,
        vectors: list[AttackVector] | None = None,
        *,
        fork_block: int = 0,
        parallel: int = 4,
        chunk_size: int = 64,
        match_contract: str = "MatrixHarness",
        fuzz_multiplier: int = 6,
    ) -> LabJobResult:
        vectors = vectors or self.build_matrix()
        t0 = time.time()
        verdicts: list[LossVerdict] = []
        errors: list[str] = []
        tails: list[str] = []

        chunks = list(chunked(vectors, chunk_size))
        # bound parallel forge processes
        workers = max(1, min(parallel, len(chunks)))

        def run_chunk(idx: int, batch: list[AttackVector]) -> tuple[list[LossVerdict], str, str]:
            return self._forge_batch(
                target=target,
                batch=batch,
                batch_id=idx,
                fork_block=fork_block,
                match_contract=match_contract,
                fuzz_multiplier=fuzz_multiplier,
            )

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {
                pool.submit(run_chunk, i, ch): i for i, ch in enumerate(chunks)
            }
            for fut in as_completed(futs):
                try:
                    vs, tail, err = fut.result()
                    verdicts.extend(vs)
                    if tail:
                        tails.append(tail[-2000:])
                    if err:
                        errors.append(err)
                except Exception as exc:  # noqa: BLE001
                    errors.append(str(exc))

        confirmed = [v for v in verdicts if v.confirmed]
        return LabJobResult(
            target=target.lower(),
            vectors_run=len(vectors),
            verdicts=confirmed,  # path-3 cares about confirmed only
            raw_stdout_tail="\n".join(tails)[-5000:],
            elapsed_sec=time.time() - t0,
            error="; ".join(errors)[:500],
        )

    def attack_many(
        self,
        targets: list[str],
        *,
        fuzz_multiplier: int = 6,
        max_vectors: int | None = 2500,
        parallel_targets: int = 2,
        parallel_chunks: int = 4,
        fork_block: int = 0,
    ) -> list[LabJobResult]:
        matrix = self.build_matrix(
            fuzz_multiplier=fuzz_multiplier, max_vectors=max_vectors
        )
        results: list[LabJobResult] = []

        def one(addr: str) -> LabJobResult:
            return self.attack_target(
                addr,
                matrix,
                fork_block=fork_block,
                parallel=parallel_chunks,
                fuzz_multiplier=fuzz_multiplier,
            )

        with ThreadPoolExecutor(max_workers=max(1, parallel_targets)) as pool:
            futs = {pool.submit(one, t): t for t in targets}
            for fut in as_completed(futs):
                results.append(fut.result())
        return results

    def _forge_batch(
        self,
        *,
        target: str,
        batch: list[AttackVector],
        batch_id: int,
        fork_block: int,
        match_contract: str,
        fuzz_multiplier: int = 6,
    ) -> tuple[list[LossVerdict], str, str]:
        """
        Write batch JSON, invoke forge test for MatrixHarness which reads
        TARGET_BOT + VECTOR_BATCH_PATH and emits LOSS_JSON lines.

        MATRIX_FUZZ is passed through so the harness scales its extra
        distinct-value callback probes with the Python --fuzz knob.
        """
        batch_path = self.out_dir / f"batch_{target[:10]}_{batch_id}.json"
        batch_path.write_text(
            json.dumps([v.as_dict() for v in batch], indent=None),
            encoding="utf-8",
        )

        env = os.environ.copy()
        # zero-addr / canary smoke is pure local (CanaryVictim); do not force a live
        # Base fork — forge createSelectFork can fail/hang offline and masks LOSS_JSON.
        is_canary = int(target, 16) == 0 if target else True
        if is_canary:
            env.pop("FORK_URL", None)
            env.pop("BASE_RPC_URL", None)
            env.pop("FORK_BLOCK", None)
        else:
            env["BASE_RPC_URL"] = self.settings.base_http_rpc
            env["FORK_URL"] = self.settings.base_http_rpc
            if fork_block:
                env["FORK_BLOCK"] = str(fork_block)
        env["TARGET_BOT"] = target
        env["VECTOR_BATCH_PATH"] = str(batch_path)
        env["MATRIX_FUZZ"] = str(max(0, fuzz_multiplier))
        env["FOUNDRY_FUZZ_RUNS"] = "1"

        cmd = [
            "forge",
            "test",
            "--match-contract",
            match_contract,
            "--match-test",
            "test_RunMatrixBatch",
            "-vv",
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=self.contracts,
                env=env,
                capture_output=True,
                text=True,
                timeout=420,
            )
        except subprocess.TimeoutExpired:
            return [], "", "forge_timeout"
        except FileNotFoundError:
            return [], "", "forge_not_found"

        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        # Always try parse events even if forge "fails" (we use try/catch in sol)
        events = parse_forge_loss_events(out)
        # Also accept synthetic unit proof when harness falls back to local mock mode
        verdicts: list[LossVerdict] = []
        for ev in events:
            try:
                verdicts.append(self._event_to_verdict(ev, batch))
            except Exception:  # noqa: BLE001
                continue

        err = ""
        if proc.returncode != 0 and not events:
            err = f"forge_rc={proc.returncode}"
        return [v for v in verdicts if v.confirmed], out, err

    def _event_to_verdict(
        self, ev: dict[str, Any], batch: list[AttackVector]
    ) -> LossVerdict:
        bot = (ev.get("bot") or ev.get("target") or "").lower()
        vid = str(ev.get("vid") or ev.get("vector_id") or "")
        name = str(ev.get("name") or ev.get("vector_name") or vid)
        # prefer explicit confirmed flag from harness
        if str(ev.get("confirmed", "")).lower() in ("1", "true", "yes"):
            bot_eth_lost = int(ev.get("bot_eth_lost") or ev.get("bot_eth_lost_wei") or 0)
            atk_gain = int(ev.get("atk_eth_gained") or ev.get("attacker_eth_gained_wei") or 0)
            token_losses = {}
            if ev.get("token") and int(ev.get("bot_token_lost") or 0) > 0:
                token_losses[str(ev["token"]).lower()] = int(ev["bot_token_lost"])
            v = LossVerdict(
                confirmed=True,
                bot=bot,
                vector_id=vid,
                vector_name=name,
                bot_eth_lost_wei=bot_eth_lost,
                attacker_eth_gained_wei=atk_gain,
                token_losses=token_losses,
                token_gains=token_losses,
                notes=str(ev.get("notes") or "harness"),
            )
            return v

        def _i(k: str, default: int = 0) -> int:
            try:
                return int(ev.get(k, default))
            except Exception:
                return default

        bot_before = AssetSnap(eth_wei=_i("bot_eth_before"), tokens={})
        bot_after = AssetSnap(eth_wei=_i("bot_eth_after"), tokens={})
        atk_before = AssetSnap(eth_wei=_i("atk_eth_before"), tokens={})
        atk_after = AssetSnap(eth_wei=_i("atk_eth_after"), tokens={})
        if ev.get("token"):
            t = str(ev["token"]).lower()
            bot_before.tokens[t] = _i("bot_t0")
            bot_after.tokens[t] = _i("bot_t1")
            atk_before.tokens[t] = _i("atk_t0")
            atk_after.tokens[t] = _i("atk_t1")

        # resolve name from batch
        for vec in batch:
            if vec.vid == vid:
                name = vec.name
                break

        return verdict_from_delta(
            bot=bot,
            vector_id=vid,
            vector_name=name,
            bot_before=bot_before,
            bot_after=bot_after,
            attacker_before=atk_before,
            attacker_after=atk_after,
        )

    def run_invariants(
        self,
        fuzz_runs: int = 256,
        match_contract: str = "BotInvariantAnalyzer",
        match_test: str = "invariant",
        fork_block: int = 0,
    ) -> dict[str, Any]:
        """Delegate multi-actor invariant suite through ShadowForkLab."""
        from src.lab.shadow import ShadowForkLab

        lab = ShadowForkLab(settings=self.settings)
        return lab.run_invariants(
            fuzz_runs=fuzz_runs,
            match_contract=match_contract,
            match_test=match_test,
            fork_block=fork_block or None,
        )
