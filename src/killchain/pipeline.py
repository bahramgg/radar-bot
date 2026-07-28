"""
Killchain orchestrator.

Path1 discover → Path2 lab matrix → Path3 one-line confirmed vulns only.
"""

from __future__ import annotations

import logging
import sys
from dataclasses import dataclass, field
from typing import TextIO

from src.db import BotDB
from src.killchain.discover import DEFAULT_DENYLIST, Discoverer, Target
from src.killchain.lab_runner import LabJobResult, LabRunner
from src.killchain.loss import LossVerdict
from src.config import get_settings

logger = logging.getLogger("killchain")


@dataclass
class KillchainResult:
    targets_considered: int = 0
    targets_labbed: int = 0
    vectors_each: int = 0
    confirmed: list[LossVerdict] = field(default_factory=list)
    jobs: list[LabJobResult] = field(default_factory=list)
    invariant_result: dict | None = None


class Killchain:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.db = BotDB(self.settings.db_path)
        self.discoverer = Discoverer(db=self.db)
        self.lab = LabRunner()

    def run(
        self,
        *,
        seeds: list[str] | None = None,
        radar_sec: float = 15.0,
        pending_rounds: int = 20,
        max_targets: int = 10,
        min_eth: float = 0.0,
        contracts_only: bool = True,
        fuzz_multiplier: int = 6,
        max_vectors: int = 2000,
        parallel_targets: int = 2,
        parallel_chunks: int = 4,
        fork_block: int = 0,
        apply_denylist: bool = True,
        out: TextIO | None = None,
        quiet_non_vuln: bool = True,
        canary: bool = False,
        run_invariants: bool = False,
        invariant_runs: int = 256,
    ) -> KillchainResult:
        out = out or sys.stdout
        res = KillchainResult()

        # ---------- PATH 1 ----------
        # --canary is a framework smoke: force sole CanaryVictim via zero-addr
        # (skip live discovery so DB seeds never mask the proved-loss path).
        if canary:
            targets = []
            addrs = ["0x0000000000000000000000000000000000000000"]
            res.targets_considered = 1
        else:
            # Explicit seeds + no live discovery => seed-only lab (DB must not override).
            if seeds and radar_sec <= 0 and pending_rounds <= 0:
                targets = self.discoverer.from_seeds(seeds)
            else:
                targets = self.discoverer.collect(
                    radar_sec=radar_sec,
                    pending_rounds=pending_rounds,
                    seeds=seeds,
                    db_limit=500,
                    min_eth=min_eth,
                    contracts_only=contracts_only,
                )
            if apply_denylist:
                targets = [t for t in targets if t.address not in DEFAULT_DENYLIST]
            targets = targets[:max_targets]
            res.targets_considered = len(targets)
            if not targets:
                if not quiet_non_vuln:
                    print("NO_TARGETS", file=out)
                if run_invariants:
                    res.invariant_result = self.lab.run_invariants(
                        fuzz_runs=invariant_runs,
                        fork_block=fork_block,
                    )
                return res
            addrs = [t.address for t in targets]

        # ---------- PATH 2 ----------
        jobs = self.lab.attack_many(
            addrs,
            fuzz_multiplier=fuzz_multiplier,
            max_vectors=max_vectors,
            parallel_targets=parallel_targets,
            parallel_chunks=parallel_chunks,
            fork_block=fork_block,
        )
        res.jobs = jobs
        res.targets_labbed = len(jobs)
        if jobs:
            res.vectors_each = jobs[0].vectors_run

        # ---------- PATH 3 ----------
        for job in jobs:
            for v in job.verdicts:
                if v.confirmed:
                    res.confirmed.append(v)
                    print(v.one_liner(), file=out, flush=True)

        # ---------- OPTIONAL: multi-actor invariant suite ----------
        if run_invariants:
            inv = self.lab.run_invariants(
                fuzz_runs=invariant_runs,
                fork_block=fork_block,
            )
            res.invariant_result = inv
            if not quiet_non_vuln:
                passed = inv.get("invariants_passed") or []
                failed = inv.get("invariants_failed") or []
                print(
                    f"INVARIANT passed={len(passed)} failed={len(failed)} "
                    f"rc={inv.get('returncode')}",
                    file=out,
                    flush=True,
                )
                for name in failed:
                    print(f"INVARIANT_FAIL {name}", file=out, flush=True)

        return res
