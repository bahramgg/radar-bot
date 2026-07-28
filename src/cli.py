#!/usr/bin/env python3
"""Bot Radar CLI — mempool · score · phantom · trace · forge · report."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
from pathlib import Path

# project root on path
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table

from src.analysis.phantom import PhantomApprovalScanner
from src.analysis.tracer import HistoricalTracer
from src.config import get_settings
from src.db import BotDB
from src.lab.shadow import ShadowForkLab
from src.radar.mempool import MempoolRadar
from src.report.generator import ReportGenerator
from src.scoring.elastic import ElasticScorer

console = Console()


def setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, rich_tracebacks=True)],
    )


def cmd_radar(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = BotDB(settings.db_path)

    async def _on(c: dict) -> None:
        score = c.get("elastic_score", 0)
        style = "bold red" if score >= settings.score_threshold else "yellow"
        console.print(
            f"[{style}]bot={c['address'][:12]}… score={score:.1f} "
            f"prio={c.get('priority_gwei', 0):.4f}gwei sel={c.get('selector')} "
            f"tags={','.join(c.get('tags') or [])}[/{style}]"
        )

    async def _run() -> dict:
        radar = MempoolRadar(settings=settings, db=db, on_candidate=_on)
        return await radar.run(duration_sec=args.duration)

    console.print(
        f"[bold cyan]Mempool Radar[/] duration={args.duration}s "
        f"rpc={settings.base_http_rpc}"
    )
    stats = asyncio.run(_run())
    console.print(f"[green]Done[/] {stats}")
    _print_top(db, settings.score_threshold)
    return 0


def _parse_bytecode_arg(raw: str, fill_len: int) -> bytes:
    """Parse a --bytecode hex string, tolerating 0x prefix / odd length."""
    if not raw:
        return b"\x00" * fill_len
    h = raw[2:] if raw.lower().startswith("0x") else raw
    if len(h) % 2:  # pad odd-length hex so bytes.fromhex never raises
        h = "0" + h
    try:
        return bytes.fromhex(h)
    except ValueError as exc:
        raise SystemExit(f"invalid --bytecode hex: {exc}")


def cmd_score(args: argparse.Namespace) -> int:
    scorer = ElasticScorer()
    bd = scorer.score(
        balance_eth=args.balance,
        tx_volume_eth_24h=args.volume,
        tx_count_24h=args.txs,
        bytecode=_parse_bytecode_arg(args.bytecode, args.bytecode_len),
        open_approvals=args.approvals,
        avg_priority_gwei=args.priority,
        coinbase_bribe_ratio=args.bribe_ratio,
        chained_calls=args.chained,
        selector_diversity=args.selectors,
        contract_age_days=args.age_days,
        external_oracle_calls=args.oracles,
    )
    console.print_json(json.dumps(bd.as_dict(), indent=2))
    return 0


def cmd_phantom(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = BotDB(settings.db_path)
    scanner = PhantomApprovalScanner(settings=settings, db=db)
    owners = args.address or [b["address"] for b in db.top_bots(limit=args.limit, min_score=args.min_score)]
    if not owners:
        console.print("[yellow]No owners to scan. Pass --address or run radar first.[/]")
        return 1
    console.print(f"[cyan]Scanning phantom approvals for {len(owners)} owner(s)…[/]")
    results = scanner.scan_many(owners)
    total_hits = 0
    for owner, hits in results.items():
        exploit = [h for h in hits if h.exploitable]
        total_hits += len(hits)
        if hits:
            table = Table(title=f"Approvals — {owner}")
            table.add_column("Token")
            table.add_column("Router")
            table.add_column("Allowance")
            table.add_column("Balance")
            table.add_column("Exploitable")
            for h in hits:
                table.add_row(
                    h.token_symbol,
                    h.spender_name,
                    str(h.allowance),
                    str(h.balance),
                    "YES" if h.exploitable else "no",
                )
            console.print(table)
            if exploit:
                console.print(f"[bold red]{len(exploit)} exploitable residual approval(s)[/]")
    console.print(f"[green]Total non-zero allowances: {total_hits}[/]")
    return 0


def cmd_trace(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = BotDB(settings.db_path)
    tracer = HistoricalTracer(settings=settings, db=db)
    report = tracer.trace(args.address, sample_blocks=args.blocks)
    console.print_json(json.dumps(report.as_dict(), indent=2, default=str))
    bot = db.get_bot(args.address)
    if bot:
        console.print(
            f"[bold]Elastic score:[/] {bot.get('elastic_score')}  "
            f"signature={bot.get('signature')}"
        )
    if args.bytecode:
        bb = tracer.backfill_bytecode(args.address)
        console.print(f"[cyan]Bytecode backfill:[/] {bb}")
    return 0


def cmd_lab(args: argparse.Namespace) -> int:
    settings = get_settings()
    lab = ShadowForkLab(settings=settings)
    try:
        if args.start_anvil:
            session = lab.start_fork(fork_block=args.block, port=args.port)
            console.print(
                f"[green]Anvil up[/] rpc={session.rpc_url} block={session.fork_block or 'latest'}"
            )
            if args.hold:
                console.print("Holding Anvil — Ctrl+C to stop")
                try:
                    while True:
                        time.sleep(3600)
                except KeyboardInterrupt:
                    pass
        result = lab.run_forge_tests(
            match_contract=args.contract,
            match_test=args.test,
            fork_block=args.block,
        )
        console.print(result["stdout"])
        if result["stderr"]:
            console.print(result["stderr"], style="red")
        return 0 if result["passed"] else 2
    finally:
        if args.start_anvil and not args.hold:
            lab.stop_fork()


def cmd_invariant(args: argparse.Namespace) -> int:
    """Run multi-actor invariant fuzz suite (solvency, state machine, no-drain, slippage)."""
    settings = get_settings()
    lab = ShadowForkLab(settings=settings)
    try:
        if args.start_anvil:
            session = lab.start_fork(fork_block=args.block, port=args.port)
            console.print(
                f"[green]Anvil up[/] rpc={session.rpc_url} block={session.fork_block or 'latest'}"
            )
        result = lab.run_invariants(
            fuzz_runs=args.fuzz_runs,
            match_contract=args.contract or "BotInvariantAnalyzer",
            match_test=args.test or "invariant",
            fork_block=args.block,
        )

        # Print summary table
        table = Table(title=f"Invariant Fuzz Results (runs={result['fuzz_runs']})")
        table.add_column("Invariant")
        table.add_column("Status")
        for name in result["invariants_passed"]:
            table.add_row(name, "[green]PASS[/]")
        for name in result["invariants_failed"]:
            table.add_row(name, "[red]FAIL[/]")
        console.print(table)

        if result["smoke_passed"] or result["smoke_failed"]:
            smoke_table = Table(title="Smoke Tests")
            smoke_table.add_column("Test")
            smoke_table.add_column("Status")
            for name in result["smoke_passed"]:
                smoke_table.add_row(name, "[green]PASS[/]")
            for name in result["smoke_failed"]:
                smoke_table.add_row(name, "[red]FAIL[/]")
            console.print(smoke_table)

        if result["invariants_failed"]:
            console.print(
                f"[red bold]{len(result['invariants_failed'])} invariant(s) FAILED[/]"
            )
            # Show last 2000 chars of stdout for context
            console.print(result["stdout"][-2000:])
        elif result["invariants_passed"]:
            console.print(
                f"[green bold]All {len(result['invariants_passed'])} invariants passed[/]"
            )
        else:
            console.print("[yellow]No invariant tests matched — check contract/test filters[/]")
            console.print(result["stdout"][-2000:])

        return 0 if result["passed"] else 2
    finally:
        if args.start_anvil and not args.hold:
            lab.stop_fork()


def cmd_report(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = BotDB(settings.db_path)
    gen = ReportGenerator(settings=settings, db=db)
    if args.dashboard:
        path = gen.dashboard(limit=args.limit)
        console.print(f"[green]Dashboard → {path}[/]")
        return 0
    if args.address:
        path = gen.auto_from_bot(args.address)
        if not path:
            # still emit a skeleton
            path = gen.finding_report(
                target=args.address,
                title=args.title or "Manual review target",
                technical=args.technical or "Pending technical write-up.",
                severity=args.severity,
            )
        console.print(f"[green]Report → {path}[/]")
        return 0
    path = gen.dashboard(limit=args.limit)
    console.print(f"[green]Dashboard → {path}[/]")
    return 0


def cmd_pipeline(args: argparse.Namespace) -> int:
    """Full loop: radar → top bots → phantom → trace → report → optional forge."""
    settings = get_settings()
    db = BotDB(settings.db_path)
    setup_logging(args.verbose)

    console.rule("[bold]1/5 Mempool Radar")
    async def _radar() -> dict:
        return await MempoolRadar(settings=settings, db=db).run(duration_sec=args.duration)

    stats = asyncio.run(_radar())
    console.print(stats)

    console.rule("[bold]2/5 Top bots")
    bots = db.top_bots(limit=args.limit, min_score=args.min_score)
    # If radar quiet (public RPC), seed demo high-activity Base contracts for lab path
    if not bots and args.seed_fallback:
        seeds = [
            "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24",  # Uniswap V2 router base
            "0x6cb442acf35158d5eda88fe602221b67b400be3e",  # Aerodrome
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",  # USDC (token, for code path)
        ]
        console.print("[yellow]No mempool candidates — seeding known Base addresses for analysis path[/]")
        tracer = HistoricalTracer(settings=settings, db=db)
        for s in seeds:
            try:
                tracer.trace(s, sample_blocks=500)
            except Exception as exc:  # noqa: BLE001
                console.print(f"seed {s} failed: {exc}")
        bots = db.top_bots(limit=args.limit, min_score=0)

    _print_top(db, args.min_score)

    console.rule("[bold]3/5 Phantom approvals")
    owners = [b["address"] for b in bots[: args.limit]]
    if owners:
        try:
            PhantomApprovalScanner(settings=settings, db=db).scan_many(owners)
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]phantom scan error:[/] {exc}")

    console.rule("[bold]4/5 Historical trace (top)")
    tracer = HistoricalTracer(settings=settings, db=db)
    for b in bots[: min(5, len(bots))]:
        try:
            tr = tracer.trace(b["address"], sample_blocks=800)
            console.print(
                f"  {tr.address} score-refresh sig={tr.signature} "
                f"sels={len(tr.selectors)} bal={tr.balance_eth:.4f}"
            )
        except Exception as exc:  # noqa: BLE001
            console.print(f"  trace fail {b['address']}: {exc}")

    console.rule("[bold]5/5 Reports + Forge PoC")
    gen = ReportGenerator(settings=settings, db=db)
    dash = gen.dashboard(limit=50)
    console.print(f"Dashboard: {dash}")
    for b in db.top_bots(limit=3, min_score=0):
        p = gen.auto_from_bot(b["address"])
        if p:
            console.print(f"Finding draft: {p}")

    if args.forge or args.invariant:
        lab = ShadowForkLab(settings=settings)

    if args.forge:
        result = lab.run_forge_tests(match_contract=args.contract or "CallbackSpoofing")
        console.print(result["stdout"][-4000:] if result["stdout"] else "")
        console.print(
            f"[bold]{'PASS' if result['passed'] else 'FAIL'}[/] forge rc={result['returncode']}"
        )

    if args.invariant:
        console.rule("[bold]5b/5 Invariant Fuzz Suite")
        inv_result = lab.run_invariants(fuzz_runs=args.fuzz_runs)
        inv_table = Table(title=f"Invariants (runs={inv_result['fuzz_runs']})")
        inv_table.add_column("Invariant")
        inv_table.add_column("Status")
        for name in inv_result["invariants_passed"]:
            inv_table.add_row(name, "[green]PASS[/]")
        for name in inv_result["invariants_failed"]:
            inv_table.add_row(name, "[red]FAIL[/]")
        console.print(inv_table)
        if inv_result["invariants_failed"]:
            console.print(
                f"[red bold]{len(inv_result['invariants_failed'])} invariant(s) FAILED — investigate immediately[/]"
            )
            console.print(inv_result["stdout"][-2000:] if inv_result.get("stdout") else "")
        elif inv_result["invariants_passed"]:
            console.print(
                f"[green bold]All {len(inv_result['invariants_passed'])} invariants held[/]"
            )
        else:
            console.print("[yellow]No invariant tests matched[/]")
            console.print(inv_result["stdout"][-2000:] if inv_result.get("stdout") else "")

    console.rule("[bold green]Pipeline complete")
    console.print(db.stats())
    return 0


def cmd_hunt(args: argparse.Namespace) -> int:
    """Path1 discover → Path2 lab matrix → Path3 one-line VULN only."""
    from src.killchain import Killchain
    from src.killchain.matrix import generate_matrix, matrix_stats

    setup_logging(args.verbose)
    seeds = list(args.address or [])
    if args.seed:
        seeds.extend(args.seed)

    if args.matrix_only:
        stats = matrix_stats(
            generate_matrix(
                fuzz_multiplier=args.fuzz,
                include_combos=not args.no_combo,
                max_vectors=args.max_vectors or None,
            )
        )
        console.print(stats)
        return 0

    kc = Killchain()
    # quiet_non_vuln=True → stdout only confirmed one-liners
    res = kc.run(
        seeds=seeds or None,
        radar_sec=args.radar,
        pending_rounds=args.pending,
        max_targets=args.max_targets,
        min_eth=args.min_eth,
        contracts_only=not args.include_eoa,
        fuzz_multiplier=args.fuzz,
        max_vectors=args.max_vectors,
        parallel_targets=args.parallel_targets,
        parallel_chunks=args.parallel_chunks,
        fork_block=args.block,
        apply_denylist=not args.no_denylist,
        quiet_non_vuln=not args.verbose_status,
        canary=args.canary,
        run_invariants=args.invariant,
        invariant_runs=args.invariant_runs,
    )
    if args.verbose_status:
        console.print(
            f"[dim]targets={res.targets_considered} labbed={res.targets_labbed} "
            f"vectors~={res.vectors_each} confirmed={len(res.confirmed)}[/]"
        )
        for job in res.jobs:
            if job.error:
                console.print(f"[red]{job.target[:12]}… err={job.error}[/]")
    if res.invariant_result is not None:
        inv = res.invariant_result
        failed = inv.get("invariants_failed") or []
        passed = inv.get("invariants_passed") or []
        if failed:
            console.print(f"[red bold]INVARIANT FAIL[/] {failed}")
            return 2
        console.print(
            f"[green]INVARIANT OK[/] passed={len(passed)} runs={inv.get('fuzz_runs')}"
        )
    return 0 if res.confirmed or res.targets_labbed >= 0 else 1


def cmd_stats(args: argparse.Namespace) -> int:
    settings = get_settings()
    db = BotDB(settings.db_path)
    console.print(db.stats())
    _print_top(db, 0)
    return 0


def _print_top(db: BotDB, min_score: float) -> None:
    bots = db.top_bots(limit=15, min_score=min_score)
    if not bots:
        total = db.stats().get("bots", 0)
        if total and min_score > 0:
            console.print(
                f"[dim]{total} bot(s) in DB, but none scored ≥ {min_score:g} "
                f"(SCORE_THRESHOLD). Run `stats` to see all.[/]"
            )
        else:
            console.print("[dim]No bots in DB yet[/]")
        return
    table = Table(title="Top Bots")
    table.add_column("Address")
    table.add_column("Score", justify="right")
    table.add_column("ETH", justify="right")
    table.add_column("Sig")
    table.add_column("Tags")
    for b in bots:
        tags = b.get("tags") or "[]"
        if isinstance(tags, str):
            try:
                tags = ",".join(json.loads(tags))
            except Exception:  # noqa: BLE001
                pass
        table.add_row(
            b["address"][:14] + "…",
            f"{float(b.get('elastic_score') or 0):.1f}",
            f"{float(b.get('capital_eth') or 0):.4f}",
            str(b.get("signature") or "")[:12],
            str(tags)[:40],
        )
    console.print(table)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bot-radar",
        description="Mempool Radar + Elastic Score + Shadow Fork lab for Base MEV bots",
    )
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("radar", help="Run mempool radar")
    r.add_argument("-d", "--duration", type=float, default=45.0)
    r.set_defaults(func=cmd_radar)

    s = sub.add_parser("score", help="Compute elastic score")
    s.add_argument("--balance", type=float, default=5.0)
    s.add_argument("--volume", type=float, default=20.0)
    s.add_argument("--txs", type=int, default=40)
    s.add_argument("--bytecode", default="")
    s.add_argument("--bytecode-len", type=int, default=8000)
    s.add_argument("--approvals", type=int, default=2)
    s.add_argument("--priority", type=float, default=0.5)
    s.add_argument("--bribe-ratio", type=float, default=0.05)
    s.add_argument("--chained", type=int, default=6)
    s.add_argument("--selectors", type=int, default=8)
    s.add_argument("--age-days", type=float, default=14.0)
    s.add_argument("--oracles", type=int, default=1)
    s.set_defaults(func=cmd_score)

    ph = sub.add_parser("phantom", help="Scan residual ERC20 approvals")
    ph.add_argument("-a", "--address", action="append", default=[])
    ph.add_argument("--limit", type=int, default=10)
    ph.add_argument("--min-score", type=float, default=0)
    ph.set_defaults(func=cmd_phantom)

    tr = sub.add_parser("trace", help="Historical bot tracing")
    tr.add_argument("address")
    tr.add_argument("--blocks", type=int, default=2000)
    tr.add_argument("--bytecode", action="store_true")
    tr.set_defaults(func=cmd_trace)

    lab = sub.add_parser("lab", help="Shadow fork + forge tests")
    lab.add_argument("--start-anvil", action="store_true")
    lab.add_argument("--hold", action="store_true")
    lab.add_argument("--block", type=int, default=0)
    lab.add_argument("--port", type=int, default=8545)
    lab.add_argument("--contract", default=None)
    lab.add_argument("--test", default=None)
    lab.set_defaults(func=cmd_lab)

    inv = sub.add_parser(
        "invariant",
        help="Run multi-actor invariant fuzz suite (solvency, state, no-drain, slippage)",
    )
    inv.add_argument("--start-anvil", action="store_true")
    inv.add_argument("--hold", action="store_true")
    inv.add_argument("--block", type=int, default=0)
    inv.add_argument("--port", type=int, default=8545)
    inv.add_argument("--contract", default="BotInvariantAnalyzer")
    inv.add_argument("--test", default="invariant")
    inv.add_argument("--fuzz-runs", type=int, default=256, help="Fuzz runs per invariant (default 256)")
    inv.set_defaults(func=cmd_invariant)

    rep = sub.add_parser("report", help="Generate markdown reports")
    rep.add_argument("-a", "--address", default=None)
    rep.add_argument("--dashboard", action="store_true")
    rep.add_argument("--limit", type=int, default=30)
    rep.add_argument("--title", default=None)
    rep.add_argument("--technical", default=None)
    rep.add_argument("--severity", default="High")
    rep.set_defaults(func=cmd_report)

    pipe = sub.add_parser("pipeline", help="Full radar→score→phantom→report loop")
    pipe.add_argument("-d", "--duration", type=float, default=30.0)
    pipe.add_argument("--limit", type=int, default=10)
    pipe.add_argument("--min-score", type=float, default=0)
    pipe.add_argument("--forge", action="store_true")
    pipe.add_argument("--contract", default="CallbackSpoofing")
    pipe.add_argument("--seed-fallback", action="store_true", default=True)
    pipe.add_argument("--no-seed-fallback", action="store_false", dest="seed_fallback")
    pipe.add_argument("--invariant", action="store_true", help="Run invariant fuzz suite after forge")
    pipe.add_argument("--fuzz-runs", type=int, default=256, help="Invariant fuzz runs (default 256)")
    pipe.set_defaults(func=cmd_pipeline)

    hunt = sub.add_parser(
        "hunt",
        help="Killchain: discover bots → thousands of lab attacks → one-line VULN only",
    )
    hunt.add_argument(
        "-a",
        "--address",
        action="append",
        default=[],
        help="Seed bot address (repeatable)",
    )
    hunt.add_argument("--seed", action="append", default=[], help="Alias for --address")
    hunt.add_argument("--radar", type=float, default=0.0, help="Live radar seconds")
    hunt.add_argument("--pending", type=int, default=0, help="Pending-poll rounds")
    hunt.add_argument("--max-targets", type=int, default=5)
    hunt.add_argument("--min-eth", type=float, default=0.0)
    hunt.add_argument("--include-eoa", action="store_true")
    hunt.add_argument("--fuzz", type=int, default=6, help="Matrix fuzz multiplier")
    hunt.add_argument("--max-vectors", type=int, default=2000)
    hunt.add_argument("--parallel-targets", type=int, default=2)
    hunt.add_argument("--parallel-chunks", type=int, default=4)
    hunt.add_argument("--block", type=int, default=0, help="Fork block (0=latest)")
    hunt.add_argument("--no-denylist", action="store_true")
    hunt.add_argument("--no-combo", action="store_true")
    hunt.add_argument("--matrix-only", action="store_true", help="Print matrix stats and exit")
    hunt.add_argument(
        "--canary",
        action="store_true",
        help="If no targets, run MatrixHarness CanaryVictim (proves confirmed-loss path)",
    )
    hunt.add_argument(
        "--verbose-status",
        action="store_true",
        help="Print lab counters (default: only VULN lines)",
    )
    hunt.add_argument(
        "--invariant",
        action="store_true",
        help="After matrix, run multi-actor invariant fuzz suite",
    )
    hunt.add_argument(
        "--invariant-runs",
        type=int,
        default=64,
        help="Invariant fuzz runs when --invariant is set (default 64)",
    )
    hunt.set_defaults(func=cmd_hunt)

    st = sub.add_parser("stats", help="DB stats")
    st.set_defaults(func=cmd_stats)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    setup_logging(getattr(args, "verbose", False))
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
