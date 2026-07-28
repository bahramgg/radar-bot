"""Markdown report generator — Immunefi/Sherlock friendly."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import Settings, get_settings
from src.db import BotDB


class ReportGenerator:
    def __init__(
        self,
        settings: Settings | None = None,
        db: BotDB | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.db = db or BotDB(self.settings.db_path)
        self.settings.reports_dir.mkdir(parents=True, exist_ok=True)

    def finding_report(
        self,
        *,
        target: str,
        chain: str = "Base",
        block: int | str = "latest",
        severity: str = "High",
        impact: str = "Loss of funds",
        title: str,
        technical: str,
        poc_solidity: str = "",
        recommended_fix: str = "",
        evidence: dict[str, Any] | None = None,
        vector: str = "general",
    ) -> Path:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe = target.lower().replace("0x", "")[:10]
        path = self.settings.reports_dir / f"finding_{safe}_{ts}.md"

        poc_block = ""
        if poc_solidity.strip():
            poc_block = f"""### Proof of Concept

```solidity
{poc_solidity.strip()}
```
"""

        evidence_block = ""
        if evidence:
            evidence_block = f"""### Evidence

```json
{json.dumps(evidence, indent=2, default=str)}
```
"""

        fix_block = recommended_fix or (
            "Validate callback senders against canonical pool addresses; "
            "revoke ERC20 allowances after router interaction; "
            "favor pull-payment with exact-balance checks over optimistic settle."
        )

        body = f"""## Vulnerability Report

**Title:** {title}  
**Target:** `{target}`  
**Chain:** {chain}  
**Block:** {block}  
**Severity:** {severity}  
**Impact:** {impact}  
**Vector:** {vector}  
**Generated:** {datetime.now(timezone.utc).isoformat()}

### Technical Description

{technical}

{poc_block}
{evidence_block}
### Recommended Fix

{fix_block}

### References

- Immunefi: https://immunefi.com
- Sherlock: https://sherlock.xyz
- Uniswap V2 Callback security: verify `msg.sender` is a canonical pair
- ERC-20 approval hygiene: `forceApprove(0)` / exact allowance after use
"""
        path.write_text(body, encoding="utf-8")
        self.db.add_finding(
            bot_address=target,
            vector=vector,
            severity=severity.lower(),
            title=title,
            description=technical,
            evidence=evidence or {},
            status="reported",
        )
        return path

    def dashboard(self, limit: int = 30) -> Path:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        path = self.settings.reports_dir / f"dashboard_{ts}.md"
        stats = self.db.stats()
        bots = self.db.top_bots(limit=limit, min_score=0)
        findings = self.db.findings()
        approvals = self.db.open_approvals()

        lines = [
            "# Bot Radar Dashboard",
            "",
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            "",
            "## Stats",
            "",
            f"| Metric | Count |",
            f"|---|---|",
            f"| Bots tracked | {stats['bots']} |",
            f"| Sightings | {stats['sightings']} |",
            f"| Findings | {stats['findings']} |",
            f"| Open approvals | {stats['open_approvals']} |",
            "",
            "## Top Bots (Elastic Score)",
            "",
            "| Address | Score | Capital | Soph | Vuln | Bal ETH | Tags |",
            "|---|---:|---:|---:|---:|---:|---|",
        ]
        for b in bots:
            tags = b.get("tags") or "[]"
            if isinstance(tags, str):
                try:
                    tags = ",".join(json.loads(tags))
                except Exception:  # noqa: BLE001
                    pass
            lines.append(
                f"| `{b['address']}` | {b.get('elastic_score', 0):.1f} | "
                f"{b.get('capital_score', 0):.1f} | {b.get('sophistication_score', 0):.1f} | "
                f"{b.get('vuln_surface_score', 0):.1f} | {b.get('capital_eth', 0):.4f} | {tags} |"
            )

        lines += ["", "## Findings", ""]
        if not findings:
            lines.append("_No findings yet._")
        else:
            for f in findings[:50]:
                lines.append(
                    f"- **[{f['severity'].upper()}]** `{f['bot_address']}` — "
                    f"{f['title']} (`{f['vector']}`, {f['status']})"
                )

        lines += ["", "## Open Approvals (sample)", ""]
        if not approvals:
            lines.append("_None stored._")
        else:
            for a in approvals[:40]:
                lines.append(
                    f"- owner=`{a['owner']}` token=`{a['token']}` "
                    f"spender=`{a['spender']}` allowance=`{a['allowance']}`"
                )

        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def auto_from_bot(self, address: str, poc: str = "") -> Path | None:
        bot = self.db.get_bot(address)
        findings = self.db.findings(address)
        if not findings and not bot:
            return None
        f = findings[0] if findings else None
        title = f["title"] if f else f"Priority bot board — score {bot and bot.get('elastic_score')}"
        technical = (
            (f["description"] if f else "")
            or f"Elastic-scored bot {address}. Review shadow-fork PoCs."
        )
        evidence = {}
        if f and f.get("evidence"):
            try:
                evidence = json.loads(f["evidence"]) if isinstance(f["evidence"], str) else f["evidence"]
            except Exception:  # noqa: BLE001
                evidence = {"raw": f.get("evidence")}
        if bot:
            evidence["bot"] = {
                k: bot.get(k)
                for k in (
                    "elastic_score",
                    "capital_score",
                    "sophistication_score",
                    "vuln_surface_score",
                    "signature",
                    "capital_eth",
                    "tags",
                )
            }
        return self.finding_report(
            target=address,
            severity=(f["severity"] if f else "medium").title(),
            title=title,
            technical=technical,
            poc_solidity=poc
            or _default_poc(address),
            evidence=evidence,
            vector=f["vector"] if f else "elastic-priority",
        )


def _default_poc(target: str) -> str:
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";

contract AutoPoC is Test {{
    address constant TARGET = {target};

    function setUp() public {{
        string memory rpc = vm.envOr("FORK_URL", string("https://mainnet.base.org"));
        uint256 blockNum = vm.envOr("FORK_BLOCK", uint256(0));
        if (blockNum > 0) {{
            vm.createSelectFork(rpc, blockNum);
        }} else {{
            vm.createSelectFork(rpc);
        }}
    }}

    function testProbe() public view {{
        // Extend with callback spoof / approval drain against TARGET
        assertTrue(TARGET != address(0));
    }}
}}
"""
