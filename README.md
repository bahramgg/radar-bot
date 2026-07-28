# radar-bot

**Base mainnet bot radar + killchain matrix + multi-actor Foundry invariants.**

Detects .live MEV / arb bots from **Flashblocks preconfirmations**, scores them, traces bytecode, scans residual approvals, and lab-attacks only **bot-logic bugs** (callbacks, residual approve pulls, fake lenders, open admin, `amountOutMin=0`) — **not** sniper honeypots or tax rugs.

---

## Architecture

```
                    ┌─────────────────────────────┐
  Alchemy Base ──►  │  MempoolRadar (Flashblocks) │  200ms pending poll
  HTTP + WS         │  fallback: WS → HTTP poll   │
                    └──────────────┬──────────────┘
                                   ▼
                    ┌─────────────────────────────┐
                    │  SQLite DB · ElasticScorer  │
                    │  HistoricalTracer (Etherscan│
                    │  V2 chainid=8453)           │
                    │  PhantomApprovalScanner     │
                    └──────────────┬──────────────┘
                                   ▼
         ┌─────────────────────────┴─────────────────────────┐
         │              Killchain                             │
         │  Path1 discover → Path2 MatrixHarness lab →        │
         │  Path3 confirmed LOSS_JSON only                    │
         └─────────────────────────┬─────────────────────────┘
                                   ▼
                    ┌─────────────────────────────┐
                    │  BotInvariantAnalyzer       │
                    │  SimBot multi-actor fuzz    │
                    │  (offline by default)       │
                    └─────────────────────────────┘
```

### Flashblocks primary
On Base the sequencer is centralized — `newPendingTransactions` is **not** a global mempool. The radar prefers:

1. **Flashblocks** — `eth_getBlockByNumber("pending")` @ ~200ms  
2. WebSocket subscribe (if Flashblocks unavailable)  
3. HTTP sealed-block poll

### Attack matrix (bot bugs only)
Families include: `access_control`, `callback` (univ2/v3/aave/erc3156), `approval_pull`, `slippage`, `backdoor`, `fake_*`, `arb_input`, `bot_token_input`, combos.

Out of scope by design: honeypot/tax/blacklist sniper-trap factories.

> **Implementation note:** the Python matrix (`generate_matrix`) enumerates the full
> combinatorial vector space and drives the on-chain probe budget. `MatrixHarness`
> runs a dense built-in bot-bug pack plus a `MATRIX_FUZZ`-scaled callback sweep (so
> `--fuzz` changes real on-chain coverage). The per-vector JSON batch is written for
> the harness and reserved for full per-vector dispatch — the built-in pack + fuzz
> expansion is what currently executes.

### Confirmed loss path
Forge harness emits `LOSS_JSON:{...}` only when **bot ETH decreases and attacker ETH increases**. Canary victim ships built-in so the pipeline can self-prove without live targets.

---

## Requirements

- Python 3.11+
- [Foundry](https://book.getfoundry.sh/getting-started/installation) (`forge`, `anvil`)
- Base RPC (Alchemy recommended for Flashblocks)
- Optional: Etherscan API key (V2, chainid `8453`)

---

## Quick start

```bash
git clone https://github.com/bahramgg/radar-bot.git
cd radar-bot

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# edit .env — set BASE_HTTP_RPC, BASE_WS_RPC, ETHERSCAN_API_KEY

# Foundry deps
cd contracts
forge install foundry-rs/forge-std
cd ..

export PATH="$HOME/.foundry/bin:$PATH"
```

`.env` is **never** committed. Only `.env.example` ships.

---

## Configuration

| Variable | Purpose |
|---|---|
| `BASE_HTTP_RPC` | Base HTTP RPC (Alchemy Flashblocks-capable) |
| `BASE_WS_RPC` | Base WebSocket RPC |
| `ETHERSCAN_API_KEY` / `BASESCAN_API_KEY` | ABI/source backfill (Etherscan V2) |
| `SCORE_THRESHOLD` | Elastic score cutoff |
| `DB_PATH` | SQLite path (default `data/bots.db`) |
| `FORK_LIVE=1` | Force live Base fork for invariant suite |

---

## CLI

```bash
# helper (activates venv + PATH)
./scripts/run.sh <command> ...

# 1) Live Flashblocks radar (15s smoke)
python -m src.cli radar -d 15

# 2) Score a contract
python -m src.cli score 0xb935b1a58ce86b674f9b938c1da28423e023741b

# 3) Trace bytecode / ABI backfill
python -m src.cli trace 0xe5a09403eb491b193eabddf0d714a3b51dafffa4

# 4) Residual ERC-20 approvals (phantom)
python -m src.cli phantom -a 0xOWNER...

# 5) Prove the matrix works (offline CanaryVictim)
python -m src.cli hunt --canary --max-vectors 200

# 6) Lab a single live bot (seed-only — no DB override)
python -m src.cli hunt \
  -a 0xb935b1a58ce86b674f9b938c1da28423e023741b \
  --radar 0 --pending 0 --max-targets 1 --max-vectors 100 --verbose-status

# 7) Multi-actor invariants (local SimBot, no RPC rack-rate)
python -m src.cli invariant --fuzz-runs 64

# live-fork invariants (costs RPC quota)
FORK_LIVE=1 python -m src.cli invariant --fuzz-runs 32

# 8) Markdown dashboard
python -m src.cli report --dashboard
```

### Hunt flags worth knowing
| Flag | Effect |
|---|---|
| `-a ADDR` | Seed target(s) |
| `--radar N` | Live radar seconds before lab |
| `--pending N` | Flashblock pending-poll rounds |
| `--canary` | Force offline CanaryVictim proof path |
| `--max-targets` / `--max-vectors` | Cap lab fan-out |
| `--radar 0 --pending 0` + `-a` | **Seed-only** lab (DB tops do not replace seeds) |

---

## Foundry suites

```bash
cd contracts
export PATH="$HOME/.foundry/bin:$PATH"

# Unit / smoke
forge test --match-contract 'BotInvariantAnalyzer|PhantomApproval|CallbackSpoofing' -vv

# Invariant fuzz (offline SimBot — unset FORK_URL)
unset FORK_URL FORK_BLOCK
forge test --match-contract BotInvariantAnalyzer --match-test invariant --fuzz-runs 64 -vv

# Matrix harness batch (used by Python lab_runner)
TARGET_BOT=0x0000000000000000000000000000000000000000 \
  forge test --match-contract MatrixHarness --match-test test_RunMatrixBatch -vv
```

---

## Layout

```
radar-bot/
├── src/
│   ├── cli.py                 # entrypoint
│   ├── radar/mempool.py       # Flashblocks → WS → poll
│   ├── scoring/elastic.py     # capital · sophistication · surface
│   ├── analysis/
│   │   ├── tracer.py          # HistoricalTracer (Etherscan V2)
│   │   └── phantom.py         # residual approvals
│   ├── killchain/
│   │   ├── discover.py        # radar / seeds / DB
│   │   ├── matrix.py          # attack vector generator
│   │   ├── lab_runner.py      # forge MatrixHarness driver
│   │   ├── pipeline.py        # hunt orchestration
│   │   └── loss.py            # LOSS verdict rules
│   ├── lab/shadow.py          # Anvil / invariant runner
│   └── report/generator.py
├── contracts/
│   ├── src/matrix/            # SimBot, Handler, MatrixHarness, AttackLib
│   └── test/                  # invariants + unit PoCs
├── scripts/run.sh
├── requirements.txt
└── .env.example
```

---

## E2E status (Base mainnet lab)

| Component | Result |
|---|---|
| Alchemy HTTP + WS + Flashblocks | OK |
| Radar → DB | ~290 bots in smoke runs |
| Hunt `--canary` | **60 confirmed LOSS** |
| Live high-score bots (generic matrix) | forge PASS, **0 confirmed** (hardened / no matching entrypoints) |
| Forge unit | 20/20 PASS |
| Invariant fuzz ×64 | **5/5 PASS** (offline SimBot) |

`0 confirmed` on a real bot means the **target did not drain under the built-in vector pack**, not that the pipeline failed. The canary path is the ground-truth proof.

---

## Limits & notes

- Etherscan free tier often returns empty `txlist` on Base — tracer falls back to block-sample + `getsourcecode` V2.
- Heavy parallel `forge` forks against free Alchemy trigger **HTTP 429** — use offline invariants (`FORK_LIVE` unset) or throttle lab chunks.
- Infra noise (WETH `0x4200…`, EntryPoint) can dominate DB tops — denylist + seed-only hunt avoid that.
- Top elastic ranks can be inflated by high-capital infrastructure contracts; always filter before lab.

---

## Security / ethics

- Lab attacks run against **forked state** or the offline canary — not against live mainnet production traffic.
- Scope is **bot logic bugs**. Do not use the matrix factories to weaponize sniper honeypots.
- Never commit `.env`, API keys, or private keys. Rotate any token that was ever pasted into chat or CI logs.

---

## License

Research / authorized security testing use. You are responsible for lawful use against assets you are allowed to test.

---

## Author

[@bahramgg](https://github.com/bahramgg) · Base mainnet research tool
