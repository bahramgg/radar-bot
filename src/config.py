"""Central configuration loaded from environment / .env."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

# Known Base DEX routers / pools used for bribe & approval analysis
BASE_ROUTERS: dict[str, str] = {
    "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24": "UniswapV2Router02",
    "0x2626664c2603336e57b271c5c0b26f421741e481": "UniswapV3SwapRouter02",
    "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad": "UniversalRouter",
    "0x1111111254eeb25477b68fb85ed929f73a960582": "1inchv5",
    "0x6131b5fae19ea4f9d964eac0408e4408b66337b5": "KyberMetaAggregationRouter",
    "0x6cb442acf35158d5eda88fe602221b67b400be3e": "AerodromeRouter",
    "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43": "AerodromeRouterAlt",
}

# High-value ERC20s on Base for phantom-approval scans
BASE_TOKENS: dict[str, str] = {
    "0x4200000000000000000000000000000000000006": "WETH",
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913": "USDC",
    "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA": "USDbC",
    "0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb": "DAI",
    "0x2Ae3F1Ec7F1F5012CFEab0185bfc7aa3cf0DEc22": "cbETH",
    "0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452": "wstETH",
    "0x940181a94A35A4569E4529A3CDfB74e38FD98631": "AERO",
}

UNISWAP_V2_PAIR_TOPIC = "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822"
SWAP_SELECTORS = {
    "0x022c0d9f": "UniswapV2.swap",
    "0x128acb08": "UniswapV3.swap",
    "0x04e45aaf": "exactInputSingle",
    "0xb858183f": "exactInput",
    "0x5ae401dc": "multicall",
    "0xac9650d8": "multicall(bytes[])",
    "0x3593564c": "UniversalRouter.execute",
    "0x12aa3caf": "1inch.swap",
}


@dataclass
class Settings:
    base_http_rpc: str = field(
        default_factory=lambda: os.getenv("BASE_HTTP_RPC", "https://mainnet.base.org")
    )
    base_ws_rpc: str = field(
        default_factory=lambda: os.getenv(
            "BASE_WS_RPC", "wss://base-mainnet.public.blastapi.io"
        )
    )
    etherscan_api_key: str = field(
        default_factory=lambda: os.getenv("ETHERSCAN_API_KEY", "")
    )
    basescan_api_key: str = field(
        default_factory=lambda: os.getenv("BASESCAN_API_KEY", "")
    )
    min_priority_fee_gwei: float = field(
        default_factory=lambda: float(os.getenv("MIN_PRIORITY_FEE_GWEI", "0.05"))
    )
    min_value_eth: float = field(
        default_factory=lambda: float(os.getenv("MIN_VALUE_ETH", "0.0"))
    )
    score_threshold: float = field(
        default_factory=lambda: float(os.getenv("SCORE_THRESHOLD", "80"))
    )
    poll_interval_sec: float = field(
        default_factory=lambda: float(os.getenv("POLL_INTERVAL_SEC", "2"))
    )
    fork_block: int = field(
        default_factory=lambda: int(os.getenv("FORK_BLOCK", "0"))
    )
    anvil_port: int = field(
        default_factory=lambda: int(os.getenv("ANVIL_PORT", "8545"))
    )
    db_path: Path = field(
        default_factory=lambda: ROOT / os.getenv("DB_PATH", "data/bots.db")
    )
    reports_dir: Path = field(
        default_factory=lambda: ROOT / os.getenv("REPORTS_DIR", "reports")
    )
    root: Path = field(default_factory=lambda: ROOT)

    def ensure_dirs(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        (self.root / "data").mkdir(parents=True, exist_ok=True)


def get_settings() -> Settings:
    s = Settings()
    s.ensure_dirs()
    return s
