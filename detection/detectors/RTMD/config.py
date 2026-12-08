"""Paper Table 2, DG at acceptable FPR=0.001; tune for other traffic."""
from pathlib import Path
import os

ROOT = Path(__file__).resolve().parent
THRESHOLD = 2.0083  # information units/second; not bytes/second
RESET_MS = 120_000
BINARY = Path(os.environ.get('RTMD_BINARY', ROOT / 'native/target/release/tunframe-rtmd'))
POPULARITY = Path(os.environ.get('RTMD_POPULARITY', ROOT / 'data/top-1m.csv'))
USE_POPULARITY = True
REPLY_TIMEOUT = 30.
