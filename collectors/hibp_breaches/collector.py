"""Collections from Have I Been Pwned 泄露公告."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources_batch2 import run


def main():
    run("hibp_breaches")


if __name__ == "__main__":
    main()
