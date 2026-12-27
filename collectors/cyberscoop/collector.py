"""Collections from CyberScoop."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources_batch2 import run


def main():
    run("cyberscoop")


if __name__ == "__main__":
    main()
