"""Collections from Full Disclosure（seclists.org）."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources_batch3 import run


def main():
    run("full_disclosure")


if __name__ == "__main__":
    main()
