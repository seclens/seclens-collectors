"""Collections from SANS Internet Storm Center Diaries."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources import run


def main():
    run("sans_isc_diaries")


if __name__ == "__main__":
    main()
