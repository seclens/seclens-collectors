"""Collections from MS-ISAC / CIS Advisories."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources_batch3 import run


def main():
    run("msisac_advisories")


if __name__ == "__main__":
    main()
