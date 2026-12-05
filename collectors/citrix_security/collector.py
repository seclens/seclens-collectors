"""Official public vendor advisories with full details."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.official_pages import run_citrix


def main():
    run_citrix()


if __name__ == "__main__":
    main()
