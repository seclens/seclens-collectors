"""CVERC monthly popular computer virus list and trend report."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.cverc_monthly import run


def main():
    run("cverc_virus_monthly")


if __name__ == "__main__":
    main()
