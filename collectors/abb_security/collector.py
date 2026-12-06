"""Public ABB PSIRT CSAF publications."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.abb_publications import run


def main():
    run()


if __name__ == "__main__":
    main()
