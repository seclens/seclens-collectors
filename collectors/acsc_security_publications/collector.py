"""Original ASD/ACSC policy release notes from its official mirrors."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.expansion_acsc import run


def main():
    run()


if __name__ == "__main__":
    main()
