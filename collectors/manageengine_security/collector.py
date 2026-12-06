"""First-party security publication collector."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.expansion_batch_a_international_api import run


def main():
    run("manageengine_security")


if __name__ == "__main__":
    main()
