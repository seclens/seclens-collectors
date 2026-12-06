"""Official publisher collector."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.expansion_batch_b import run


def main():
    return run("phoenix_contact_security")


if __name__ == "__main__":
    main()
