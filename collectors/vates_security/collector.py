"""Publications from Vates."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.publisher_sources import run


def main():
    run("vates_security")


if __name__ == "__main__":
    main()
