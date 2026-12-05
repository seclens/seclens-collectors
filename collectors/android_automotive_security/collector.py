"""Public first-party security channel with acknowledgement-gated state."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.expansion_sources import run


def main():
    run("android_automotive_security")


if __name__ == "__main__":
    main()
