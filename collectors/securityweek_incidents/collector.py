"""Publications from SecurityWeek."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.publisher_sources import run


def main():
    run("securityweek_incidents")


if __name__ == "__main__":
    main()
