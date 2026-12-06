"""Official Apache Software Foundation security publications."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.enterprise_sources import run


def main():
    run("apache_dolphinscheduler_security")


if __name__ == "__main__":
    main()
