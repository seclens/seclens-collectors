"""Official jetty/jetty.project security publications."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.advisory_collector import run_github


def main():
    run_github("jetty_security_advisories")


if __name__ == "__main__":
    main()
