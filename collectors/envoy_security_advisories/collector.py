"""Public first-party security channel with acknowledgement-gated state."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.advisory_collector import run_github


def main():
    run_github("envoy_security_advisories")


if __name__ == "__main__":
    main()
