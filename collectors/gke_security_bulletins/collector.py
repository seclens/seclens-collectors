"""Official public source with confirmed incremental delivery."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.feed_collector import run_feed


def main():
    run_feed('gke_security_bulletins')


if __name__ == "__main__":
    main()
