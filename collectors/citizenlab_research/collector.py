"""Original publication stream with confirmed delivery."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.primary_channels import run_publications


def main():
    run_publications("citizenlab_research")


if __name__ == "__main__":
    main()
