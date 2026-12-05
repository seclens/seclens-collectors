"""Original issuer publications."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.primary_channels import run_publications


def main():
    run_publications("enisa_publications")


if __name__ == "__main__":
    main()
