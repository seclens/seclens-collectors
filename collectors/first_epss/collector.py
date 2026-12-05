"""Original FIRST risk-model measurements."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.primary_channels import run_epss


def main():
    run_epss("first_epss")


if __name__ == "__main__":
    main()
