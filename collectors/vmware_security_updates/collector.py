"""Official VMware public security updates and selected VMSA guidance."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.official_pages import run_vmware


def main():
    run_vmware()


if __name__ == "__main__":
    main()
